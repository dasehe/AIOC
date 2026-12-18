#!/usr/bin/env python3
"""vaultd: small encrypted credential vault for an AIOC container.

- Data encrypted at rest (AES-256-GCM; the vault key is wrapped with a key derived by scrypt from a master
  passphrase that only the owner knows and that is NEVER written to disk).
- HTTPS web UI for the owner (setup, edit, audit, policy) and a local Unix socket for the CLI and services.
- Secret values are never written to the audit log.
"""
import base64, hashlib, hmac, ipaddress, json, os, re, secrets, socket, socketserver, ssl, struct
import sys, threading, time, urllib.parse
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))   # the service runs with -I
import vsync
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CONFIG = os.environ.get("VAULT_CONFIG", "/etc/vault/config.json")
CFG = {
    "bind": "127.0.0.1", "port": 8443,
    "allow": ["192.168.1.0/24"],
    "cert": "/etc/vault/tls.crt", "key": "/etc/vault/tls.key",
    "data": "/var/lib/vault", "socket": "/run/vault/vault.sock", "socket_group": "claude",
    "web": "/opt/vault/web", "session_minutes": 30, "lang": "en", "agent_user": "claude",
}
if os.path.exists(CONFIG):
    with open(CONFIG) as f:
        CFG.update(json.load(f))

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,63}$")
FIELDS = ("group", "kind", "username", "secret", "url", "host", "notes", "tags", "purpose", "rules", "access", "related", "allow_cmds", "deny_cmds")
LIST_FIELDS = ("tags", "related", "allow_cmds", "deny_cmds")
MAXLEN = {"group": 40, "kind": 20, "username": 120, "secret": 4096, "url": 300, "host": 200, "notes": 8000, "purpose": 300, "rules": 2000, "access": 4000}
KINDS = ("password", "ssh", "api", "note")
SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1}
import fnmatch
# Default policy: only the "claude" user (uid 1000) may use the CLI. The owner edits it in the web UI.
def default_policy():
    """One principal for the AI agent user of this container (config "agent_user", default "claude")."""
    import pwd
    name = CFG.get("agent_user", "claude")
    try:
        uid = pwd.getpwnam(name).pw_uid
    except KeyError:
        uid = 1000
    return {"principals": {name: {"uids": [uid], "read": ["*"], "write": "confirm"}}}


DEFAULT_POLICY = None  # built lazily so config and users exist


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


ES = {}
LANG = CFG.get("lang", "en")
_ES_PATH = os.path.join(os.path.dirname(os.path.realpath(__file__)), "i18n", "es.json")
if LANG == "es" and os.path.exists(_ES_PATH):
    with open(_ES_PATH) as _f:
        ES = json.load(_f)


def _(text):
    """Translate a message (English source) when the configured language is Spanish."""
    return ES.get(text, text)


class VaultError(Exception):
    def __init__(self, msg, code=400):
        super().__init__(msg)
        self.code = code


class Core:
    def __init__(self):
        self.lock = threading.RLock()
        self.data = None
        self.salt = None
        self.dek = None
        self.meta = {}
        self.fails = 0
        self.next_try = 0.0
        self.last_use = time.time()
        os.makedirs(CFG["data"], mode=0o700, exist_ok=True)
        self.vfile = os.path.join(CFG["data"], "vault.enc")
        self.kfiles = {"local": CFG.get("agent_key") or os.path.join(CFG["data"], "agent.key"),
                       "host": CFG.get("agent_key_host") or "/run/vault-key/agent.key"}
        self.afile = os.path.join(CFG["data"], "audit.log")
        threading.Thread(target=self._autolock_loop, daemon=True).start()

    # ---------- cripto ----------
    @staticmethod
    @staticmethod
    def _derive(pw, salt, p=SCRYPT):
        return hashlib.scrypt(pw.encode(), salt=salt, n=p["n"], r=p["r"], p=p["p"], maxmem=256 * 1024 * 1024, dklen=32)

    def exists(self):
        return os.path.exists(self.vfile)

    @property
    def unlocked(self):
        return self.dek is not None

    @staticmethod
    def _wrap(kek, dek, aad):
        nonce = os.urandom(12)
        return {"nonce": base64.b64encode(nonce).decode(), "ct": base64.b64encode(AESGCM(kek).encrypt(nonce, dek, aad)).decode()}

    @staticmethod
    def _unwrap(kek, w, aad):
        try:
            return AESGCM(kek).decrypt(base64.b64decode(w["nonce"]), base64.b64decode(w["ct"]), aad)
        except Exception:
            return None

    def _save(self):
        self.data["rev"] = self.data.get("rev", 0) + 1   # change counter: the master's clients ask "anything new since rev N?"
        header = {"v": 2, "kdf": "scrypt", **SCRYPT, "salt": base64.b64encode(self.salt).decode()}
        nonce = os.urandom(12)
        aad = json.dumps({"v": 2}, sort_keys=True).encode()
        ct = AESGCM(self.dek).encrypt(nonce, json.dumps(self.data).encode(), aad)
        blob = json.dumps({"header": header, "wrap_pass": self.meta["wrap_pass"], "wrap_agent": self.meta.get("wrap_agent"),
                           "agent_uids": self.meta.get("agent_uids", []), "agent_mode": self.meta.get("agent_mode", "local"), "nonce": base64.b64encode(nonce).decode(), "ct": base64.b64encode(ct).decode()})
        tmp = self.vfile + ".tmp"
        with open(tmp, "w") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
        if os.path.exists(self.vfile):
            bdir = os.path.join(CFG["data"], "backups")
            os.makedirs(bdir, mode=0o700, exist_ok=True)
            day = os.path.join(bdir, "vault-%s.enc" % time.strftime("%Y%m%d"))
            if not os.path.exists(day):
                with open(self.vfile, "rb") as s, open(day, "wb") as d:
                    os.fchmod(d.fileno(), 0o600)
                    d.write(s.read())
                for old in sorted(os.listdir(bdir))[:-14]:
                    os.remove(os.path.join(bdir, old))
            os.replace(self.vfile, self.vfile + ".bak")
        os.replace(tmp, self.vfile)

    def _read_file(self):
        with open(self.vfile) as f:
            return json.load(f)

    def _open(self, b, dek):
        aad = json.dumps({"v": 2}, sort_keys=True).encode()
        try:
            plain = AESGCM(dek).decrypt(base64.b64decode(b["nonce"]), base64.b64decode(b["ct"]), aad)
        except Exception:
            return None
        return json.loads(plain)

    def _load(self, pw):
        b = self._read_file()
        h = b["header"]
        salt = base64.b64decode(h["salt"])
        dek = self._unwrap(self._derive(pw, salt, h), b["wrap_pass"], b"vault-wrap-pass")
        if dek is None:
            return None
        data = self._open(b, dek)
        if data is None:
            return None
        return dek, salt, data, {"wrap_pass": b["wrap_pass"], "wrap_agent": b.get("wrap_agent"), "agent_uids": b.get("agent_uids", []), "agent_mode": b.get("agent_mode", "local")}

    def _throttle(self):
        if time.time() < self.next_try:
            raise VaultError(_("Too many attempts; wait %d s") % int(self.next_try - time.time() + 1), 429)

    def _fail(self):
        self.fails += 1
        self.next_try = time.time() + min(60, 2 ** self.fails)

    def setup(self, pw):
        with self.lock:
            if self.exists():
                raise VaultError(_("The vault already exists"), 409)
            if len(pw) < 12:
                raise VaultError(_("The master passphrase must be at least 12 characters"))
            self.salt = os.urandom(16)
            self.dek = os.urandom(32)
            self.meta = {"wrap_pass": self._wrap(self._derive(pw, self.salt), self.dek, b"vault-wrap-pass"), "wrap_agent": None, "agent_uids": [], "agent_mode": "local"}
            self.data = {"v": 1, "entries": {}, "settings": {"autolock_hours": 0}, "policy": default_policy()}
            self._save()
            self.last_use = time.time()

    def unlock(self, pw):
        with self.lock:
            self._throttle()
            if not self.exists():
                raise VaultError(_("The vault has not been created"), 404)
            r = self._load(pw)
            if not r:
                self._fail()
                raise VaultError(_("Wrong passphrase"), 401)
            self.dek, self.salt, self.data, self.meta = r
            self.data.setdefault("policy", default_policy())
            self.fails = 0
            self.last_use = time.time()

    def verify(self, pw):
        with self.lock:
            self._throttle()
            if not self.unlocked:
                raise VaultError(_("Vault is locked"), 423)
            dek = self._unwrap(self._derive(pw, self.salt), self.meta["wrap_pass"], b"vault-wrap-pass")
            if dek is None or not hmac.compare_digest(dek, self.dek):
                self._fail()
                raise VaultError(_("Wrong passphrase"), 401)
            self.fails = 0

    def do_lock(self):
        with self.lock:
            self.dek = None
            self.data = None

    def _autolock_loop(self):
        while True:
            time.sleep(30)
            with self.lock:
                if self.unlocked:
                    h = float(self.data.get("settings", {}).get("autolock_hours", 0) or 0)
                    if h > 0 and time.time() - self.last_use > h * 3600:
                        self.do_lock()
                        self.audit("system", "autolock")

    def need(self):
        if not self.unlocked:
            raise VaultError(_("Vault is locked"), 423)
        self.last_use = time.time()

    # ---------- audit ----------
    def audit(self, actor, action, name="", extra=""):
        line = json.dumps({"ts": now(), "actor": actor, "action": action, "name": name, "extra": extra[:300]})
        with self.lock:
            try:
                if os.path.exists(self.afile) and os.path.getsize(self.afile) > 5_000_000:
                    os.replace(self.afile, self.afile + ".1")
                with open(self.afile, "a") as f:
                    os.fchmod(f.fileno(), 0o600)
                    f.write(line + "\n")
            except OSError:
                pass

    def audit_tail(self, n=100):
        try:
            with open(self.afile) as f:
                lines = f.readlines()[-n:]
        except OSError:
            return []
        out = []
        for l in lines:
            try:
                out.append(json.loads(l))
            except ValueError:
                pass
        return out[::-1]

    # ---------- entradas ----------
    @staticmethod
    def _meta(name, e):
        return {"name": name, "group": e.get("group", ""), "kind": e.get("kind", "password"), "username": e.get("username", ""),
                "host": e.get("host", ""), "url": e.get("url", ""), "tags": e.get("tags", []), "purpose": e.get("purpose", ""), "has_secret": bool(e.get("secret")),
                "updated": e.get("updated", "")}

    def _view(self):
        """Entries as the readers see them: local ones plus the master's mirror, resolved with the client policy.
        Returns (entries, names that come from the master). Writes always go to data[\"entries\"] (the mirror is read-only)."""
        ents, mir = self.data["entries"], self.data.get("mirror") or {}
        if not mir:
            return ents, set()
        v, src = dict(ents), set()
        for mname, me in mir.items():            # "@master/red/router" is always reachable by its full name
            v[mname] = me
            src.add(mname)
            bare = mname.split("/", 1)[1]
            mode = SYNC.mode_for(bare)
            if mode == "master-first" or (mode == "local-first" and bare not in ents):
                v[bare] = me
                src.add(bare)
        return v, src

    def list(self):
        with self.lock:
            self.need()
            ents, src = self._view()
            return sorted((dict(self._meta(n, e), source="master" if n in src else "local") for n, e in ents.items()), key=lambda m: (m["group"], m["name"]))

    def get(self, name, reveal=False):
        with self.lock:
            self.need()
            e = self._view()[0].get(name)
            if not e:
                raise VaultError(_("Not found: ") + name, 404)
            out = {k: v for k, v in e.items() if k not in ("secret", "history")}
            out["name"] = name
            out["has_secret"] = bool(e.get("secret"))
            out["history_count"] = len(e.get("history", []))
            if reveal:
                out["secret"] = e.get("secret", "")
            return out

    def search(self, q):
        """Find entries by meaning: every word must appear in some non-secret field (name, purpose, tags, host, notes, access...)."""
        words = [w for w in re.split(r"\s+", q.lower().strip()) if w]
        with self.lock:
            self.need()
            out = []
            for n, e in self._view()[0].items():
                hay = " ".join([n] + [str(e.get(k, "")) for k in ("group", "username", "host", "url", "notes", "purpose", "access", "rules")]
                               + e.get("tags", []) + e.get("related", [])).lower()
                if words and all(w in hay for w in words):
                    out.append(self._meta(n, e))
            return sorted(out, key=lambda m: m["name"])

    def cmd_allowed(self, name, cmd):
        """Per-entry command allow/deny lists (a guard rail against mistakes: the caller reports the command name)."""
        with self.lock:
            e = self._view()[0].get(name) or {}
            deny, allow = e.get("deny_cmds", []), e.get("allow_cmds", [])
        if cmd and any(fnmatch.fnmatchcase(cmd, p) for p in deny):
            return False
        if allow and not (cmd and any(fnmatch.fnmatchcase(cmd, p) for p in allow)):
            return False
        return True

    def field(self, name, field):
        with self.lock:
            self.need()
            e = self._view()[0].get(name)
            if not e:
                raise VaultError(_("Not found: ") + name, 404)
            if field not in FIELDS:
                raise VaultError(_("Invalid field"))
            v = e.get(field, "")
            return v if isinstance(v, str) else json.dumps(v)

    def _clean(self, f):
        out = {}
        for k in FIELDS:
            if k not in f or f[k] is None:
                continue
            v = f[k]
            if k in LIST_FIELDS:
                if not isinstance(v, list):
                    raise VaultError(_("%s must be a list") % k)
                out[k] = [str(t)[:60] for t in v][:30]
                continue
            if not isinstance(v, str):
                raise VaultError(_("%s must be text") % k)
            if len(v) > MAXLEN[k]:
                raise VaultError(_("%s too long") % k)
            if k == "kind" and v not in KINDS:
                raise VaultError(_("kind must be one of ") + ", ".join(KINDS))
            out[k] = v
        return out

    def put(self, name, fields, actor):
        if (name or "").startswith("@"):      # an entry of the master: written THROUGH to the master if this client has write there
            try:
                SYNC.write_through(name, fields, actor)
            except vsync.SyncError as e:
                raise VaultError(str(e), e.code)
            return self.get(name)
        if not NAME_RE.match(name or ""):
            raise VaultError(_("Invalid name (lowercase letters, digits, . _ / -)"))
        clean = self._clean(fields)
        with self.lock:
            self.need()
            ents = self.data["entries"]
            old = ents.get(name)
            if old:
                snap = {k: v for k, v in old.items() if k != "history"}
                hist = old.get("history", [])
                hist.insert(0, {"ts": now(), "by": actor, "data": snap})
                new = dict(old)
                new.update(clean)
                new["history"] = hist[:10]
                new["ver"] = old.get("ver", 0) + 1
                action = "update"
            else:
                new = {"kind": "password", "created": now(), "ver": 1}
                new.update(clean)
                action = "create"
            new["updated"] = now()
            ents[name] = new
            self._save()
            changed = ",".join(sorted(clean))
        self.audit(actor, action, name, changed)
        out = self.get(name)
        note = SYNC.after_local_write(name, actor)      # outside the lock: it talks to the master
        if note:
            out["sync"] = note
        return out

    def delete(self, name, actor):
        if (name or "").startswith("@"):
            try:
                SYNC.delete_remote(name, actor)
            except vsync.SyncError as e:
                raise VaultError(str(e), e.code)
            return
        with self.lock:
            self.need()
            l = (self.data.get("sync") or {}).get("link")
            if l and name not in self.data["entries"] and l.get("save") == "master" and "@%s/%s" % (l["hub_name"], name) in (self.data.get("mirror") or {}):
                remote = "@%s/%s" % (l["hub_name"], name)      # the name only exists on the master: delete it there
            else:
                remote = None
        if remote:
            try:
                SYNC.delete_remote(remote, actor)
            except vsync.SyncError as e:
                raise VaultError(str(e), e.code)
            return
        with self.lock:
            self.need()
            if name not in self.data["entries"]:
                raise VaultError(_("Not found: ") + name, 404)
            del self.data["entries"][name]
            self._save()
        self.audit(actor, "delete", name)

    def history(self, name):
        with self.lock:
            self.need()
            e = self.data["entries"].get(name)
            if not e:
                raise VaultError(_("Not found: ") + name, 404)
            return [{"i": i, "ts": h["ts"], "by": h["by"], "fields": sorted(k for k in h["data"] if k in FIELDS)}
                    for i, h in enumerate(e.get("history", []))]

    def restore(self, name, i, actor):
        with self.lock:
            self.need()
            e = self.data["entries"].get(name)
            if not e or not (0 <= i < len(e.get("history", []))):
                raise VaultError(_("Version not found"), 404)
            snap = dict(e["history"][i]["data"])
            hist = e["history"]
            hist.insert(0, {"ts": now(), "by": actor, "data": {k: v for k, v in e.items() if k != "history"}})
            snap["history"] = hist[:10]
            snap["updated"] = now()
            self.data["entries"][name] = snap
            self._save()
        self.audit(actor, "restore", name, "version %d" % i)

    def settings(self):
        with self.lock:
            self.need()
            return dict(self.data.get("settings", {}))

    def set_settings(self, s, actor):
        with self.lock:
            self.need()
            h = float(s.get("autolock_hours", 0) or 0)
            if h < 0 or h > 720:
                raise VaultError(_("autolock_hours must be between 0 and 720"))
            st = self.data.setdefault("settings", {})
            st["autolock_hours"] = h
            if "global_rules" in s:
                gr = str(s.get("global_rules") or "")
                if len(gr) > 4000:
                    raise VaultError(_("%s too long") % "global_rules")
                st["global_rules"] = gr
            self._save()
        self.audit(actor, "settings", "", "autolock_hours=%s" % h)

    def change_pass(self, old, new, actor):
        if len(new) < 12:
            raise VaultError(_("The new passphrase must be at least 12 characters"))
        with self.lock:
            self.verify(old)
            self.salt = os.urandom(16)
            self.meta["wrap_pass"] = self._wrap(self._derive(new, self.salt), self.dek, b"vault-wrap-pass")
            self._save()
        self.audit(actor, "change_passphrase")

    # ---------- agent unlock (service-held key) ----------
    def agent_info(self):
        with self.lock:
            self.need()
            mode = self.meta.get("agent_mode", "local")
            kf = self.kfiles[mode]
            return {"enabled": bool(self.meta.get("wrap_agent")), "uids": self.meta.get("agent_uids", []), "mode": mode,
                    "key_path": kf, "key_present": os.path.exists(kf), "host_dir_ok": os.access(os.path.dirname(self.kfiles["host"]), os.W_OK)}

    def agent_enable(self, pw, uids, actor, mode="local"):
        if mode not in ("local", "host"):
            raise VaultError(_("Invalid mode"))
        if not (isinstance(uids, list) and uids and all(isinstance(u, int) and 0 <= u < 70000 for u in uids)):
            raise VaultError(_("Give at least one valid uid"))
        with self.lock:
            self.verify(pw)
            old_mode = self.meta.get("agent_mode", "local")
            kf = self.kfiles[mode]
            if mode == "host" and not os.access(os.path.dirname(kf), os.W_OK):
                raise VaultError(_("The folder %s is not set up in this container (system configuration missing)") % os.path.dirname(kf))
            key = os.urandom(32)
            tmp = kf + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o400)
            with os.fdopen(fd, "wb") as f:
                f.write(key)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, kf)
            if old_mode != mode:
                self._shred(self.kfiles[old_mode])
            self.meta["wrap_agent"] = self._wrap(key, self.dek, b"vault-wrap-agent")
            self.meta["agent_uids"] = uids
            self.meta["agent_mode"] = mode
            pr = self.data.get("policy", {}).get("principals", {})
            for p in pr.values():
                if any(u in uids for u in p.get("uids", [])):
                    p["unlock"] = True
            self._save()
        self.audit(actor, "agent_enable", "", "uids=%s mode=%s" % (uids, mode))

    @staticmethod
    def _shred(path):
        try:
            size = os.path.getsize(path)
            os.chmod(path, 0o600)
            with open(path, "r+b") as f:
                f.write(b"\0" * size)
                f.flush()
                os.fsync(f.fileno())
            os.remove(path)
        except OSError:
            pass

    def agent_disable(self, pw, actor):
        with self.lock:
            self.verify(pw)
            mode = self.meta.get("agent_mode", "local")
            self.meta["wrap_agent"] = None
            self.meta["agent_uids"] = []
            self.meta["agent_mode"] = "local"
            for p in self.data.get("policy", {}).get("principals", {}).values():
                p.pop("unlock", None)
            self._save()
            self._shred(self.kfiles[mode])
        self.audit(actor, "agent_disable", "", "mode=%s" % mode)

    def agent_allowed(self, uid):
        try:
            return uid in self._read_file().get("agent_uids", [])
        except (OSError, ValueError):
            return False

    def unlock_agent(self, actor):
        with self.lock:
            if self.unlocked:
                return True
            try:
                b = self._read_file()
                w = b.get("wrap_agent")
                if not w:
                    raise VaultError(_("Agent unlock is not enabled"), 409)
                with open(self.kfiles[b.get("agent_mode", "local")], "rb") as f:
                    key = f.read()
            except OSError:
                self.audit(actor, "agent_unlock_fail", "", "key file missing")
                raise VaultError(_("The agent unlock key was not found"), 404)
            dek = self._unwrap(key, w, b"vault-wrap-agent")
            data = self._open(b, dek) if dek else None
            if data is None:
                self.audit(actor, "agent_unlock_fail", "", "invalid key")
                raise VaultError(_("The agent unlock key is not valid"), 401)
            self.dek, self.data = dek, data
            self.salt = base64.b64decode(b["header"]["salt"])
            self.meta = {"wrap_pass": b["wrap_pass"], "wrap_agent": w, "agent_uids": b.get("agent_uids", []), "agent_mode": b.get("agent_mode", "local")}
            self.data.setdefault("policy", default_policy())
            self.last_use = time.time()
        self.audit(actor, "agent_unlock")
        return True

    # ---------- policies ----------
    def principal(self, uid):
        with self.lock:
            if not self.unlocked:
                return None
            for name, p in self.data.get("policy", {}).get("principals", {}).items():
                if uid in p.get("uids", []):
                    return dict(p, name=name)
        return None

    @staticmethod
    def can_read(p, name):
        return bool(p) and any(fnmatch.fnmatchcase(name, pat) for pat in p.get("read", []))

    @staticmethod
    def can_write(p):
        return bool(p) and p.get("write") in ("confirm", True)

    def get_policy(self):
        with self.lock:
            self.need()
            return json.loads(json.dumps(self.data.get("policy") or default_policy()))

    def set_policy(self, pol, actor):
        pr = (pol or {}).get("principals")
        if not isinstance(pr, dict) or len(pr) > 50:
            raise VaultError(_("Invalid policy"))
        clean = {}
        for name, p in pr.items():
            if not re.match(r"^[a-z0-9][a-z0-9_.-]{0,31}$", str(name)):
                raise VaultError(_("Invalid service name: %s") % name)
            uids = p.get("uids", [])
            read = p.get("read", [])
            if not (isinstance(uids, list) and all(isinstance(u, int) and 0 <= u < 70000 for u in uids)):
                raise VaultError(_("Invalid uids in %s") % name)
            if not (isinstance(read, list) and all(isinstance(x, str) and len(x) < 80 for x in read)):
                raise VaultError(_("Invalid read list in %s") % name)
            w = p.get("write", False)
            if w not in (False, True, "confirm"):
                raise VaultError(_("write must be false, true or \"confirm\""))
            clean[name] = {"uids": uids, "read": read, "write": w}
            if p.get("unlock") is True:
                clean[name]["unlock"] = True
        with self.lock:
            self.need()
            self.data["policy"] = {"principals": clean}
            self._save()
        self.audit(actor, "policy", "", "%d services" % len(clean))

    def export_blob(self):
        with open(self.vfile, "rb") as f:
            return f.read()

    def import_entries(self, items, actor):
        n = 0
        for it in items:
            name = it.get("name", "")
            self.put(name, {k: it.get(k) for k in FIELDS if k in it}, actor)
            n += 1
        return n


CORE = Core()
SYNC = vsync.Sync(CORE, FIELDS, VaultError, socket.gethostname()[:40] or "vault", lambda n: bool(NAME_RE.match(n or "")))
SESSIONS = {}
SESS_LOCK = threading.Lock()


def new_session(ip):
    tok = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    with SESS_LOCK:
        SESSIONS[tok] = {"csrf": csrf, "exp": time.time() + CFG["session_minutes"] * 60, "ip": ip}
    return tok, csrf


def get_session(tok):
    with SESS_LOCK:
        now_t = time.time()
        for k in [k for k, v in SESSIONS.items() if v["exp"] < now_t]:
            del SESSIONS[k]
        s = SESSIONS.get(tok)
        if s:
            s["exp"] = now_t + CFG["session_minutes"] * 60
        return s


MIME = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8"}
NETS = [ipaddress.ip_network(n) for n in CFG["allow"]]


class Handler(BaseHTTPRequestHandler):
    kind = "web"
    uid = -1
    server_version = "vaultd"
    sys_version = ""

    def log_message(self, *a):
        pass

    # --- utilidades ---
    def peer(self):
        if self.kind == "cli":
            try:
                pid, uid, gid = struct.unpack("3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
                self.uid = uid
                p = CORE.principal(uid)
                return "cli:%s(uid%d)" % (p["name"] if p else "?", uid)
            except OSError:
                self.uid = -1
                return "cli"
        return "web:%s" % self.client_address[0]

    def send(self, code, body, ctype="application/json", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if self.kind == "web":
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 2_000_000:
            raise VaultError(_("Request body too large"), 413)
        raw = self.rfile.read(n) if n else b"{}"
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            raise VaultError(_("Invalid JSON"))

    def cookie(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "vsess":
                return v
        return ""

    def authed(self, need_csrf):
        if self.kind == "cli":
            return True
        s = get_session(self.cookie())
        if not s:
            raise VaultError(_("Invalid session"), 401)
        if need_csrf and not hmac.compare_digest(self.headers.get("X-CSRF", ""), s["csrf"]):
            raise VaultError(_("Invalid CSRF token"), 403)
        return True

    def handle_one(self, method):
        if self.kind == "web":
            try:
                ip = ipaddress.ip_address(self.client_address[0])
                if not any(ip in n for n in NETS):
                    return self.send(403, {"error": "Origin not allowed"})
            except ValueError:
                return self.send(403, {"error": "Origin not allowed"})
        u = urllib.parse.urlparse(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        path = u.path
        try:
            if path.startswith("/sync/v1/"):
                return self.sync_v1(method, path, q)
            if method == "GET" and not path.startswith("/api/"):
                return self.static(path)
            return self.api(method, path, q)
        except (VaultError, vsync.SyncError) as e:
            return self.send(e.code, {"error": str(e)})
        except Exception as e:  # noqa
            CORE.audit(self.peer(), "error", path, type(e).__name__)
            return self.send(500, {"error": "Error interno"})

    def sync_v1(self, method, path, q):
        """Master side of the vault network. Web port only (the allowed-networks list applies); clients sign every request."""
        if self.kind != "web":
            raise VaultError(_("Route not found"), 404)
        actor = "web:%s" % self.client_address[0]
        n = int(self.headers.get("Content-Length") or 0)
        if n > 100_000:
            raise VaultError(_("Request body too large"), 413)
        raw = self.rfile.read(n) if n else b""
        if path == "/sync/v1/enroll" and method == "POST":
            try:
                d = json.loads(raw or b"{}")
            except ValueError:
                raise VaultError(_("Invalid JSON"))
            r = SYNC.hub_enroll(d)
            CORE.audit(actor, "hub_enroll", r["client_name"], "rights=%s" % json.dumps(r["rights"]))
            return self.send(200, r)
        if path == "/sync/v1/snapshot" and method == "GET":
            try:
                c = SYNC.hub_verify("GET", self.path, raw, self.headers)
            except vsync.SyncError as e:
                CORE.audit(actor, "hub_denied", "", str(e)[:120])
                raise
            r = SYNC.hub_snapshot(c, int(q.get("since", "-1") or -1))
            if not r.get("unchanged"):
                CORE.audit("client:%s" % c["name"], "hub_snapshot", "", "%d entries" % len(r["entries"]))
            return self.send(200, r)
        if path == "/sync/v1/entry" and method in ("PUT", "DELETE"):
            try:
                c = SYNC.hub_verify(method, self.path, raw, self.headers)
            except vsync.SyncError as e:
                CORE.audit(actor, "hub_denied", "", str(e)[:120])
                raise
            if method == "PUT":
                try:
                    d = json.loads(raw or b"{}")
                except ValueError:
                    raise VaultError(_("Invalid JSON"))
                r = SYNC.hub_write(c, d)
            else:
                r = SYNC.hub_delete(c, q.get("name", ""), int(q.get("base_ver", "0") or 0), q.get("force") == "1")
            return self.send(200, r)
        raise VaultError(_("Route not found"), 404)

    def owner_only(self):
        """Web owner session, or root on the local socket."""
        if not (self.kind == "cli" and self.uid == 0):
            self.web_only()

    def static(self, path):
        if self.kind != "web":
            return self.send(404, {"error": "no"})
        name = {"/": "index.html"}.get(path, path.lstrip("/"))
        if name == "i18n.json":
            return self.send(200, json.dumps(ES if LANG == "es" else {}), "application/json")
        if name not in ("index.html", "app.js", "style.css"):
            return self.send(404, {"error": "no encontrado"})
        with open(os.path.join(CFG["web"], name), "rb") as f:
            data = f.read()
        return self.send(200, data, MIME[os.path.splitext(name)[1]])

    def pr(self):
        """Principal de la CLI (None en la web: el propietario puede todo)."""
        if self.kind != "cli":
            return {"name": "owner", "read": ["*"], "write": True}
        if not CORE.unlocked:
            raise VaultError(_("Vault is locked"), 423)
        p = CORE.principal(self.uid)
        if not p:
            raise VaultError(_("This system user has no policy in the vault"), 403)
        return p

    def chk_read(self, name):
        if not CORE.can_read(self.pr(), name):
            CORE.audit(self.peer(), "denied", name, "read")
            raise VaultError(_("No read permission on ") + name, 403)

    def web_only(self):
        if self.kind != "web":
            raise VaultError(_("Web only"), 403)

    def confirm_ok(self, d):
        if self.kind == "cli":
            if not CORE.can_write(self.pr()):
                CORE.audit(self.peer(), "denied", "", "write")
                raise VaultError(_("This service has no write permission"), 403)
            if not str(d.get("user_confirmed", "")).strip():
                raise VaultError(_("CLI writes need the owner's confirmation (--user-confirmed)"), 403)

    def api(self, method, path, q):
        actor = self.peer()
        if path == "/api/status" and method == "GET":
            s = get_session(self.cookie()) if self.kind == "web" else None
            return self.send(200, {"exists": CORE.exists(), "unlocked": CORE.unlocked, "authed": bool(s) or self.kind == "cli",
                                   "csrf": s["csrf"] if s else "", "sync": SYNC.status() if (self.kind == "cli" and CORE.unlocked) else None})
        if path == "/api/setup" and method == "POST":
            if self.kind != "web" and self.uid != 0:
                raise VaultError(_("Setup is done from the web"), 403)
            CORE.setup(str(self.body().get("passphrase", "")))
            CORE.audit(actor, "setup")
            if self.kind == "cli":
                return self.send(200, {"ok": True})
            tok, csrf = new_session(self.client_address[0])
            return self.send(200, {"csrf": csrf}, extra=[("Set-Cookie", "vsess=%s; Path=/; HttpOnly; Secure; SameSite=Strict" % tok)])
        if path == "/api/unlock" and method == "POST":
            if self.kind != "web":
                raise VaultError(_("Unlocking is done from the web"), 403)
            pw = str(self.body().get("passphrase", ""))
            try:
                if CORE.unlocked:
                    CORE.verify(pw)
                else:
                    CORE.unlock(pw)
            except VaultError as e:
                CORE.audit(actor, "unlock_fail", "", str(e))
                raise
            CORE.audit(actor, "unlock")
            tok, csrf = new_session(self.client_address[0])
            return self.send(200, {"csrf": csrf}, extra=[("Set-Cookie", "vsess=%s; Path=/; HttpOnly; Secure; SameSite=Strict" % tok)])
        if path == "/api/unlock-agent" and method == "POST":
            if self.kind != "cli":
                raise VaultError(_("CLI only"), 403)
            if not CORE.agent_allowed(self.uid):
                CORE.audit(actor, "denied", "", "unlock-agent")
                raise VaultError(_("This user may not request agent unlock"), 403)
            CORE.unlock_agent(actor)
            return self.send(200, {"unlocked": True})
        self.authed(need_csrf=(method != "GET"))
        if path == "/api/sync":
            if method == "GET":
                if self.kind == "cli" and self.uid != 0:
                    self.pr()
                return self.send(200, SYNC.status())
            d = self.body()
            op = d.get("op")
            if op in ("push", "adopt"):
                if not (self.kind == "cli" and self.uid == 0):
                    self.confirm_ok(d)
                names = [str(n) for n in d.get("names", [])] or ["*"]
                if op == "push":
                    res = SYNC.push(names, adopt=not d.get("keep_local"), force=bool(d.get("force")), actor=actor)
                else:
                    res = SYNC.adopt(names, force=bool(d.get("force")), actor=actor)
                return self.send(200, {"results": [list(r) for r in res]})
            if op in ("apply", "skip", "now"):      # same rule as any write: the owner (web/root) or a service with write + the owner's confirmation
                if not (self.kind == "cli" and self.uid == 0):
                    self.confirm_ok(d)
                if op == "now":
                    SYNC.sync_now()
                    return self.send(200, SYNC.status())
                return self.send(200, SYNC.apply_pending(actor) if op == "apply" else SYNC.skip_pending(actor))
            self.owner_only()
            if op == "probe":
                return self.send(200, SYNC.probe(str(d.get("url", ""))))
            if op == "link":
                r = SYNC.link(str(d.get("url", "")), str(d.get("passphrase", "")), str(d.get("fingerprint", "")), str(d.get("policy", "local-first")),
                              str(d.get("grant", "read")), d.get("name"))
                CORE.audit(actor, "link", SYNC.status().get("link", {}).get("master", ""))
                return self.send(200, r)
            if op == "unlink":
                CORE.audit(actor, "unlink")
                return self.send(200, SYNC.unlink())
            if op == "policy":
                CORE.audit(actor, "sync_policy", "", json.dumps(d.get("default") or d.get("rules") or {})[:200])
                return self.send(200, SYNC.set_policy(d.get("default"), d.get("rules"), d.get("conflict"), d.get("save")))
            raise VaultError(_("Unknown operation"))
        if path == "/api/hub":
            self.owner_only()
            if method == "GET":
                return self.send(200, SYNC.hub_info())
            d = self.body()
            if d.get("op") == "enable":
                CORE.audit(actor, "hub_enable")
                return self.send(200, SYNC.hub_enable(d.get("name")))
            if d.get("op") == "disable":
                CORE.audit(actor, "hub_disable")
                return self.send(200, SYNC.hub_disable())
            CORE.audit(actor, "hub_admin", "", json.dumps({k: v for k, v in d.items() if k != "passphrase"})[:200])
            return self.send(200, SYNC.hub_admin(d))
        if path == "/api/agent":
            if not (self.kind == "cli" and self.uid == 0 and method == "POST"):
                self.web_only()
            if method == "GET":
                return self.send(200, CORE.agent_info())
            d = self.body()
            if d.get("enable"):
                CORE.agent_enable(str(d.get("passphrase", "")), d.get("uids", [1000]), actor, str(d.get("mode", "local")))
            else:
                CORE.agent_disable(str(d.get("passphrase", "")), actor)
            return self.send(200, CORE.agent_info())
        if path == "/api/lock" and method == "POST":
            CORE.do_lock()
            CORE.audit(actor, "lock")
            return self.send(200, {"ok": True})
        if path == "/api/logout" and method == "POST":
            with SESS_LOCK:
                SESSIONS.pop(self.cookie(), None)
            return self.send(200, {"ok": True}, extra=[("Set-Cookie", "vsess=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict")])
        if path == "/api/entries" and method == "GET":
            p = self.pr()
            return self.send(200, [m for m in CORE.list() if CORE.can_read(p, m["name"])])
        if path == "/api/entry":
            name = q.get("name", "")
            if method == "GET":
                self.chk_read(name)
                reveal = q.get("reveal") == "1"
                e = CORE.get(name, reveal)
                if reveal:
                    CORE.audit(actor, "reveal", name)
                else:
                    CORE.audit(actor, "read", name)
                return self.send(200, e)
            if method == "POST":
                d = self.body()
                self.confirm_ok(d)
                nm = d.get("name") or name
                if self.kind == "cli":
                    CORE.audit(actor, "user_confirmed", nm, str(d.get("user_confirmed"))[:200])
                return self.send(200, CORE.put(nm, d, actor))
            if method == "DELETE":
                d = {"user_confirmed": q.get("user_confirmed", "")}
                self.confirm_ok(d)
                if self.kind == "cli":
                    CORE.audit(actor, "user_confirmed", name, d["user_confirmed"][:200])
                CORE.delete(name, actor)
                return self.send(200, {"ok": True})
        if path == "/api/search" and method == "GET":
            p = self.pr()
            CORE.audit(actor, "search", "", q.get("q", "")[:80])
            return self.send(200, [m for m in CORE.search(q.get("q", "")) if CORE.can_read(p, m["name"])])
        if path == "/api/secret" and method == "GET":
            if self.kind != "cli":
                raise VaultError(_("CLI only"), 403)
            self.chk_read(q.get("name", ""))
            if q.get("use") and not CORE.cmd_allowed(q.get("name", ""), q.get("cmd", "").split(":")[0].strip()):
                CORE.audit(actor, "denied", q.get("name", ""), "command " + q.get("cmd", "")[:60])
                raise VaultError(_("This entry does not allow that command"), 403)
            v = CORE.field(q.get("name", ""), q.get("field", "secret"))
            CORE.audit(actor, "use" if q.get("use") else "reveal", q.get("name", ""), q.get("field", "secret") + " " + q.get("cmd", "")[:80])
            return self.send(200, {"value": v})
        if path == "/api/history" and method == "GET":
            self.chk_read(q.get("name", ""))
            return self.send(200, CORE.history(q.get("name", "")))
        if path == "/api/restore" and method == "POST":
            self.web_only()
            d = self.body()
            CORE.restore(d.get("name", ""), int(d.get("i", -1)), actor)
            return self.send(200, {"ok": True})
        if path == "/api/audit" and method == "GET":
            CORE.need()
            return self.send(200, CORE.audit_tail(min(int(q.get("n", 100)), 500)))
        if path == "/api/policy":
            self.web_only()
            if method == "GET":
                return self.send(200, CORE.get_policy())
            CORE.set_policy(self.body(), actor)
            return self.send(200, CORE.get_policy())
        if path == "/api/settings":
            self.web_only()
            if method == "GET":
                return self.send(200, CORE.settings())
            CORE.set_settings(self.body(), actor)
            return self.send(200, CORE.settings())
        if path == "/api/passphrase" and method == "POST":
            self.owner_only()      # the web owner, or root on the local socket
            d = self.body()
            CORE.change_pass(str(d.get("old", "")), str(d.get("new", "")), actor)
            return self.send(200, {"ok": True})
        if path == "/api/export" and method == "GET":
            self.web_only()
            CORE.need()
            CORE.audit(actor, "export")
            return self.send(200, CORE.export_blob(), "application/octet-stream", [("Content-Disposition", 'attachment; filename="vault-backup.enc"')])
        if path == "/api/import" and method == "POST":
            if self.kind != "web":
                raise VaultError(_("Web only"), 403)
            n = CORE.import_entries(self.body().get("entries", []), actor)
            return self.send(200, {"imported": n})
        if path == "/api/whoami" and method == "GET":
            p = self.pr()
            return self.send(200, {"principal": p["name"], "read": p.get("read", []), "write": p.get("write", False),
                                   "global_rules": CORE.settings().get("global_rules", "")})
        if path == "/api/genpass" and method == "GET":
            n = max(12, min(int(q.get("len", 24)), 128))
            alpha = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_.!#"
            return self.send(200, {"value": "".join(secrets.choice(alpha) for _ in range(n))})
        raise VaultError(_("Route not found"), 404)

    def do_GET(self):
        self.handle_one("GET")

    def do_POST(self):
        self.handle_one("POST")

    def do_DELETE(self):
        self.handle_one("DELETE")

    def do_PUT(self):
        self.handle_one("PUT")


class CliHandler(Handler):
    kind = "cli"


class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def boot_unlock(window=600, poll=5):
    """After start-up, try agent unlock for `window` seconds (a host-held key may take a while to arrive)."""
    end = time.time() + window
    while time.time() < end and not CORE.unlocked:
        try:
            b = CORE._read_file() if CORE.exists() else {}
            if b.get("wrap_agent") and os.path.exists(CORE.kfiles[b.get("agent_mode", "local")]):
                CORE.unlock_agent("system:arranque")
                return
        except (VaultError, OSError, ValueError):
            pass
        time.sleep(poll)


def main():
    sock = CFG["socket"]
    os.makedirs(os.path.dirname(sock), mode=0o750, exist_ok=True)
    if os.path.exists(sock):
        os.remove(sock)
    us = UnixServer(sock, CliHandler)
    os.chmod(sock, 0o660)
    try:
        import grp
        os.chown(sock, -1, grp.getgrnam(CFG["socket_group"]).gr_gid)
    except (KeyError, PermissionError):
        pass
    threading.Thread(target=us.serve_forever, daemon=True).start()
    hs = ThreadingHTTPServer((CFG["bind"], CFG["port"]), Handler)
    hs.daemon_threads = True
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(CFG["cert"], CFG["key"])
    hs.socket = ctx.wrap_socket(hs.socket, server_side=True)
    CORE.audit("system", "start", "", "bind %s:%s" % (CFG["bind"], CFG["port"]))
    threading.Thread(target=boot_unlock, daemon=True).start()
    threading.Thread(target=SYNC.loop, daemon=True).start()
    hs.serve_forever()


if __name__ == "__main__":
    main()
