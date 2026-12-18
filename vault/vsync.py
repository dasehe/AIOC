"""Vault network: master (hub) and client (leaf) sync. Imported by vaultd.py.

Everything is kept INSIDE the encrypted vault data (identity key, clients, link, mirror): this module never writes a file.

Master (hub):  enrolment with the master passphrase, per-client rights per space (none/read/write),
               signed snapshot API. Phase 1 serves `read` only.
Client (leaf): pins the master's certificate fingerprint, keeps a read-only mirror of what it may read,
               resolves names with a per-client policy, survives the master being down.
"""
import base64, fnmatch, hashlib, hmac, http.client, json, os, secrets, socket, ssl, threading, time, urllib.parse
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

MODES = ("local-only", "local-first", "master-first", "mirror")
CONFLICT = ("ask", "master-wins", "local-wins", "newest-wins")
SAVE = ("master", "local")   # where a new/changed entry is saved: the master as well (default), or only here
RIGHTS = ("none", "read", "write")
SKEW = 120          # seconds of clock difference tolerated between client and master
INTERVAL = 60       # normal poll period (seconds)
b64 = lambda b: base64.b64encode(b).decode()
unb64 = lambda s: base64.b64decode(s.encode())


class SyncError(Exception):
    def __init__(self, msg, code=400):
        super().__init__(msg)
        self.code = code


class _Pinned(http.client.HTTPSConnection):
    """HTTPS connection that accepts the master's self-signed certificate only if its SHA-256 fingerprint is the pinned one."""

    def __init__(self, host, port, fp, timeout=10):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        super().__init__(host, port, context=ctx, timeout=timeout)
        self.fp = fp
        self.seen = ""

    def connect(self):
        super().connect()
        self.seen = hashlib.sha256(self.sock.getpeercert(binary_form=True)).hexdigest()
        if self.fp and not hmac.compare_digest(self.seen, self.fp):
            self.sock.close()
            raise SyncError("The master's certificate fingerprint changed (expected %s…, got %s…)" % (self.fp[:12], self.seen[:12]), 495)


def parse_url(url):
    u = url.strip()
    if "://" not in u:
        u = "https://" + u
    p = urllib.parse.urlparse(u)
    if not p.hostname:
        raise SyncError("Invalid master address")
    return p.hostname, p.port or 8443


def probe_fp(host, port, timeout=8):
    c = _Pinned(host, port, "", timeout)
    try:
        c.connect()
        return c.seen
    except (OSError, ssl.SSLError) as e:
        raise SyncError("Cannot reach the master at %s:%s (%s)" % (host, port, e), 502)
    finally:
        c.close()


class Sync:
    def __init__(self, core, fields, vault_error, name_default, name_ok=lambda n: True):
        self.name_ok = name_ok
        self.core = core
        self.fields = fields
        self.VE = vault_error
        self.name_default = name_default
        self.nonces = {}
        self.seen = {}          # client_id -> last seen (memory only: no disk write per poll)
        self.lock = threading.RLock()
        self.wake = threading.Event()

    # ------------------------------------------------------------ state
    def st(self):
        """The sync state inside the (unlocked) vault; created on first use."""
        d = self.core.data
        s = d.setdefault("sync", {})
        if "key" not in s:
            k = Ed25519PrivateKey.generate()
            s["key"] = b64(k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
            s["pub"] = b64(k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
            s["id"] = secrets.token_hex(8)
            s["name"] = self.name_default
            self.core._save()
        return s

    def role(self):
        if not self.core.unlocked:
            return "locked"
        s = self.core.data.get("sync", {})
        r = []
        if s.get("hub", {}).get("enabled"):
            r.append("master")
        if s.get("link"):
            r.append("client")
        return "+".join(r) or "standalone"

    # ------------------------------------------------------------ MASTER
    def hub_enable(self, name=None):
        with self.core.lock:
            self.core.need()
            s = self.st()
            h = s.setdefault("hub", {"enabled": False, "clients": {}, "spaces": {}})
            h["enabled"] = True
            h.setdefault("spaces", {}).setdefault("all", ["*"])
            if name:
                s["name"] = str(name)[:40]
            self.core._save()
        return self.hub_info()

    def hub_disable(self):
        with self.core.lock:
            self.core.need()
            self.st().setdefault("hub", {})["enabled"] = False
            self.core._save()
        return self.hub_info()

    def _hub(self):
        h = self.st().get("hub", {})
        if not h.get("enabled"):
            raise SyncError("This vault is not a master", 404)
        return h

    def hub_info(self):
        with self.core.lock:
            self.core.need()
            s = self.st()
            h = s.get("hub", {})
            return {"enabled": bool(h.get("enabled")), "id": s["id"], "name": s["name"], "spaces": h.get("spaces", {}),
                    "clients": [{"id": cid, "name": c["name"], "rights": c.get("rights", {}), "created": c.get("created", ""),
                                 "last_seen": self.seen.get(cid) and time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(self.seen[cid])) or c.get("last_seen", "")}
                                for cid, c in sorted(h.get("clients", {}).items(), key=lambda kv: kv[1]["name"])]}

    def hub_admin(self, d):
        """Owner operations: space, grant, remove."""
        op = d.get("op")
        with self.core.lock:
            self.core.need()
            h = self._hub()
            if op == "space":
                nm = str(d.get("space", "")).strip()
                pats = [str(p).strip() for p in d.get("patterns", []) if str(p).strip()]
                if not nm or not pats or not all(c.isalnum() or c in "-_" for c in nm):
                    raise SyncError("Give a space name (letters, digits, - _) and at least one name pattern (e.g. red/*)")
                h["spaces"][nm] = pats
            elif op == "delspace":
                h["spaces"].pop(str(d.get("space", "")), None)
                for c in h["clients"].values():
                    c.get("rights", {}).pop(str(d.get("space", "")), None)
            elif op == "grant":
                c = self._find_client(h, d.get("client", ""))
                sp, right = str(d.get("space", "")), d.get("right")
                if sp not in h["spaces"]:
                    raise SyncError("Unknown space: %s" % sp)
                if right not in RIGHTS:
                    raise SyncError("Right must be one of: " + ", ".join(RIGHTS))
                c.setdefault("rights", {})[sp] = right
            elif op == "remove":
                cid = self._find_client(h, d.get("client", ""), want_id=True)
                del h["clients"][cid]
            else:
                raise SyncError("Unknown operation")
            self.core._save()
        return self.hub_info()

    @staticmethod
    def _find_client(h, ref, want_id=False):
        for cid, c in h["clients"].items():
            if ref in (cid, c["name"]):
                return cid if want_id else c
        raise SyncError("Unknown client: %s" % ref, 404)

    def hub_enroll(self, body):
        """Called with the OWNER's master passphrase: the passphrase is the authorisation (and the owner may grant rights right away)."""
        with self.core.lock:
            self.core.need()
            self.core.verify(str(body.get("passphrase", "")))      # throttled, same as the web login
            h = self._hub()
            s = self.st()
            name = "".join(ch for ch in str(body.get("name", "client")) if ch.isalnum() or ch in "-_.")[:40] or "client"
            pub = str(body.get("pub", ""))
            try:
                Ed25519PublicKey.from_public_bytes(unb64(pub))
            except Exception:
                raise SyncError("Invalid client key")
            cid = next((k for k, c in h["clients"].items() if c["pub"] == pub), None)
            if not cid:
                cid = secrets.token_hex(8)
                taken = {c["name"] for c in h["clients"].values()}
                base, n = name, 2
                while name in taken:
                    name, n = "%s-%d" % (base, n), n + 1
                h["clients"][cid] = {"name": name, "pub": pub, "rights": {}, "created": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
            c = h["clients"][cid]
            for sp, right in (body.get("grant") or {}).items():
                if sp in h["spaces"] and right in RIGHTS:
                    c["rights"][sp] = right
            self.core._save()
            return {"client_id": cid, "client_name": c["name"], "hub_id": s["id"], "hub_name": s["name"], "rights": c["rights"]}

    def hub_verify(self, method, pathq, body, headers):
        """Check the signed request and return the client record (raises 401)."""
        cid, ts, nonce, sig = (headers.get(k, "") for k in ("X-Vault-Client", "X-Vault-Ts", "X-Vault-Nonce", "X-Vault-Sig"))
        try:
            tsi = int(ts)
        except ValueError:
            raise SyncError("Bad timestamp", 401)
        now = time.time()
        if abs(now - tsi) > SKEW:
            raise SyncError("Clock difference too large (check the time on both containers)", 401)
        with self.lock:
            for k in [k for k, t in self.nonces.items() if t < now - 2 * SKEW]:
                del self.nonces[k]
            if nonce in self.nonces or len(nonce) < 8:
                raise SyncError("Replayed request", 401)
            self.nonces[nonce] = now
        with self.core.lock:
            self.core.need()
            h = self._hub()
            c = h["clients"].get(cid)
            if not c:
                raise SyncError("Unknown client (removed from the master?)", 401)
            msg = "\n".join([method, pathq, ts, nonce, hashlib.sha256(body).hexdigest()]).encode()
            try:
                Ed25519PublicKey.from_public_bytes(unb64(c["pub"])).verify(unb64(sig), msg)
            except Exception:
                raise SyncError("Bad signature", 401)
            self.seen[cid] = now
            return dict(c, id=cid)

    @staticmethod
    def right_for(h, client, name):
        best = "none"
        for sp, right in client.get("rights", {}).items():
            if any(fnmatch.fnmatchcase(name, p) for p in h["spaces"].get(sp, [])):
                if RIGHTS.index(right) > RIGHTS.index(best):
                    best = right
        return best

    def hub_snapshot(self, client, since):
        with self.core.lock:
            self.core.need()
            h = self._hub()
            rev = self.core.data.get("rev", 0)
            if since == rev:
                return {"unchanged": True, "rev": rev}
            out = {}
            for n, e in self.core.data["entries"].items():
                if self.right_for(h, client, n) in ("read", "write"):
                    out[n] = {k: e[k] for k in self.fields if k in e}
                    out[n]["updated"] = e.get("updated", "")
                    out[n]["ver"] = e.get("ver", 0)
            return {"rev": rev, "hub_id": self.st()["id"], "hub_name": self.st()["name"], "entries": out}

    def hub_write(self, client, d):
        """A client with `write` on the space creates/updates an entry. Optimistic concurrency: base_ver must be the master's current version."""
        name = str(d.get("name", ""))
        with self.core.lock:
            self.core.need()
            h = self._hub()
            if not self.name_ok(name):
                raise SyncError("Invalid name (lowercase letters, digits, . _ / -)")
            if self.right_for(h, client, name) != "write":
                raise SyncError("This client has no write right on %s (grant it on the master)" % name, 403)
            cur = self.core.data["entries"].get(name)
            cur_ver = cur.get("ver", 0) if cur else 0
            if int(d.get("base_ver", 0)) != cur_ver and not d.get("force"):
                raise SyncError(json.dumps({"conflict": True, "ver": cur_ver, "updated": (cur or {}).get("updated", ""), "exists": bool(cur)}), 409)
            fields = {k: v for k, v in (d.get("fields") or {}).items() if k in self.fields}
            e = self.core.put(name, fields, "client:%s" % client["name"])
            return {"ver": self.core.data["entries"][name].get("ver", 0), "name": e["name"]}

    def hub_delete(self, client, name, base_ver, force=False):
        with self.core.lock:
            self.core.need()
            h = self._hub()
            if self.right_for(h, client, name) != "write":
                raise SyncError("This client has no write right on %s" % name, 403)
            cur = self.core.data["entries"].get(name)
            if not cur:
                return {"deleted": False}
            if base_ver != cur.get("ver", 0) and not force:
                raise SyncError(json.dumps({"conflict": True, "ver": cur.get("ver", 0), "updated": cur.get("updated", ""), "exists": True}), 409)
            self.core.delete(name, "client:%s" % client["name"])
            return {"deleted": True}

    # ------------------------------------------------------------ CLIENT
    def _link(self):
        l = self.core.data.get("sync", {}).get("link")
        if not l:
            raise SyncError("This vault is not linked to a master", 404)
        return l

    def _call(self, link, method, path, body=None, timeout=10):
        s = self.st()
        raw = json.dumps(body).encode() if body is not None else b""
        ts, nonce = str(int(time.time())), secrets.token_hex(8)
        msg = "\n".join([method, path, ts, nonce, hashlib.sha256(raw).hexdigest()]).encode()
        sig = Ed25519PrivateKey.from_private_bytes(unb64(s["key"])).sign(msg)
        c = _Pinned(link["host"], link["port"], link["fp"], timeout)
        try:
            c.request(method, path, body=raw or None, headers={"X-Vault-Client": link["client_id"], "X-Vault-Ts": ts, "X-Vault-Nonce": nonce,
                                                                "X-Vault-Sig": b64(sig), "Content-Type": "application/json"})
            r = c.getresponse()
            data = json.loads(r.read() or b"{}")
        except SyncError:
            raise
        except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as e:
            raise SyncError("Master unreachable: %s" % (e,), 502)
        finally:
            c.close()
        if r.status != 200:
            raise SyncError(data.get("error", "Master answered %d" % r.status), r.status)
        return data

    def probe(self, url):
        host, port = parse_url(url)
        return {"host": host, "port": port, "fp": probe_fp(host, port)}

    def link(self, url, passphrase, fingerprint, policy="local-first", grant="read", name=None):
        host, port = parse_url(url)
        if policy not in MODES:
            raise SyncError("Policy must be one of: " + ", ".join(MODES))
        with self.core.lock:
            self.core.need()
            s = self.st()
            if s.get("link"):
                raise SyncError("Already linked: run `vault unlink` first")
        seen = probe_fp(host, port)
        if not fingerprint or not hmac.compare_digest(seen.lower(), fingerprint.lower().replace(":", "")):
            raise SyncError("The certificate fingerprint does not match the one you confirmed", 495)
        c = _Pinned(host, port, seen, 15)
        body = {"passphrase": passphrase, "name": name or s["name"], "pub": s["pub"], "grant": {"all": grant} if grant in ("read", "write") else {}}
        try:
            c.request("POST", "/sync/v1/enroll", body=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
            r = c.getresponse()
            data = json.loads(r.read() or b"{}")
        except (OSError, ssl.SSLError, ValueError) as e:
            raise SyncError("Cannot reach the master: %s" % (e,), 502)
        finally:
            c.close()
        if r.status != 200:
            raise SyncError(data.get("error", "The master refused (%d)" % r.status), r.status)
        with self.core.lock:
            s["link"] = {"host": host, "port": port, "fp": seen, "hub_id": data["hub_id"], "hub_name": data["hub_name"],
                         "client_id": data["client_id"], "client_name": data["client_name"], "policy": {"default": policy, "rules": {}},
                         "rev": -1, "last_ok": 0, "down_since": 0, "last_error": "", "pending": None, "skipped_rev": None, "save": "master", "unsynced": [],
                         "linked": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
            self.core._save()
        self.sync_now(initial=True)
        return self.status()

    def unlink(self):
        with self.core.lock:
            self.core.need()
            s = self.st()
            s.pop("link", None)
            self.core.data.pop("mirror", None)
            self.core._save()
        return self.status()

    def set_policy(self, default=None, rules=None, conflict=None, save=None):
        with self.core.lock:
            self.core.need()
            l = self._link()
            if default is not None:
                if default not in MODES:
                    raise SyncError("Policy must be one of: " + ", ".join(MODES))
                l["policy"]["default"] = default
            if save is not None:
                if save not in SAVE:
                    raise SyncError("Save mode must be one of: " + ", ".join(SAVE))
                l["save"] = save
            if conflict is not None:
                if conflict not in CONFLICT:
                    raise SyncError("Conflict mode must be one of: " + ", ".join(CONFLICT))
                l["conflict"] = conflict
            if rules is not None:
                if not all(v in MODES for v in rules.values()):
                    raise SyncError("Policy must be one of: " + ", ".join(MODES))
                l["policy"]["rules"] = rules
            self.core._save()
        return self.status()

    # -- writing to the master (needs `write` on the master for that name)
    def _remote_err(self, e):
        """409 bodies are JSON conflict descriptions."""
        if e.code == 409:
            try:
                return json.loads(str(e))
            except ValueError:
                return {"conflict": True}
        return None

    def _put_remote(self, l, name, fields, base_ver, force=False):
        return self._call(l, "PUT", "/sync/v1/entry", {"name": name, "fields": fields, "base_ver": base_ver, "force": force})

    def push(self, names, adopt=True, force=False, actor="system", refresh=True):
        """Copy local entries to the master. Default: the master copy replaces the local one (`adopt`), so every container sees one version."""
        results = []
        with self.core.lock:
            self.core.need()
            l = self._link()
            hub = l["hub_name"]
            if names == ["*"]:
                names = sorted(self.core.data["entries"])
            mode = l.get("conflict", "ask")
        for n in names:
            with self.core.lock:
                e = self.core.data["entries"].get(n)
                m = (self.core.data.get("mirror") or {}).get("@%s/%s" % (hub, n))
            if not e:
                results.append((n, "skipped", "no such local entry"))
                continue
            fields = {k: e[k] for k in self.fields if k in e}
            base = m.get("ver", 0) if m else 0
            try:
                self._put_remote(l, n, fields, base, force)
                res = ("pushed", "")
            except SyncError as ex:
                c = self._remote_err(ex)
                if c is None:
                    results.append((n, "error", str(ex)))
                    continue
                pick = mode
                if pick == "newest-wins":
                    pick = "local-wins" if (e.get("updated", "") > c.get("updated", "")) else "master-wins"
                if pick == "local-wins":
                    try:
                        self._put_remote(l, n, fields, base, True)
                        res = ("pushed", "conflict resolved: yours won")
                    except SyncError as ex2:
                        results.append((n, "error", str(ex2)))
                        continue
                elif pick == "master-wins":
                    res = ("master-kept", "conflict resolved: the master's version won")
                else:
                    results.append((n, "conflict", "the master has a different version (ver %s). Decide: push --force (yours wins) or adopt --force (master's wins)" % c.get("ver")))
                    continue
            if adopt:
                with self.core.lock:
                    if self.core.data["entries"].get(n) is not None:
                        del self.core.data["entries"][n]
                        self.core._save()
            results.append((n,) + res)
            self.core.audit(actor, "push", n, res[0])
        self._refresh_if_quiet(refresh)
        return results

    def _refresh_if_quiet(self, refresh=True):
        """Pull right after our own write, but never swallow a decision the owner still has to make (outage recovery / pending changes)."""
        with self.core.lock:
            l = self.core.data.get("sync", {}).get("link") or {}
            quiet = not l.get("down_since") and not l.get("pending")
        if refresh and quiet:
            self.sync_now(initial=True)

    def adopt(self, names, force=False, actor="system"):
        """Drop local entries that are identical to the master's copy (or, with force, whatever differs) so the master version is the one in use."""
        out = []
        with self.core.lock:
            self.core.need()
            l = self._link()
            hub = l["hub_name"]
            ents, mir = self.core.data["entries"], self.core.data.get("mirror") or {}
            if names == ["*"]:
                names = sorted(n for n in ents if "@%s/%s" % (hub, n) in mir)
            for n in names:
                m = mir.get("@%s/%s" % (hub, n))
                e = ents.get(n)
                if not e or not m:
                    out.append((n, "skipped", "not both local and on the master"))
                    continue
                same = all(e.get(k, "" if k not in ("tags", "related", "allow_cmds", "deny_cmds") else []) == m.get(k, "" if k not in ("tags", "related", "allow_cmds", "deny_cmds") else []) for k in self.fields)
                if same or force:
                    del ents[n]
                    out.append((n, "adopted", "" if same else "different: the master's version replaced yours"))
                    self.core.audit(actor, "adopt", n, "same" if same else "forced")
                else:
                    out.append((n, "differs", "local and master differ: keep yours with push --force, or take the master's with adopt --force"))
            self.core._save()
        return out

    def autosave_wanted(self, name):
        l = self.core.data.get("sync", {}).get("link")
        return bool(l) and l.get("save", "local") == "master" and self.mode_for(name) in ("local-first", "master-first")

    def after_local_write(self, name, actor):
        """Called after a bare-name entry was saved locally: also save it in the master (default). Never raises: a failure keeps the local copy and is reported."""
        if not self.autosave_wanted(name):
            return ""
        try:
            n, st, note = self.push([name], adopt=True, actor=actor)[0]
        except SyncError as e:
            st, note = "error", str(e)
        except Exception as e:   # noqa
            st, note = "error", type(e).__name__
        with self.core.lock:
            l = self.core.data.get("sync", {}).get("link")
            if l is not None:
                un = [x for x in l.get("unsynced", []) if x != name]
                if st not in ("pushed", "master-kept"):
                    un.append(name)
                l["unsynced"] = un
                self.core._save()
        if st in ("pushed", "master-kept"):
            return "also saved in the master"
        return "kept LOCAL only (%s): %s" % (st, note or "master unreachable; it is retried automatically")

    def retry_unsynced(self):
        with self.core.lock:
            l = self.core.data.get("sync", {}).get("link")
            names = [n for n in (l or {}).get("unsynced", []) if n in self.core.data["entries"]] if l else []
        if not names or not self.autosave_wanted(names[0]):
            return
        try:
            res = self.push(names, adopt=True, actor="system:retry", refresh=False)
        except SyncError:
            return
        with self.core.lock:
            l = self.core.data["sync"]["link"]
            l["unsynced"] = [n for (n, st, _x) in res if st not in ("pushed", "master-kept")]
            self.core._save()

    def write_through(self, name, fields, actor):
        """Writing to @master/name updates the master (if this client has write there) and refreshes the mirror."""
        with self.core.lock:
            self.core.need()
            l = self._link()
            pre = "@%s/" % l["hub_name"]
            if not name.startswith(pre):
                raise SyncError("Unknown master: use @%s/name" % l["hub_name"], 404)
            bare = name[len(pre):]
            m = (self.core.data.get("mirror") or {}).get(name)
            base = m.get("ver", 0) if m else 0
        try:
            r = self._put_remote(l, bare, {k: v for k, v in fields.items() if k in self.fields}, base)
        except SyncError as ex:
            if self._remote_err(ex) is not None:
                raise SyncError("Conflict: the master's copy changed since your last sync. Run `vault sync now`, review and retry.", 409)
            raise
        self.core.audit(actor, "write_master", bare, "ver %s" % r.get("ver"))
        self._refresh_if_quiet()
        return self.core._view()[0].get(name) and name

    def delete_remote(self, name, actor):
        with self.core.lock:
            self.core.need()
            l = self._link()
            pre = "@%s/" % l["hub_name"]
            bare = name[len(pre):]
            m = (self.core.data.get("mirror") or {}).get(name)
            base = m.get("ver", 0) if m else 0
        try:
            self._call(l, "DELETE", "/sync/v1/entry?name=%s&base_ver=%d" % (urllib.parse.quote(bare), base))
        except SyncError as ex:
            if self._remote_err(ex) is not None:
                raise SyncError("Conflict: the master's copy changed since your last sync. Run `vault sync now`, review and retry.", 409)
            raise
        self.core.audit(actor, "delete_master", bare)
        self._refresh_if_quiet()

    # -- resolution (used by Core._view)
    def mode_for(self, bare):
        l = self.core.data.get("sync", {}).get("link")
        if not l:
            return "local-only"
        for pat, m in l["policy"].get("rules", {}).items():
            if fnmatch.fnmatchcase(bare, pat):
                return m
        return l["policy"].get("default", "local-first")

    @staticmethod
    def entry_digest(e):
        return hashlib.sha256(json.dumps(e, sort_keys=True).encode()).hexdigest()

    def _diff(self, new_entries, hub_name):
        cur = self.core.data.get("mirror", {})
        pre = "@%s/" % hub_name
        new = {pre + n: e for n, e in new_entries.items()}
        added = [n for n in new if n not in cur]
        removed = [n for n in cur if n not in new]
        changed = [n for n in new if n in cur and self.entry_digest(new[n]) != self.entry_digest(cur[n])]
        return new, added, changed, removed

    def sync_now(self, initial=False):
        """One poll. Normal operation applies changes as they arrive; after an outage the first batch is held for the owner's decision."""
        if not self.core.unlocked:
            return
        with self.lock:
            with self.core.lock:
                l = self.core.data.get("sync", {}).get("link")
                if not l:
                    return
                since = l.get("rev", -1)
            try:
                snap = self._call(l, "GET", "/sync/v1/snapshot?since=%d" % since)
            except SyncError as e:
                with self.core.lock:
                    if self.core.unlocked and self.core.data.get("sync", {}).get("link"):
                        l = self.core.data["sync"]["link"]
                        if not l.get("down_since") and e.code in (502, 495):
                            l["down_since"] = time.time()
                            self.core.audit("system", "sync_down", "", str(e)[:200])
                        l["last_error"] = str(e)[:200]
                        self.core._save()
                return
            with self.core.lock:
                if not self.core.unlocked:
                    return
                l = self.core.data["sync"]["link"]
                was_down = bool(l.get("down_since"))
                l["down_since"] = 0
                l["last_error"] = ""
                l["last_ok"] = time.time()
                if not snap.get("unchanged"):
                    new, added, changed, removed = self._diff(snap["entries"], l["hub_name"])
                    if added or changed or removed:
                        if (was_down or l.get("pending")) and not initial and self.core.data.get("mirror"):
                            l["pending"] = {"rev": snap["rev"], "entries": new, "added": added, "changed": changed, "removed": removed}
                            self.core.audit("system", "sync_pending", "", "+%d ~%d -%d" % (len(added), len(changed), len(removed)))
                        else:
                            self.core.data["mirror"] = new
                            l["rev"] = snap["rev"]
                            l["pending"] = None
                            self.core.audit("system", "sync_apply", "", "+%d ~%d -%d" % (len(added), len(changed), len(removed)))
                    else:
                        l["rev"] = snap["rev"]
                        l["pending"] = None
                self.core._save()
        try:
            self.retry_unsynced()
        except Exception:   # noqa
            pass

    def apply_pending(self, actor):
        with self.core.lock:
            self.core.need()
            l = self._link()
            p = l.get("pending")
            if not p:
                raise SyncError("Nothing pending")
            self.core.data["mirror"] = p["entries"]
            l["rev"] = p["rev"]
            l["pending"] = None
            self.core._save()
        self.core.audit(actor, "sync_apply_pending", "", "+%d ~%d -%d" % (len(p["added"]), len(p["changed"]), len(p["removed"])))
        return self.status()

    def skip_pending(self, actor):
        with self.core.lock:
            self.core.need()
            l = self._link()
            p = l.get("pending")
            if not p:
                raise SyncError("Nothing pending")
            l["skipped_rev"] = p["rev"]
            l["rev"] = p["rev"]      # do not ask again until the master changes once more
            l["pending"] = None
            self.core._save()
        self.core.audit(actor, "sync_skip_pending")
        return self.status()

    def status(self):
        with self.core.lock:
            if not self.core.unlocked:
                return {"role": "locked"}
            s = self.core.data.get("sync", {})
            l = s.get("link")
            out = {"role": self.role()}
            if s.get("hub", {}).get("enabled"):
                out["hub"] = {"name": s["name"], "clients": len(s["hub"].get("clients", {}))}
            if l:
                p = l.get("pending")
                state = "pending" if p else ("down" if l.get("down_since") else "ok")
                out["link"] = {"master": "%s:%s" % (l["host"], l["port"]), "master_name": l["hub_name"], "client": l["client_name"], "state": state,
                               "mirrored": len(self.core.data.get("mirror", {})), "policy": l["policy"], "conflict": l.get("conflict", "ask"), "save": l.get("save", "local"), "unsynced": len(l.get("unsynced", [])), "last_ok": l.get("last_ok", 0),
                               "down_since": l.get("down_since", 0), "last_error": l.get("last_error", ""),
                               "pending": {"added": len(p["added"]), "changed": len(p["changed"]), "removed": len(p["removed"])} if p else None}
            return out

    # ------------------------------------------------------------ loop
    def loop(self):
        while True:
            self.wake.wait(INTERVAL)
            self.wake.clear()
            try:
                self.sync_now()
            except Exception:       # never let the thread die
                pass
