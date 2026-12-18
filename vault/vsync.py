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
    def __init__(self, core, fields, vault_error, name_default):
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
            return {"rev": rev, "hub_id": self.st()["id"], "hub_name": self.st()["name"], "entries": out}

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
                         "rev": -1, "last_ok": 0, "down_since": 0, "last_error": "", "pending": None, "skipped_rev": None,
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

    def set_policy(self, default=None, rules=None):
        with self.core.lock:
            self.core.need()
            l = self._link()
            if default is not None:
                if default not in MODES:
                    raise SyncError("Policy must be one of: " + ", ".join(MODES))
                l["policy"]["default"] = default
            if rules is not None:
                if not all(v in MODES for v in rules.values()):
                    raise SyncError("Policy must be one of: " + ", ".join(MODES))
                l["policy"]["rules"] = rules
            self.core._save()
        return self.status()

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
                               "mirrored": len(self.core.data.get("mirror", {})), "policy": l["policy"], "last_ok": l.get("last_ok", 0),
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
