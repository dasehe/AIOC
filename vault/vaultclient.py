"""Minimal client (standard library only) to talk to vaultd over its Unix socket.

Use from any service in this container:
    import vaultclient
    pw = vaultclient.get("router/admin", "secret")
    url = vaultclient.resolve("vault://router/admin#username")
    cfg = vaultclient.resolve_text(open("template.conf").read())   # replaces {{vault:name#field}}
The system user running it must have a policy in the vault (the owner edits it in the web UI).
"""
import http.client, json, os, re, socket, time, urllib.parse

SOCK = os.environ.get("VAULT_SOCKET", "/run/vault/vault.sock")
_ES = {}
try:
    with open(os.environ.get("VAULT_CONFIG", "/etc/vault/config.json")) as _f:
        _lang = json.load(_f).get("lang", "en")
    if os.environ.get("VAULT_LANG", _lang) == "es":
        with open(os.path.join(os.path.dirname(os.path.realpath(__file__)), "i18n", "es.json")) as _f:
            _ES = json.load(_f)
except (OSError, ValueError):
    pass


def _(text):
    return _ES.get(text, text)
_REF = re.compile(r"^vault://(@?[a-z0-9][a-z0-9._/-]*)(?:#([a-z]+))?$")
_TPL = re.compile(r"\{\{\s*vault:(@?[a-z0-9][a-z0-9._/-]*)(?:#([a-z]+))?\s*\}\}")


class VaultError(Exception):
    def __init__(self, msg, status=0):
        super().__init__(msg)
        self.status = status


class VaultLocked(VaultError):
    pass


class _Conn(http.client.HTTPConnection):
    def __init__(self, path, timeout=10):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(self.timeout)
        s.connect(self._path)
        self.sock = s


def request(method, path, body=None, sock=None):
    c = _Conn(sock or SOCK)
    try:
        data = json.dumps(body).encode() if body is not None else None
        c.request(method, path, data, {"Content-Type": "application/json"} if data is not None else {})
        r = c.getresponse()
        raw = r.read()
    except (FileNotFoundError, ConnectionRefusedError, PermissionError) as e:
        raise VaultError(_("Cannot open the vault socket (%s): %s") % (sock or SOCK, e))
    finally:
        c.close()
    try:
        obj = json.loads(raw or b"{}")
    except ValueError:
        obj = {"error": raw.decode(errors="replace")}
    if r.status == 423:
        raise VaultLocked(_("The vault is locked: the owner must unlock it in the web UI"), 423)
    if r.status >= 400:
        msg = obj.get("error", "error %d" % r.status)
        # server messages are English at the source; translate them for the CLI user (prefix match keeps the details)
        for k, v in sorted(_ES.items(), key=lambda kv: -len(kv[0])):
            if msg.startswith(k) and "%" not in k:
                msg = v + msg[len(k):]
                break
        raise VaultError(msg, r.status)
    return obj


def status():
    return request("GET", "/api/status")


def wait_unlocked(timeout=0, poll=5):
    """Wait until the owner unlocks the vault (timeout 0 = do not wait)."""
    end = time.time() + timeout
    while True:
        try:
            st = status()
            if st.get("unlocked"):
                return True
        except VaultError:
            pass
        if time.time() >= end:
            return False
        time.sleep(poll)


def get(name, field="secret", use=True, cmd=""):
    q = {"name": name, "field": field}
    if use:
        q["use"] = "1"
    if cmd:
        q["cmd"] = cmd
    return request("GET", "/api/secret?" + urllib.parse.urlencode(q))["value"]


def resolve(ref, cmd=""):
    """'vault://nombre#campo' -> valor (campo por defecto: secret). Cualquier otro texto se devuelve igual."""
    m = _REF.match(ref)
    if not m:
        return ref
    return get(m.group(1), m.group(2) or "secret", cmd=cmd)


def resolve_text(text, cmd=""):
    return _TPL.sub(lambda m: get(m.group(1), m.group(2) or "secret", cmd=cmd), text)
