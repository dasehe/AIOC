#!/usr/bin/env python3
"""Integration tests for the credential vault (standard library only). Run: python3 tests/test_vault.py"""
import http.cookiejar, json, os, shutil, socket, ssl, subprocess, sys, tempfile, time, unittest, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
PASS = "unit-test-passphrase-1"


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


class Vault(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        t = cls.tmp
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", t + "/k", "-out", t + "/c", "-days", "2", "-subj", "/CN=t",
                        "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
        os.makedirs(t + "/hostkey")
        cls.port = free_port()
        cls.cfg = {"bind": "127.0.0.1", "port": cls.port, "allow": ["127.0.0.0/8"], "cert": t + "/c", "key": t + "/k", "data": t + "/data",
                   "socket": t + "/s.sock", "socket_group": "nogroup-x", "web": ROOT + "/web", "agent_key_host": t + "/hostkey/agent.key",
                   "agent_user": os.environ.get("USER", "root")}
        json.dump(cls.cfg, open(t + "/cfg.json", "w"))
        cls.env = {**os.environ, "VAULT_CONFIG": t + "/cfg.json", "VAULT_SOCKET": t + "/s.sock"}
        cls.start()
        ctx = ssl._create_unverified_context()
        cls.op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        cls.csrf = ""

    @classmethod
    def start(cls):
        cls.proc = subprocess.Popen([sys.executable, ROOT + "/vaultd.py"], env=cls.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", cls.port), 0.2).close(); return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("daemon did not start")

    @classmethod
    def stop(cls):
        cls.proc.terminate(); cls.proc.wait(5)

    @classmethod
    def tearDownClass(cls):
        cls.stop(); shutil.rmtree(cls.tmp, ignore_errors=True)

    def call(self, m, p, b=None, csrf=None):
        r = urllib.request.Request("https://127.0.0.1:%d%s" % (self.port, p), method=m, data=json.dumps(b).encode() if b is not None else None,
                                   headers={"Content-Type": "application/json", "X-CSRF": self.__class__.csrf if csrf is None else csrf})
        try:
            x = self.op.open(r); return x.status, json.loads(x.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def cli(self, *a, inp=None):
        r = subprocess.run([sys.executable, ROOT + "/vault", *a], env=self.env, capture_output=True, text=True, input=inp)
        return r.returncode, r.stdout + r.stderr

    def test_01_setup_and_crypto(self):
        self.assertEqual(self.call("POST", "/api/setup", {"passphrase": "short"})[0], 400)
        c, d = self.call("POST", "/api/setup", {"passphrase": PASS}); self.assertEqual(c, 200); self.__class__.csrf = d["csrf"]
        self.assertEqual(self.call("POST", "/api/entry", {"name": "router/admin", "group": "net", "username": "admin", "secret": "S3cretValue-A"})[0], 200)
        blob = open(self.tmp + "/data/vault.enc").read()
        for needle in ("S3cretValue-A", "router/admin", "admin"):
            self.assertNotIn(needle, blob)

    def test_02_csrf_names_and_reveal(self):
        self.assertEqual(self.call("POST", "/api/entry", {"name": "x/y"}, csrf="bad")[0], 403)
        self.assertEqual(self.call("POST", "/api/entry", {"name": "../etc"})[0], 400)
        self.assertNotIn("secret", self.call("GET", "/api/entry?name=router/admin")[1])
        self.assertEqual(self.call("GET", "/api/entry?name=router/admin&reveal=1")[1]["secret"], "S3cretValue-A")

    def test_03_history_restore(self):
        self.call("POST", "/api/entry", {"name": "router/admin", "secret": "S3cretValue-B"})
        self.assertEqual(len(self.call("GET", "/api/history?name=router/admin")[1]), 1)
        self.call("POST", "/api/restore", {"name": "router/admin", "i": 0})
        self.assertEqual(self.call("GET", "/api/entry?name=router/admin&reveal=1")[1]["secret"], "S3cretValue-A")

    def test_04_cli_exec_set_and_confirmation(self):
        rc, out = self.cli("exec", "-e", "PW=router/admin#secret", "--", "sh", "-c", 'echo "len=${#PW}"'); self.assertEqual((rc, out.strip()), (0, "len=13"))
        rc, out = self.cli("set", "demo/one", "--secret-stdin", "--user-confirmed", "ok", inp="v"); self.assertEqual(rc, 0)
        rc, _ = self.cli("set", "demo/two"); self.assertNotEqual(rc, 0)          # --user-confirmed is mandatory
        rc, out = self.cli("get", "router/admin"); self.assertNotEqual(rc, 0)    # no --reveal, no value
        self.assertNotIn("S3cretValue", out)

    def test_05_policy_and_web_only(self):
        user = self.cfg["agent_user"]
        pol = {"principals": {user: {"uids": [os.getuid()], "read": ["demo/*"], "write": False}}}
        self.assertEqual(self.call("POST", "/api/policy", pol)[0], 200)
        rc, out = self.cli("list"); self.assertIn("demo/one", out); self.assertNotIn("router/admin", out)
        self.assertNotEqual(self.cli("show", "router/admin")[0], 0)
        self.assertNotEqual(self.cli("set", "demo/three", "--user-confirmed", "x")[0], 0)
        self.assertEqual(self.call("POST", "/api/policy", {"principals": {"X!": {"uids": [1], "read": [], "write": False}}})[0], 400)
        pol["principals"][user] = {"uids": [os.getuid()], "read": ["*"], "write": "confirm"}
        self.assertEqual(self.call("POST", "/api/policy", pol)[0], 200)

    def test_06_throttle_lock_and_agent_unlock(self):
        self.assertEqual(self.call("POST", "/api/unlock", {"passphrase": "wrong-passphrase-zz"})[0], 401)
        self.assertEqual(self.call("POST", "/api/unlock", {"passphrase": "wrong-passphrase-yy"})[0], 429)
        time.sleep(3)
        self.assertEqual(self.call("POST", "/api/agent", {"enable": True, "mode": "host", "passphrase": PASS, "uids": [os.getuid()]})[0], 200)
        self.assertEqual(self.call("POST", "/api/lock", {})[0], 200)
        self.assertEqual(self.cli("list")[0], 3)                                  # locked
        rc, out = self.cli("unlock-agent"); self.assertEqual(rc, 0, out)
        self.assertEqual(self.cli("list")[0], 0)

    def test_07_restart_boot_unlock_with_late_key(self):
        key = self.tmp + "/hostkey/agent.key"; saved = open(key, "rb").read()
        self.stop(); os.chmod(key, 0o600); os.remove(key); self.start()
        self.assertEqual(self.cli("list")[0], 3)                                  # key not delivered yet → locked
        with open(key, "wb") as f: f.write(saved)
        for _ in range(30):
            if self.cli("list")[0] == 0: break
            time.sleep(1)
        self.assertEqual(self.cli("list")[0], 0)                                  # unlocked by itself

    def test_08_audit_has_no_values(self):
        log = open(self.tmp + "/data/audit.log").read()
        self.assertIn("agent_unlock", log)
        for needle in ("S3cretValue", PASS):
            self.assertNotIn(needle, log)

    def test_09_i18n_spanish(self):
        env = {**self.env, "VAULT_LANG": "es"}
        r = subprocess.run([sys.executable, ROOT + "/vault", "show", "nope/none"], env=env, capture_output=True, text=True)
        self.assertIn("No existe", r.stderr + r.stdout)

    def test_10_mcp_tools(self):
        def rpc(msgs):
            p = subprocess.run([sys.executable, ROOT + "/vault-mcp"], env=self.env, input="\n".join(json.dumps(m) for m in msgs) + "\n", capture_output=True, text=True, timeout=30)
            return [json.loads(l) for l in p.stdout.splitlines()]
        out = rpc([{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
                   {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                   {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "vault_run", "arguments": {"command": ["sh", "-c", 'echo "pw=$PW"'], "env": {"PW": "router/admin"}}}},
                   {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "vault_set", "arguments": {"name": "demo/gen", "generate_secret": True, "user_confirmed": "yes"}}},
                   {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "vault_set", "arguments": {"name": "demo/nope"}}}])
        names = [t["name"] for t in out[1]["result"]["tools"]]
        self.assertIn("vault_run", names); self.assertFalse([n for n in names if "reveal" in n or n == "vault_get"])   # no tool returns secrets
        run = out[2]["result"]["content"][0]["text"]; self.assertIn("pw=***", run); self.assertNotIn("S3cretValue", run)  # redaction
        self.assertFalse(out[3]["result"]["isError"])
        self.assertTrue(out[4]["result"]["isError"])                                                                      # missing confirmation

    def test_11_purpose_search_rules_and_command_guard(self):
        rc, out = self.cli("set", "router/main", "--group", "net", "--host", "192.168.1.1", "--purpose", "admin of the home router",
                           "--rules", "may read DHCP and port forwards; never reboot", "--access", "REST API https://192.168.1.1/api",
                           "--allow-cmds", "curl,sh", "--deny-cmds", "ssh", "--secret-stdin", "--user-confirmed", "ok", inp="RouterPw-1234")
        self.assertEqual(rc, 0, out)
        rc, out = self.cli("search", "home", "router"); self.assertIn("router/main", out)          # found by meaning, not by name
        rc, out = self.cli("show", "router/main")
        for needle in ("admin of the home router", "never reboot", "REST API"): self.assertIn(needle, out)
        self.assertNotIn("RouterPw-1234", out)
        ok = self.cli("exec", "-e", "PW=router/main", "--", "sh", "-c", "exit 0"); self.assertEqual(ok[0], 0, ok)   # sh is allowed
        bad = self.cli("exec", "-e", "PW=router/main", "--", "ssh", "-V"); self.assertNotEqual(bad[0], 0)           # ssh is forbidden
        other = self.cli("exec", "-e", "PW=router/main", "--", "cat", "/dev/null"); self.assertNotEqual(other[0], 0)  # not in the allow list
        c, d = self.call("POST", "/api/unlock", {"passphrase": PASS}); self.assertEqual(c, 200); self.__class__.csrf = d["csrf"]   # new web session after the restart
        self.call("POST", "/api/settings", {"autolock_hours": 0, "global_rules": "Never open ports to the internet without asking."})
        rc, out = self.cli("status"); self.assertIn("Never open ports", out)                           # the agent sees the owner's rules


if __name__ == "__main__":
    unittest.main(verbosity=2)
