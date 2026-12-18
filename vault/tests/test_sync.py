#!/usr/bin/env python3
"""Tests for the vault network (master + client). Run: python3 tests/test_sync.py"""
import http.cookiejar, json, os, shutil, socket, ssl, subprocess, sys, tempfile, time, unittest, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
MP, LP = "master-passphrase-1", "client-passphrase-1"


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


class Node:
    def __init__(self, root, name, passphrase):
        self.t = root + "/" + name; os.makedirs(self.t + "/hostkey")
        self.pw = passphrase; self.port = free_port()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", self.t + "/k", "-out", self.t + "/c", "-days", "2",
                        "-subj", "/CN=" + name, "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
        cfg = {"bind": "127.0.0.1", "port": self.port, "allow": ["127.0.0.0/8"], "cert": self.t + "/c", "key": self.t + "/k", "data": self.t + "/data",
               "socket": self.t + "/s.sock", "socket_group": "nogroup-x", "web": ROOT + "/web", "agent_key_host": self.t + "/hostkey/agent.key",
               "agent_user": os.environ.get("USER", "root")}
        json.dump(cfg, open(self.t + "/cfg.json", "w"))
        self.env = {**os.environ, "VAULT_CONFIG": self.t + "/cfg.json", "VAULT_SOCKET": self.t + "/s.sock"}
        self.op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.csrf = ""; self.proc = None

    def start(self):
        self.proc = subprocess.Popen([sys.executable, ROOT + "/vaultd.py"], env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.2).close(); return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("daemon did not start")

    def stop(self):
        if self.proc:
            self.proc.terminate(); self.proc.wait(5); self.proc = None

    def call(self, m, p, b=None):
        r = urllib.request.Request("https://127.0.0.1:%d%s" % (self.port, p), method=m, data=json.dumps(b).encode() if b is not None else None,
                                   headers={"Content-Type": "application/json", "X-CSRF": self.csrf})
        try:
            x = self.op.open(r); return x.status, json.loads(x.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def setup(self):
        c, d = self.call("POST", "/api/setup", {"passphrase": self.pw}); assert c == 200, d; self.csrf = d["csrf"]

    def unlock(self):
        c, d = self.call("POST", "/api/unlock", {"passphrase": self.pw}); assert c == 200, d; self.csrf = d["csrf"]

    def put(self, name, secret, **kw):
        c, d = self.call("POST", "/api/entry", {"name": name, "secret": secret, **kw}); assert c == 200, d

    def secret(self, name):
        c, d = self.call("GET", "/api/entry?name=%s&reveal=1" % name)
        return d.get("secret") if c == 200 else None

    def names(self):
        return sorted(e["name"] for e in self.call("GET", "/api/entries")[1])


class Net(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.m, cls.c = Node(cls.tmp, "master", MP), Node(cls.tmp, "client", LP)
        for n in (cls.m, cls.c):
            n.start(); n.setup()
        cls.m.put("a/one", "s-one", group="a"); cls.m.put("b/two", "s-two", group="b")
        assert cls.m.call("POST", "/api/hub", {"op": "enable", "name": "master"})[0] == 200
        cls.fp = cls.c.call("POST", "/api/sync", {"op": "probe", "url": "127.0.0.1:%d" % cls.m.port})[1]["fp"]

    @classmethod
    def tearDownClass(cls):
        cls.m.stop(); cls.c.stop(); shutil.rmtree(cls.tmp, ignore_errors=True)

    def link(self, **kw):
        body = {"op": "link", "url": "127.0.0.1:%d" % self.m.port, "passphrase": MP, "fingerprint": self.fp, "policy": "local-first", "grant": "read", **kw}
        return self.c.call("POST", "/api/sync", body)

    def status(self):
        return self.c.call("GET", "/api/sync")[1]

    # the tests run in name order and share state on purpose: it is one story
    def test_01_link_refused_with_wrong_passphrase_or_fingerprint(self):
        c, d = self.link(passphrase="wrong-passphrase-xx"); self.assertEqual(c, 401, d)
        c, d = self.link(fingerprint="00" * 32); self.assertEqual(c, 495, d)
        self.assertEqual(self.status()["role"], "standalone")

    def test_02_unsigned_requests_are_refused(self):
        r = urllib.request.Request("https://127.0.0.1:%d/sync/v1/snapshot?since=-1" % self.m.port)
        with self.assertRaises(urllib.error.HTTPError) as e:
            self.m.op.open(r)
        self.assertEqual(e.exception.code, 401)

    def test_03_link_and_mirror(self):
        time.sleep(3)    # the wrong passphrase above started the master's brute-force delay
        c, d = self.link(); self.assertEqual(c, 200, d)
        self.assertEqual(d["link"]["mirrored"], 2)
        self.assertEqual(self.c.secret("@master/a/one"), "s-one")
        self.assertEqual(self.c.secret("a/one"), "s-one")          # local-first: not local, so the master's
        self.assertEqual(self.m.call("GET", "/api/hub")[1]["clients"][0]["rights"], {"all": "read"})

    def test_04_local_first_then_master_first(self):
        self.c.put("a/one", "local-one")
        self.assertEqual(self.c.secret("a/one"), "local-one")
        self.assertEqual(self.c.secret("@master/a/one"), "s-one")
        self.c.call("POST", "/api/sync", {"op": "policy", "default": "master-first"})
        self.assertEqual(self.c.secret("a/one"), "s-one")
        self.c.call("POST", "/api/sync", {"op": "policy", "default": "mirror"})
        self.assertEqual(self.c.secret("a/one"), "local-one")       # mirror: bare names stay local
        self.assertEqual(self.c.secret("b/two"), None)
        self.assertEqual(self.c.secret("@master/b/two"), "s-two")
        self.c.call("POST", "/api/sync", {"op": "policy", "default": "local-first"})

    def test_05_mirror_is_read_only(self):
        c, d = self.c.call("POST", "/api/entry", {"name": "@master/a/one", "secret": "x"}); self.assertEqual(c, 403, d)

    def test_06_changes_arrive(self):
        self.m.put("c/three", "s-three")
        self.c.call("POST", "/api/sync", {"op": "now"})
        self.assertEqual(self.c.secret("@master/c/three"), "s-three")
        self.assertEqual(self.status()["link"]["state"], "ok")

    def test_07_rights_are_enforced_on_the_master(self):
        cid = self.m.call("GET", "/api/hub")[1]["clients"][0]["name"]
        self.m.call("POST", "/api/hub", {"op": "space", "space": "red", "patterns": ["b/*"]})
        self.m.call("POST", "/api/hub", {"op": "grant", "client": cid, "space": "all", "right": "none"})
        self.m.call("POST", "/api/hub", {"op": "grant", "client": cid, "space": "red", "right": "read"})
        self.c.call("POST", "/api/sync", {"op": "now"})
        self.assertEqual(self.status()["link"]["mirrored"], 1)
        self.assertEqual(self.c.secret("@master/a/one"), None)
        self.assertEqual(self.c.secret("@master/b/two"), "s-two")
        self.m.call("POST", "/api/hub", {"op": "grant", "client": cid, "space": "all", "right": "read"})
        self.c.call("POST", "/api/sync", {"op": "now"})

    def test_08_outage_keeps_working_then_asks(self):
        self.m.stop()
        self.c.call("POST", "/api/sync", {"op": "now"})
        s = self.status()["link"]; self.assertEqual(s["state"], "down")
        self.assertEqual(self.c.secret("a/one"), "local-one")
        self.assertEqual(self.c.secret("@master/b/two"), "s-two")   # the local copy still answers
        self.m.start(); self.m.unlock()
        self.m.put("d/four", "s-four")
        self.c.call("POST", "/api/sync", {"op": "now"})
        s = self.status()["link"]; self.assertEqual(s["state"], "pending"); self.assertEqual(s["pending"]["added"], 1)
        self.assertEqual(self.c.secret("@master/d/four"), None)      # held until the owner says yes
        c, d = self.c.call("POST", "/api/sync", {"op": "apply"}); self.assertEqual(c, 200, d)
        self.assertEqual(self.c.secret("@master/d/four"), "s-four")
        self.assertEqual(self.status()["link"]["state"], "ok")

    def test_09_skip_asks_again_on_the_next_change(self):
        self.m.stop(); self.c.call("POST", "/api/sync", {"op": "now"}); self.m.start(); self.m.unlock()
        self.m.put("e/five", "s-five")
        self.c.call("POST", "/api/sync", {"op": "now"})
        self.assertEqual(self.status()["link"]["state"], "pending")
        self.c.call("POST", "/api/sync", {"op": "skip"})
        self.assertEqual(self.status()["link"]["state"], "ok")
        self.assertEqual(self.c.secret("@master/e/five"), None)
        self.c.call("POST", "/api/sync", {"op": "now"})
        self.assertEqual(self.status()["link"]["state"], "ok")       # same master revision: not asked again
        self.m.put("f/six", "s-six"); self.c.call("POST", "/api/sync", {"op": "now"})
        self.assertEqual(self.c.secret("@master/f/six"), "s-six")    # normal operation: applied as it arrives
        self.assertEqual(self.c.secret("@master/e/five"), "s-five")

    def test_10_unlink_removes_the_mirror_only(self):
        c, d = self.c.call("POST", "/api/sync", {"op": "unlink"}); self.assertEqual(c, 200, d)
        self.assertEqual(self.c.secret("@master/a/one"), None)
        self.assertEqual(self.c.secret("a/one"), "local-one")
        self.assertEqual(self.status()["role"], "standalone")


class Write(unittest.TestCase):
    """Two clients that may write to the master."""
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.m, cls.a, cls.b = Node(cls.tmp, "master", MP), Node(cls.tmp, "a", LP), Node(cls.tmp, "b", LP)
        for n in (cls.m, cls.a, cls.b):
            n.start(); n.setup()
        cls.m.call("POST", "/api/hub", {"op": "enable", "name": "master"})
        cls.fp = cls.a.call("POST", "/api/sync", {"op": "probe", "url": "127.0.0.1:%d" % cls.m.port})[1]["fp"]
        for n, g in ((cls.a, "write"), (cls.b, "read")):
            c, d = n.call("POST", "/api/sync", {"op": "link", "url": "127.0.0.1:%d" % cls.m.port, "passphrase": MP, "fingerprint": cls.fp, "policy": "local-first", "grant": g, "name": "client-" + g})
            assert c == 200, d
            n.call("POST", "/api/sync", {"op": "policy", "save": "local"})     # these tests push explicitly

    @classmethod
    def tearDownClass(cls):
        for n in (cls.m, cls.a, cls.b): n.stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def now(self, *nodes):
        for n in nodes: n.call("POST", "/api/sync", {"op": "now"})

    def test_01_push_moves_local_entries_to_the_master(self):
        self.a.put("net/router", "r-1", group="net", username="admin")
        self.a.put("net/switch", "s-1", group="net")
        c, d = self.a.call("POST", "/api/sync", {"op": "push", "names": ["*"]}); self.assertEqual(c, 200, d)
        self.assertEqual({r[0]: r[1] for r in d["results"]}, {"net/router": "pushed", "net/switch": "pushed"})
        self.assertEqual(self.m.secret("net/router"), "r-1")                # it is on the master
        self.assertEqual(self.a.secret("net/router"), "r-1")                # and still usable on a (now the master's copy)
        self.assertEqual(self.a.call("GET", "/api/entry?name=@client-write-master/net/router")[0], 404)  # name uses the master's real name
        self.now(self.b)
        self.assertEqual(self.b.secret("net/router"), "r-1")                # the other client sees it (local-first)

    def test_02_a_read_only_client_cannot_write(self):
        self.b.put("net/x", "x")
        c, d = self.b.call("POST", "/api/sync", {"op": "push", "names": ["net/x"]})
        self.assertEqual(d["results"][0][1], "error"); self.assertIn("no write right", d["results"][0][2])
        c, d = self.b.call("POST", "/api/entry", {"name": "@master/net/router", "secret": "hack"})
        self.assertNotEqual(c, 200)

    def test_03_write_through_to_the_master(self):
        hub = self.a.call("GET", "/api/sync")[1]["link"]["master_name"]
        c, d = self.a.call("POST", "/api/entry", {"name": "@%s/net/router" % hub, "secret": "r-2"}); self.assertEqual(c, 200, d)
        self.assertEqual(self.m.secret("net/router"), "r-2")
        self.assertEqual(self.a.secret("net/router"), "r-2")
        self.now(self.b); self.assertEqual(self.b.secret("net/router"), "r-2")

    def test_04_conflict_is_detected_and_resolved_by_policy(self):
        self.m.put("net/router", "r-owner")                                   # the owner edits on the master meanwhile
        self.a.put("net/router", "r-local-stale")                             # a has a stale local copy
        c, d = self.a.call("POST", "/api/sync", {"op": "push", "names": ["net/router"]})
        self.assertEqual(d["results"][0][1], "conflict")                      # ask (default): nothing overwritten
        self.assertEqual(self.m.secret("net/router"), "r-owner")
        c, d = self.a.call("POST", "/api/sync", {"op": "adopt", "names": ["net/router"]})
        self.assertEqual(d["results"][0][1], "differs")
        c, d = self.a.call("POST", "/api/sync", {"op": "push", "names": ["net/router"], "force": True})
        self.assertEqual(d["results"][0][1], "pushed"); self.assertEqual(self.m.secret("net/router"), "r-local-stale")
        self.a.call("POST", "/api/sync", {"op": "policy", "conflict": "master-wins"})
        self.m.put("net/router", "r-owner-2"); self.a.put("net/router", "r-local-2")
        c, d = self.a.call("POST", "/api/sync", {"op": "push", "names": ["net/router"]})
        self.assertEqual(d["results"][0][1], "master-kept"); self.assertEqual(self.m.secret("net/router"), "r-owner-2")

    def test_05_adopt_drops_identical_local_duplicates(self):
        self.now(self.b)
        self.b.put("net/switch", "s-1", group="net")                          # same content as the master's copy
        c, d = self.b.call("POST", "/api/sync", {"op": "adopt", "names": ["*"]})
        self.assertIn(["net/switch", "adopted", ""], d["results"])

    def test_06_delete_through_to_the_master(self):
        hub = self.a.call("GET", "/api/sync")[1]["link"]["master_name"]
        c, d = self.a.call("DELETE", "/api/entry?name=@%s/net/switch" % hub); self.assertEqual(c, 200, d)
        self.assertEqual(self.m.secret("net/switch"), None)


class Auto(unittest.TestCase):
    """Default behaviour: what you save is also saved in the master."""
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.m, cls.a, cls.b = Node(cls.tmp, "master", MP), Node(cls.tmp, "a", LP), Node(cls.tmp, "b", LP)
        for n in (cls.m, cls.a, cls.b):
            n.start(); n.setup()
        cls.m.call("POST", "/api/hub", {"op": "enable", "name": "master"})
        cls.fp = cls.a.call("POST", "/api/sync", {"op": "probe", "url": "127.0.0.1:%d" % cls.m.port})[1]["fp"]
        for n, g in ((cls.a, "write"), (cls.b, "read")):
            c, d = n.call("POST", "/api/sync", {"op": "link", "url": "127.0.0.1:%d" % cls.m.port, "passphrase": MP, "fingerprint": cls.fp, "policy": "local-first", "grant": g, "name": "client-" + g})
            assert c == 200, d

    @classmethod
    def tearDownClass(cls):
        for n in (cls.m, cls.a, cls.b): n.stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def now(self, *nodes):
        for n in nodes: n.call("POST", "/api/sync", {"op": "now"})

    def test_01_saving_also_saves_in_the_master(self):
        self.assertEqual(self.a.call("GET", "/api/sync")[1]["link"]["save"], "master")
        c, d = self.a.call("POST", "/api/entry", {"name": "net/router", "secret": "r-1", "group": "net"})
        self.assertEqual(c, 200, d); self.assertIn("also saved in the master", d.get("sync", ""))
        self.assertEqual(self.m.secret("net/router"), "r-1")
        self.assertEqual(self.a.call("GET", "/api/sync")[1]["link"]["unsynced"], 0)
        self.now(self.b); self.assertEqual(self.b.secret("net/router"), "r-1")

    def test_02_changing_it_updates_the_master(self):
        self.a.put("net/router", "r-2")
        self.assertEqual(self.m.secret("net/router"), "r-2")
        self.now(self.b); self.assertEqual(self.b.secret("net/router"), "r-2")

    def test_03_deleting_deletes_in_the_master(self):
        c, d = self.a.call("DELETE", "/api/entry?name=net/router"); self.assertEqual(c, 200, d)
        self.assertEqual(self.m.secret("net/router"), None)

    def test_04_without_write_right_it_stays_local_and_is_retried(self):
        c, d = self.b.call("POST", "/api/entry", {"name": "net/b-only", "secret": "bb"})
        self.assertIn("LOCAL only", d.get("sync", "")); self.assertEqual(self.b.secret("net/b-only"), "bb")
        self.assertEqual(self.b.call("GET", "/api/sync")[1]["link"]["unsynced"], 1)
        name = self.m.call("GET", "/api/hub")[1]["clients"]
        cid = [x["name"] for x in name if x["rights"].get("all") == "read"][0]
        self.m.call("POST", "/api/hub", {"op": "grant", "client": cid, "space": "all", "right": "write"})
        self.now(self.b)
        self.assertEqual(self.m.secret("net/b-only"), "bb")
        self.assertEqual(self.b.call("GET", "/api/sync")[1]["link"]["unsynced"], 0)

    def test_05_master_down_keeps_it_local_then_catches_up(self):
        self.m.stop()
        c, d = self.a.call("POST", "/api/entry", {"name": "net/offline", "secret": "oo"})
        self.assertIn("LOCAL only", d.get("sync", "")); self.assertEqual(self.a.secret("net/offline"), "oo")
        self.m.start(); self.m.unlock()
        self.now(self.a)
        self.assertEqual(self.m.secret("net/offline"), "oo")


if __name__ == "__main__":
    unittest.main(verbosity=2)
