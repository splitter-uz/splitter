"""Cluster mode: snapshot, encryption, leader election and exposure planning (no cluster needed)."""
import os, shutil, sys, tempfile, time, types, unittest

os.environ.setdefault("SPLITTER_SIMULATE", "1")
os.environ.setdefault("SPLITTER_DATA_DIR", tempfile.mkdtemp())
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
import cluster, config, expose  # noqa: E402


class MemStore:
    """Compare-and-swap store shared by the fake replicas."""
    service, ns = "splitter", "default"

    def __init__(self):
        self.rec, self.ver, self.blobs = None, 0, {}

    def addrs(self): return ["10.0.0.1"]
    def read(self): return (dict(self.rec), self.ver) if self.rec else (None, None)

    def write(self, rec, version):
        if version != (self.ver if self.rec else None):
            raise cluster.Conflict("out of sequence")
        self.rec, self.ver = dict(rec), self.ver + 1

    def put(self, gen, digest, blob):
        self.blobs[f"s{gen}"] = blob
        return f"s{gen}"

    def get(self, ref): return self.blobs[ref]
    def prune(self, keep): pass


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.saved = {k: getattr(config, k) for k in ("DATA_DIR", "SSL_DIR", "ACL_CONF_DIR", "STREAM_CONF_DIR", "ERROR_PAGES_DIR", "ERROR_PAGES_NGINX_DIR", "WAF_MODSEC_DIR")}
        self.conf_dir, self.le, self.mode, self.node = cluster.HTTP_CONF_DIR, cluster.LE_DIR, cluster.MODE, cluster.NODE_ID
        self.st = dict(cluster._state)
        cluster.MODE = "swarm"
        cluster._store = MemStore()
        self.use("a")

    def tearDown(self):
        for k, v in self.saved.items():
            setattr(config, k, v)
        cluster.HTTP_CONF_DIR, cluster.LE_DIR, cluster.MODE, cluster.NODE_ID = self.conf_dir, self.le, self.mode, self.node
        cluster._state.clear(); cluster._state.update(self.st)
        cluster._store = cluster._app = None
        shutil.rmtree(self.dir)

    def use(self, node):
        """Point the module at another replica's private filesystem."""
        root = os.path.join(self.dir, node)
        for k, d in (("DATA_DIR", "data"), ("SSL_DIR", "ssl"), ("ACL_CONF_DIR", "acl"), ("STREAM_CONF_DIR", "stream.d"), ("WAF_MODSEC_DIR", "modsec")):
            setattr(config, k, os.path.join(root, d)); os.makedirs(getattr(config, k), exist_ok=True)
        config.ERROR_PAGES_DIR = os.path.join(config.DATA_DIR, "error_pages")
        config.ERROR_PAGES_NGINX_DIR = os.path.join(config.DATA_DIR, "error_pages_nginx")
        cluster.HTTP_CONF_DIR, cluster.LE_DIR = os.path.join(root, "conf.d"), os.path.join(root, "le")
        cluster.NODE_ID = node

    def put(self, base, name, text, mode=0o644):
        p = os.path.join(base, name); os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh: fh.write(text)
        os.chmod(p, mode)
        return p


class Snapshot(Base):
    def test_roundtrip_modes_links_and_deletes(self):
        self.put(config.DATA_DIR, "mappings.json", "{}")
        self.put(config.SSL_DIR, "x.key", "secret", 0o600)
        self.put(config.STREAM_CONF_DIR, "m.443.conf", "server{}")
        self.put(cluster.HTTP_CONF_DIR, "splitter-ingress.conf", "local only")
        self.put(cluster.LE_DIR, "archive/x/cert1.pem", "c")
        os.makedirs(os.path.join(cluster.LE_DIR, "live/x")); os.symlink("../../archive/x/cert1.pem", os.path.join(cluster.LE_DIR, "live/x/cert.pem"))
        blob, digest = cluster.pack()
        self.assertEqual(cluster.pack()[1], digest)
        self.use("b")
        stale = self.put(config.STREAM_CONF_DIR, "old.80.conf", "x")
        mine = self.put(cluster.HTTP_CONF_DIR, "splitter-ingress.conf", "b renders its own")
        self.assertTrue(cluster.unpack(blob))
        self.assertFalse(os.path.exists(stale))
        with open(mine) as fh: self.assertEqual(fh.read(), "b renders its own")
        self.assertEqual(os.stat(os.path.join(config.SSL_DIR, "x.key")).st_mode & 0o777, 0o600)
        with open(os.path.join(cluster.LE_DIR, "live/x/cert.pem")) as fh: self.assertEqual(fh.read(), "c")
        self.assertEqual(cluster.pack()[1], digest)
        self.assertFalse(cluster.unpack(blob), "second apply must be a no-op (no reload)")

    def test_unexpected_paths_are_ignored(self):
        for n in ("/etc/passwd", "data/../../x", "other/x"):
            self.assertIsNone(cluster._dest(n))

    def test_encryption(self):
        key = b"k" * 32
        blob = cluster.encrypt(b"private key", key)
        self.assertNotIn(b"private", blob)
        self.assertEqual(cluster.decrypt(blob, key), b"private key")
        with self.assertRaises(cluster.ClusterError): cluster.decrypt(blob, b"z" * 32)
        with self.assertRaises(cluster.ClusterError): cluster.decrypt(blob[:-1] + bytes([blob[-1] ^ 1]), key)


class Election(Base):
    def swap(self, node, states):
        states[cluster.NODE_ID] = dict(cluster._state)
        self.use(node)
        cluster._state.clear(); cluster._state.update(states.get(node, self.st))

    def test_takeover_follow_and_fencing(self):
        states = {}
        cluster._step(); self.assertTrue(cluster.is_leader())
        self.put(config.DATA_DIR, "mappings.json", '{"v":1}')
        self.assertTrue(cluster.publish()); self.assertFalse(cluster.publish())
        self.swap("b", states)
        cluster._step(reload=False)
        self.assertFalse(cluster.is_leader())
        with open(os.path.join(config.DATA_DIR, "mappings.json")) as fh: self.assertEqual(fh.read(), '{"v":1}')
        cluster._step(reload=False); self.assertFalse(cluster.is_leader(), "a live leader is never displaced")
        cluster._state["seen_at"] = time.monotonic() - cluster.TTL - 1
        cluster._step(reload=False); self.assertTrue(cluster.is_leader(), "a silent leader is replaced after TTL")
        self.swap("a", states)
        self.put(config.DATA_DIR, "mappings.json", '{"v":"stale"}')
        with self.assertRaises(cluster.Conflict): cluster.publish()
        self.assertFalse(cluster.is_leader())
        with self.assertRaises(cluster.ClusterError): cluster.publish()

    def test_leader_that_cannot_renew_steps_down_before_ttl(self):
        cluster._step()
        cluster._state["renewed"] = time.monotonic() - cluster.TTL * 0.85
        self.assertFalse(cluster.is_leader())

    def test_release_hands_over_immediately(self):
        states = {}
        cluster._step(); cluster.release(); self.assertFalse(cluster.is_leader())
        cluster._step(reload=False); self.assertFalse(cluster.is_leader(), "a draining replica must not take it back")
        self.swap("b", states)
        cluster._step(reload=False); self.assertTrue(cluster.is_leader())

    def test_background_publish_waits_for_settled_files(self):
        cluster._step()
        self.put(config.DATA_DIR, "mappings.json", "1"); cluster._publish_background()
        self.assertFalse(cluster._store.blobs)
        self.put(config.DATA_DIR, "mappings.json", "2"); cluster._publish_background()
        self.assertFalse(cluster._store.blobs, "still changing")
        cluster._state["writers"] = 1; cluster._publish_background()
        self.assertFalse(cluster._store.blobs, "a request is writing")
        cluster._state["writers"] = 0; cluster._publish_background()
        self.assertEqual(len(cluster._store.blobs), 1)


def m(domain, port, **kw):
    return {"domain": domain, "listen_port": port, "transport": "tcp", **kw}


class Expose(unittest.TestCase):
    def setUp(self): self.mode, cluster.MODE = cluster.MODE, "swarm"
    def tearDown(self): cluster.MODE = self.mode

    BASE = {("tcp", 80, 80), ("tcp", config.PORT, config.PORT)}

    def plan(self, *maps, taken=None): return expose.plan_ports([{"expose": "nodeport", **x} for x in maps], self.BASE, taken or {})

    def test_swarm_publishes_only_what_mappings_use(self):
        self.assertEqual(self.plan(), (set(), {}))
        want, err = self.plan(m("a", 443, waf_bound=True), m("b", 443, waf_bound=True), m("c", 80), m("d", 53, transport="udp"),
                              m("e", 5432, node_port=15432), m("i", 6379, expose="internal"))
        self.assertEqual(want, {("tcp", 443, 443), ("udp", 53, 53), ("tcp", 5432, 15432)}); self.assertEqual(err, {})
        label = "tcp/443:443,udp/53:53,tcp/5432:15432"; self.assertEqual(expose._parse_label(label), want)

    def test_swarm_port_conflicts(self):
        for bad, taken in ((m("s", 22), None), (m("s", 2222, node_port=22), None), (m("s", 7946, transport="udp"), None),
                           (m("s", 81, node_port=80), None), (m("s", 80, expose="internal"), None),
                           (m("s", 9000), {("tcp", 9000): "service web"}), (m("s", 1, expose="loadbalancer"), None)):
            want, err = self.plan(m("ok", 5000), bad, taken=taken)
            self.assertEqual(want, {("tcp", 5000, 5000)}, bad); self.assertEqual(len(err), 1, bad)
        want, err = self.plan(m("a", 1000, node_port=7000), m("b", 2000, node_port=7000))
        self.assertEqual((len(want), list(err)), (1, ["b:2000"]))

    def test_swarm_update_keeps_the_stacks_ports_and_settles_first(self):
        mine = {"Protocol": "tcp", "TargetPort": 80, "PublishedPort": 80, "PublishMode": "host"}
        svc = {"ID": "me", "Version": {"Index": 7}, "Spec": {"Name": "s", "Labels": {"x": "y"}, "EndpointSpec": {"Ports": [mine]},
               "UpdateConfig": {"Order": "start-first", "Delay": 5}}}
        sent = []
        class St:
            service, service_id = "s", "me"
            def request(self, method, path, body): sent.append((path, body)); svc["Spec"] = body
        saved = expose.docker_detect._api_get, cluster.store, expose.SETTLE
        expose.docker_detect._api_get = lambda p: [svc] if p == "/services" else svc
        cluster.store, expose.SETTLE = (lambda: St()), 0
        try:
            a, b = m("a", 443, expose="nodeport"), m("b", 5432, expose="nodeport")
            expose._sync_swarm([a]); st = expose._sync_swarm([a, b]); self.assertEqual(sent, [], "waits for edits to settle")
            self.assertIn("opening", st["b:5432"]["note"])
            expose._sync_swarm([a, b]); path, spec = sent[0]
            self.assertIn("version=7", path); self.assertEqual(spec["EndpointSpec"]["Ports"][0], mine)
            self.assertEqual([p["PublishedPort"] for p in spec["EndpointSpec"]["Ports"]], [80, 443, 5432])
            self.assertEqual(spec["UpdateConfig"], {"Order": "stop-first", "Delay": 5, "Parallelism": 0, "FailureAction": "pause"}); self.assertEqual(spec["Labels"]["x"], "y")
            svc["UpdateStatus"] = {"State": "updating"}; expose._sync_swarm([a, b]); self.assertEqual(len(sent), 1)
            svc["UpdateStatus"] = {"State": "completed"}; expose._sync_swarm([a, b])
            self.assertEqual(svc["Spec"]["UpdateConfig"], {"Order": "start-first", "Delay": 5}, "the stack's settings are back"); sent.pop()
            st = expose._sync_swarm([a, b]); self.assertEqual((len(sent), st["a:443"]["address"], st["a:443"]["note"]), (1, "<node>:443", None))
            svc["UpdateStatus"] = {"State": "updating"}; [expose._sync_swarm([a]) for _ in range(3)]; self.assertEqual(len(sent), 1, "never during a rollout")
            svc["UpdateStatus"] = {"State": "completed"}; expose._sync_swarm([a]); self.assertEqual(len(svc["Spec"]["EndpointSpec"]["Ports"]), 2, "closed again")
        finally:
            expose.docker_detect._api_get, cluster.store, expose.SETTLE = saved; expose._settling["want"] = None

    def test_failed_apply_restores_the_previous_config(self):
        import nginx_manager as nm
        d = tempfile.mkdtemp(); old, new = os.path.join(d, "a"), os.path.join(d, "b")
        open(old, "w").write("v1"); before = nm._read_files(old, new, None)
        real, sim = nm.test_config, config.SIMULATE; config.SIMULATE = False
        try:
            for valid in (True, False):
                open(old, "w").write("v2"); open(new, "w").write("v2")
                nm.test_config = lambda: {"ok": valid}
                self.assertTrue(nm._roll_back(before)["ok"])
                self.assertFalse(os.path.exists(new)); self.assertEqual(os.path.exists(old), valid)
                if valid: self.assertEqual(open(old).read(), "v1")
        finally:
            nm.test_config, config.SIMULATE = real, sim

    def test_missing_backend_does_not_block_the_others(self):
        import nginx_manager as nm
        d = tempfile.mkdtemp(); hosts = os.path.join(d, "hosts"); open(hosts, "w").write("127.0.0.1 localhost")
        fail = lambda: {"ok": False, "detail": '[emerg] 1#1: host not found in upstream "gone:80" in /etc/nginx/stream.d/x.conf:6'}
        saved = nm._nginx_t, nm.HOSTS_FILE, nm._resolves, nm.reload_nginx, os.environ.get("SPLITTER_CLUSTER")
        nm._nginx_t = lambda: {"ok": True} if nm.unresolved_backends() else fail()
        nm.HOSTS_FILE, nm.reload_nginx = hosts, lambda: {"ok": True}
        try:
            os.environ.pop("SPLITTER_CLUSTER", None)
            self.assertFalse(nm.test_config()["ok"], "never touches the hosts file of a real host")
            os.environ["SPLITTER_CLUSTER"] = "swarm"
            self.assertFalse(nm.test_config(own=("/etc/nginx/stream.d/x.conf",))["ok"], "a typo in the mapping being saved")
            self.assertEqual(nm.unresolved_backends(), [])
            self.assertTrue(nm.test_config()["ok"]); self.assertEqual(nm.unresolved_backends(), ["gone"])
            nm._resolves = lambda n: False; self.assertEqual(nm.recheck_unresolved(), [])
            nm._resolves = lambda n: True; self.assertEqual(nm.recheck_unresolved(), ["gone"])
            self.assertEqual(open(hosts).read(), "127.0.0.1 localhost\n")
        finally:
            nm._nginx_t, nm.HOSTS_FILE, nm._resolves, nm.reload_nginx = saved[:4]
            os.environ.pop("SPLITTER_CLUSTER", None)
            if saved[4]: os.environ["SPLITTER_CLUSTER"] = saved[4]

    def test_validation(self):
        with self.assertRaises(ValueError): expose.validate("loadbalancer", "", "", 443)
        with self.assertRaises(ValueError): expose.validate("nodeport", "", "", config.PORT)
        self.assertEqual(expose.validate("nodeport", "13306", "", 3306), ("nodeport", 13306, None))
        cluster.MODE = "kubernetes"
        with self.assertRaises(ValueError): expose.validate("nodeport", "80", "", 443)
        with self.assertRaises(ValueError): expose.validate("loadbalancer", "", "nope", 443)

    def test_kubernetes_services(self):
        cluster.MODE = "kubernetes"
        maps = [m("a.example.com", 443, expose="loadbalancer", waf_bound=True, has_cert=True, ssl_forced=True),
                m("b.example.com", 443, expose="loadbalancer", waf_bound=True, has_cert=True),
                m("db.example.com", 5432, expose="loadbalancer", lb_ip="10.0.0.9"),
                m("dns", 53, expose="nodeport", transport="udp", access_list="office"), m("x", 1, expose="nodeport"), m("i", 2, expose="internal")]
        out = expose.desired_services(maps, "splitter", "ns")
        http = out["splitter-http-loadbalancer"]
        self.assertEqual([p["port"] for p in http["spec"]["ports"]], [80, 443], "HTTP mappings share one Service")
        kinds = sorted(s["spec"]["type"] for s in out.values())
        self.assertEqual(kinds, ["ClusterIP", "LoadBalancer", "LoadBalancer", "NodePort", "NodePort"])
        by = {s["metadata"]["annotations"]["splitter.io/mappings"]: s for s in out.values()}
        self.assertEqual(by["dns:53"]["spec"]["externalTrafficPolicy"], "Local", "access lists need the client IP")
        self.assertEqual(by["x:1"]["spec"]["externalTrafficPolicy"], "Cluster", "answers on every node")
        self.assertEqual(by["dns:53"]["spec"]["ports"][0]["protocol"], "UDP")
        self.assertEqual(by["db.example.com:5432"]["metadata"]["annotations"]["metallb.io/loadBalancerIPs"], "10.0.0.9")
        self.assertTrue(all(len(n) <= 63 for n in out))
