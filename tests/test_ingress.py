"""Unit tests for the cluster-ingress policy + rendering (no cluster needed).
Run:  cd backend && python -m unittest discover -s ../tests -v"""
import os, sys, tempfile, unittest

os.environ.setdefault("SPLITTER_SIMULATE", "1")
os.environ["SPLITTER_DATA_DIR"] = tempfile.mkdtemp()
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
import ingress  # noqa: E402


def svc(ns, name, servers=("10.0.0.1:80",), ready=1, meta=None, provider="kubernetes", port=80):
    return {"provider": provider, "namespace": ns, "name": name, "id": f"{ns}/{name}", "port": port,
            "servers": list(servers), "ready": ready, "total": ready, "meta": meta or {}, "ns_meta": {},
            "reachable": bool(servers), "note": ""}


class Policy(unittest.TestCase):
    def setUp(self):
        self.s = dict(ingress.DEFAULTS, base_domain="apps.test", namespaces={})

    def build(self, services, **kw):
        self.s.update(kw)
        return ingress.build_routes(services, self.s)

    def test_default_host_is_service_namespace_base(self):
        routes, svcs, _ = self.build([svc("shop", "web")])
        self.assertEqual(routes[0]["hosts"], ["web.shop.apps.test"])
        self.assertEqual(svcs[0]["status"], "exposed")

    def test_system_namespaces_hidden_by_default(self):
        routes, svcs, _ = self.build([svc("kube-system", "dns"), svc("shop", "web")])
        self.assertEqual([r["id"] for r in routes], ["shop/web"])
        self.assertEqual(svcs[0]["status"], "hidden")

    def test_namespace_can_be_hidden_and_system_ns_opted_in(self):
        self.s["namespaces"] = {"shop": {"expose": False}, "kube-system": {"expose": True}}
        routes, _s, _c = self.build([svc("shop", "web"), svc("kube-system", "dns")])
        self.assertEqual([r["id"] for r in routes], ["kube-system/dns"])

    def test_default_expose_false_hides_unlisted(self):
        self.s["namespaces"] = {"blog": {"expose": True}}
        routes, _s, _c = self.build([svc("shop", "web"), svc("blog", "web")], default_expose=False)
        self.assertEqual([r["id"] for r in routes], ["blog/web"])

    def test_service_override_beats_namespace(self):
        self.s["namespaces"] = {"shop": {"expose": False}}
        routes, _s, _c = self.build([svc("shop", "web", meta={"splitter.expose": "true"}),
                                     svc("blog", "x", meta={"splitter.expose": "false"})])
        self.assertEqual([r["id"] for r in routes], ["shop/web"])

    def test_custom_host_path(self):
        routes, _s, _c = self.build([svc("shop", "api", meta={"splitter.host": "A.example.com, b.example.com", "splitter.path": "/v1"})])
        self.assertEqual(routes[0]["hosts"], ["a.example.com", "b.example.com"])
        self.assertEqual(routes[0]["path"], "/v1")

    def test_conflict_first_wins(self):
        routes, svcs, conf = self.build([svc("a", "x", meta={"splitter.host": "same.test"}), svc("b", "x", meta={"splitter.host": "same.test"})])
        self.assertEqual(len(routes), 1)
        self.assertEqual(conf[0]["owner"], "a/x")
        self.assertEqual(svcs[1]["status"], "conflict")

    def test_same_host_different_path_ok(self):
        routes, _s, conf = self.build([svc("a", "x", meta={"splitter.host": "s.test", "splitter.path": "/a"}),
                                       svc("b", "y", meta={"splitter.host": "s.test", "splitter.path": "/b"})])
        self.assertEqual((len(routes), conf), (2, []))

    def test_invalid_host_rejected(self):
        routes, svcs, _ = self.build([svc("a", "x", meta={"splitter.host": "bad host;"})])
        self.assertEqual((routes, svcs[0]["status"]), ([], "invalid"))

    def test_unknown_access_list_rejected(self):
        routes, svcs, _ = ingress.build_routes([svc("a", "x", meta={"splitter.access-list": "nope"})], self.s, lambda n: False)
        self.assertEqual((routes, svcs[0]["status"]), ([], "invalid"))

    def test_no_ready_endpoints_renders_503(self):
        routes, svcs, _ = self.build([svc("a", "x", ready=0)])
        self.assertEqual(svcs[0]["status"], "no-endpoints")
        self.assertIn("return 503", ingress.render(routes, self.s))

    def test_swarm_unreachable_service_skipped(self):
        routes, svcs, _ = self.build([svc("stk", "w", servers=(), provider="swarm")])
        self.assertEqual((routes, svcs[0]["status"]), ([], "unreachable"))


class Render(unittest.TestCase):
    def setUp(self):
        self.s = dict(ingress.DEFAULTS, base_domain="apps.test", namespaces={"shop": {"expose": "inherit", "access_list": "", "rate_rps": 20}})

    def test_render_shape(self):
        routes, _s, _c = ingress.build_routes([svc("shop", "web", servers=("10.43.0.5:8080",)), svc("shop", "api", meta={"splitter.path": "/api", "splitter.host": "web.shop.apps.test"})], self.s)
        out = ingress.render(routes, self.s)
        self.assertIn("listen 80 default_server;", out)
        self.assertIn("server_name web.shop.apps.test;", out)
        self.assertEqual(out.count("server 10.43.0.5:8080 max_fails=0;"), 3)   # single peer is repeated so nginx retries
        self.assertIn("location ^~ /api {", out)
        self.assertIn("limit_req_zone", out)
        self.assertLess(out.index("location ^~ /api"), out.index("location / {", out.index("server_name web.shop")))   # longest path first
        self.assertIn("/healthz", out)
        self.assertIn("proxy_connect_timeout 2s;", out)
        self.assertIn("proxy_next_upstream_tries 5;", out)

    def test_subpath_only_host_gets_explicit_404_for_root(self):
        routes, _s, _c = ingress.build_routes([svc("a", "api", meta={"splitter.host": "x.test", "splitter.path": "/api"})], self.s)
        out = ingress.render(routes, self.s)
        block = out[out.index("server_name x.test;"):]
        self.assertIn("location ^~ /api {", block)
        self.assertIn("location / {", block)
        self.assertIn("no ingress route for this path", block)

    def test_empty_render_keeps_healthz_and_404(self):
        out = ingress.render([], self.s)
        self.assertIn("/healthz", out)
        self.assertIn("no ingress route for this host", out)

    def test_http_port_setting(self):
        self.s["http_port"] = 8081
        self.assertIn("listen 8081 default_server;", ingress.render([], self.s))

    def test_deterministic(self):
        routes, _s, _c = ingress.build_routes([svc("a", "x"), svc("b", "y")], self.s)
        self.assertEqual(ingress.render(routes, self.s), ingress.render(list(routes), self.s))


class Settings(unittest.TestCase):
    def test_validation(self):
        for bad in ({"provider": "nomad"}, {"base_domain": "bad domain"}, {"http_port": 99999}, {"http_port": 8088}, {"interval": 1}):
            with self.assertRaises(ingress.IngressError):
                ingress.update_settings(bad)

    def test_roundtrip_and_namespace_policy(self):
        ingress.update_settings({"enabled": True, "base_domain": "Apps.Example.com", "provider": "swarm"})
        s = ingress.get_settings()
        self.assertEqual((s["enabled"], s["base_domain"], s["provider"]), (True, "apps.example.com", "swarm"))
        ingress.set_namespace_policy("shop", False, "", 5)
        self.assertEqual(ingress.get_settings()["namespaces"]["shop"], {"expose": False, "access_list": "", "rate_rps": 5})
        ingress.set_namespace_policy("shop", "inherit", "", 0)
        self.assertNotIn("shop", ingress.get_settings()["namespaces"])
        with self.assertRaises(ingress.IngressError):
            ingress.set_namespace_policy("shop", "inherit", "missing-acl", 0)


class FakeK8s(unittest.TestCase):
    """discover_kubernetes against an in-process fake API server."""
    @classmethod
    def setUpClass(cls):
        import http.server, json, threading
        svc_item = lambda ns, n, ip, ports, ann=None, typ="ClusterIP": {"metadata": {"namespace": ns, "name": n, "annotations": ann or {}}, "spec": {"clusterIP": ip, "type": typ, "ports": ports}}
        data = {
            "/api/v1/services": {"items": [
                svc_item("default", "kubernetes", "10.43.0.1", [{"port": 443}]),
                svc_item("shop", "web", "10.43.1.10", [{"name": "metrics", "port": 9090}, {"name": "http", "port": 80}]),
                svc_item("shop", "api", "10.43.1.11", [{"port": 8080}, {"port": 9000}], {"splitter.port": "9000"}),
                svc_item("shop", "db", "None", [{"port": 5432}]),
                svc_item("shop", "ext", "", [{"port": 80}], typ="ExternalName"),
                svc_item("blog", "idle", "10.43.2.1", [{"port": 80}])]},
            "/api/v1/namespaces": {"items": [{"metadata": {"name": n}} for n in ("shop", "blog", "default")]},
            "/apis/discovery.k8s.io/v1/endpointslices": {"items": [
                {"metadata": {"namespace": "shop", "name": "web-x", "labels": {"kubernetes.io/service-name": "web"}}, "ports": [{"name": "http", "port": 8080}, {"name": "metrics", "port": 9091}],
                 "endpoints": [{"addresses": ["10.42.0.5"], "conditions": {"ready": True}}, {"addresses": ["10.42.0.6"], "conditions": {"ready": False}}]},
                {"metadata": {"namespace": "shop", "name": "api-x", "labels": {"kubernetes.io/service-name": "api"}}, "ports": [{"port": 9000}], "endpoints": [{"addresses": ["10.42.0.7"], "conditions": {}}]},
                {"metadata": {"namespace": "shop", "name": "db-x", "labels": {"kubernetes.io/service-name": "db"}}, "ports": [{"port": 5432}], "endpoints": [{"addresses": ["10.42.0.9"], "conditions": {"ready": True}}]}]}}

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                ok = self.headers.get("Authorization") == "Bearer tok"
                body = json.dumps(data.get(self.path, {}) if ok else {"error": "no"}).encode()
                self.send_response(200 if ok else 401); self.end_headers(); self.wfile.write(body)
            def log_message(self, *a): pass
        cls.srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        os.environ.update(SPLITTER_K8S_API=f"http://127.0.0.1:{cls.srv.server_port}", SPLITTER_K8S_TOKEN="tok")

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        for k in ("SPLITTER_K8S_API", "SPLITTER_K8S_TOKEN"):
            os.environ.pop(k, None)

    def test_discovery(self):
        got = {s["id"]: s for s in ingress.discover_kubernetes()}
        self.assertNotIn("default/kubernetes", got)       # API service skipped
        self.assertNotIn("shop/ext", got)                 # ExternalName skipped
        self.assertEqual(got["shop/web"]["servers"], ["10.43.1.10:80"])   # http port beats the first one
        self.assertEqual((got["shop/web"]["ready"], got["shop/web"]["total"]), (1, 2))
        self.assertEqual(got["shop/api"]["servers"], ["10.43.1.11:9000"])  # splitter.port annotation
        self.assertEqual(got["shop/db"]["servers"], ["10.42.0.9:5432"])    # headless -> pod IPs
        self.assertEqual(got["blog/idle"]["ready"], 0)

    def test_end_to_end_render(self):
        s = dict(ingress.DEFAULTS, base_domain="apps.test", namespaces={})
        routes, svcs, _ = ingress.build_routes(ingress.discover_kubernetes(), s)
        by = {x["id"]: x["status"] for x in svcs}
        self.assertEqual(by["blog/idle"], "no-endpoints")
        out = ingress.render(routes, s)
        self.assertIn("server_name idle.blog.apps.test;", out)
        self.assertIn("return 503", out)


if __name__ == "__main__":
    unittest.main()


class IngressOnly(unittest.TestCase):
    """Stateless replica mode: settings come from a declarative file, nothing is persisted."""
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "ingress.json")
        self._old = (ingress.INGRESS_ONLY, ingress.CONFIG_FILE, ingress.config.ACL_CONF_DIR)
        ingress.INGRESS_ONLY, ingress.CONFIG_FILE = True, self.path
        ingress.config.ACL_CONF_DIR = os.path.join(self.dir, "acl.d")
        ingress._declared.update(mtime=None, settings=None, error=None, good=False)

    def tearDown(self):
        ingress.INGRESS_ONLY, ingress.CONFIG_FILE, ingress.config.ACL_CONF_DIR = self._old
        ingress._declared.update(mtime=None, settings=None, error=None, good=False)

    def write(self, text):
        with open(self.path, "w") as fh:
            fh.write(text)
        os.utime(self.path, (os.stat(self.path).st_atime, os.stat(self.path).st_mtime + 5))   # force a new mtime

    def test_defaults_to_enabled_without_a_file(self):
        self.assertTrue(ingress.get_settings()["enabled"])

    def test_loads_declared_policy_and_acls(self):
        self.write('{"base_domain":"Apps.Example.com","namespaces":{"shop":{"expose":true,"access_list":"office","rate_rps":5}},'
                   '"access_lists":{"office":["203.0.113.0/24","198.51.100.7"]}}')
        s = ingress.get_settings()
        self.assertEqual(s["base_domain"], "apps.example.com")
        self.assertEqual(s["namespaces"]["shop"], {"expose": True, "access_list": "office", "rate_rps": 5})
        ingress._sync_declared_acls(s)
        body = open(os.path.join(self.dir, "acl.d", "office.conf")).read()
        self.assertIn("allow 203.0.113.0/24;", body)
        self.assertIn("allow 198.51.100.7/32;", body)
        self.assertTrue(body.rstrip().endswith("deny all;"))

    def test_bad_edit_keeps_last_good_settings_and_reports(self):
        self.write('{"base_domain":"good.example.com"}')
        self.assertEqual(ingress.get_settings()["base_domain"], "good.example.com")
        self.write('{"base_domain":"not a domain!"}')
        self.assertEqual(ingress.get_settings()["base_domain"], "good.example.com")
        self.assertIn("base_domain", ingress._declared["error"])
        self.write('{"base_domain":"fixed.example.com"}')
        self.assertEqual(ingress.get_settings()["base_domain"], "fixed.example.com")
        self.assertIsNone(ingress._declared["error"])

    def test_unknown_access_list_in_namespace_rejected(self):
        self.write('{"namespaces":{"shop":{"access_list":"nope"}}}')
        ingress.get_settings()
        self.assertIn("unknown access list", ingress._declared["error"])

    def test_malformed_json_is_reported_and_replica_refuses_to_serve(self):
        self.write("{ nope")
        ingress.get_settings()
        self.assertTrue(ingress._declared["error"])
        self.assertFalse(ingress._declared["good"])
        st = ingress.sync_once()
        self.assertIs(st["ok"], False)
        self.assertIn("not serving", st["error"])
        self.assertFalse(ingress.replica_status()["ok"])

    def test_writes_are_refused(self):
        with self.assertRaises(ingress.IngressError):
            ingress.update_settings({"base_domain": "x.example.com"})
        with self.assertRaises(ingress.IngressError):
            ingress.set_namespace_policy("shop", {"expose": False})

    def test_replica_status_has_no_settings(self):
        out = ingress.replica_status()
        self.assertTrue(out["ingress_only"])
        self.assertNotIn("settings", out)
        self.assertNotIn("namespaces", out)


class AutoAttach(unittest.TestCase):
    def test_only_overlay_networks_are_attachable(self):
        self.assertTrue(ingress._attachable({"Name": "shop_net", "Driver": "overlay", "Scope": "swarm"}))
        for n in ({"Name": "host", "Driver": "host", "Scope": "swarm"}, {"Name": "ingress", "Driver": "overlay", "Scope": "swarm", "Ingress": True}, None):
            self.assertFalse(ingress._attachable(n))
