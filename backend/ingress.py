"""
Cluster ingress — Splitter as an Istio/Traefik-style edge for Docker Swarm and
Kubernetes.

Splitter listens on :80 (HTTP) and routes by Host header to every service it
discovers:

    <service>.<namespace>.<base-domain>   ->   that service

  * Kubernetes: Splitter runs as a Deployment behind a LoadBalancer Service
    (MetalLB hands it an IP). Services/EndpointSlices come from the in-cluster
    API (ServiceAccount token); the upstream is the Service ClusterIP, so pod
    churn never needs an nginx reload. Namespaces are first-class.
  * Docker Swarm: Splitter runs as a service attached to the stacks' overlay
    networks. Services come from the Docker API; the upstream is the service's
    VIP on a network Splitter shares (or the task IPs for dnsrr services). A
    stack is the "namespace" (label com.docker.stack.namespace).

Policy is per namespace (expose on/off, access list, rate limit) with per-service
overrides through labels (Swarm) / annotations (Kubernetes):

    splitter.expose       "false" hides the service, "true" forces it on
    splitter.host         comma-separated host names (replaces the default)
    splitter.path         location prefix (default "/")
    splitter.port         service port (number or port name)
    splitter.access-list  name of an access list to enforce

Everything is rendered into ONE nginx file (conf.d/splitter-ingress.conf),
validated with `nginx -t` and rolled back on failure; nginx is reloaded only
when the rendered text changes. Stdlib only.
"""
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request

import cluster
import config
import docker_detect
import nginx_manager as nm
import storage

CONF_PATH = os.path.join(config.WAF_APP_CONF_DIR, "splitter-ingress.conf")
SETTINGS_FILE = os.path.join(config.DATA_DIR, "ingress.json")
LOG_DIR = os.path.join(config.LOG_DIR, "ingress")

PROVIDERS = ("auto", "swarm", "kubernetes")
# Namespaces that are never exposed unless the operator opts them in.
SYSTEM_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease", "metallb-system",
                     "splitter-system", "cilium", "istio-system"}
_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
_NS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
_PATH_RE = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$")
_ACL_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")

_lock = threading.RLock()
_wake = threading.Event()
_sync_lock = threading.Lock()
_started = False
STATE = {"last_run": None, "ok": None, "error": None, "provider": None, "services": [],
         "routes": 0, "conflicts": [], "applied": None, "hash": None, "steps": []}

DEFAULTS = {"enabled": False, "provider": "auto", "base_domain": "ingress.local",
            "http_port": 80, "default_expose": True, "interval": 5, "swarm_auto_attach": False, "namespaces": {}}


class IngressError(Exception):
    """Invalid ingress settings."""


# --------------------------------------------------------------------------
# Ingress-only (stateless) mode — run N identical replicas
#
# SPLITTER_INGRESS_ONLY=1 turns a pod/task into a pure data-plane replica: its
# settings come from a declarative JSON file (a Kubernetes ConfigMap / Docker
# config mounted at SPLITTER_INGRESS_CONFIG), nothing is written to disk, no
# user store / UI / background jobs run. Every replica discovers the cluster and
# renders the same nginx config on its own, so replicas can be scaled freely.
#   {"enabled": true, "provider": "kubernetes", "base_domain": "apps.example.com",
#    "default_expose": true, "namespaces": {"shop": {"expose": true, "access_list": "office", "rate_rps": 50}},
#    "access_lists": {"office": ["203.0.113.0/24", "198.51.100.7"]}}
# --------------------------------------------------------------------------
INGRESS_ONLY = os.environ.get("SPLITTER_INGRESS_ONLY", "").strip().lower() in ("1", "true", "yes", "on")
CONFIG_FILE = os.environ.get("SPLITTER_INGRESS_CONFIG", "/etc/splitter/ingress.json")
_declared = {"mtime": None, "settings": None, "acls": {}, "error": None, "good": False}


def _validate(cur):
    """Validate a full settings dict (shared by the file loader). Returns a clean copy."""
    out = dict(DEFAULTS)
    out["enabled"] = bool(cur.get("enabled", out["enabled"]))
    if cur.get("provider", out["provider"]) not in PROVIDERS:
        raise IngressError("provider must be auto, swarm or kubernetes")
    out["provider"] = cur.get("provider", out["provider"])
    dom = str(cur.get("base_domain", out["base_domain"])).strip().lower().strip(".")
    if not _HOST_RE.match(dom):
        raise IngressError("base_domain is not a valid DNS name")
    out["base_domain"] = dom
    out["default_expose"] = bool(cur.get("default_expose", out["default_expose"]))
    out["swarm_auto_attach"] = bool(cur.get("swarm_auto_attach", False))
    try:
        port, iv = int(cur.get("http_port", out["http_port"])), int(cur.get("interval", out["interval"]))
    except (TypeError, ValueError):
        raise IngressError("http_port and interval must be numbers")
    if not 1 <= port <= 65535 or not 2 <= iv <= 300:
        raise IngressError("http_port 1-65535 and interval 2-300 required")
    out["http_port"], out["interval"] = port, iv
    acls = {}
    for name, cidrs in (cur.get("access_lists") or {}).items():
        if not _ACL_RE.match(name) or not isinstance(cidrs, list):
            raise IngressError(f"access list {name!r} is invalid")
        import ipaddress
        try:
            acls[name] = [str(ipaddress.ip_network(c, strict=False)) for c in cidrs]
        except ValueError as exc:
            raise IngressError(f"access list {name!r}: {exc}")
    ns = {}
    for name, pol in (cur.get("namespaces") or {}).items():
        if not _NS_RE.match(name):
            raise IngressError(f"invalid namespace name {name!r}")
        ex = pol.get("expose", "inherit")
        if ex not in (True, False, "inherit"):
            raise IngressError(f"namespace {name}: expose must be true, false or \"inherit\"")
        acl = (pol.get("access_list") or "").strip()
        if acl and acl not in acls:
            raise IngressError(f"namespace {name}: unknown access list {acl!r}")
        try:
            rps = int(pol.get("rate_rps") or 0)
        except (TypeError, ValueError):
            raise IngressError(f"namespace {name}: rate_rps must be a number")
        ns[name] = {"expose": ex, "access_list": acl, "rate_rps": max(0, min(rps, 100000))}
    out["namespaces"], out["access_lists"] = ns, acls
    return out


def _load_declared():
    """Re-read the config file when it changed. A broken edit keeps the last good
    settings and surfaces the error (a bad ConfigMap must not take ingress down)."""
    try:
        mtime = os.stat(CONFIG_FILE).st_mtime
    except OSError:
        if _declared["settings"] is None:
            _declared.update(settings=_validate({**_env_defaults(), "enabled": True}), error=None, good=True)
        return _declared["settings"]
    if mtime != _declared["mtime"]:
        try:
            with open(CONFIG_FILE, encoding="utf-8") as fh:
                _declared.update(settings=_validate({**_env_defaults(), "enabled": True, **json.load(fh)}), mtime=mtime, error=None, good=True)
        except (OSError, ValueError, IngressError, AttributeError) as exc:
            _declared.update(mtime=mtime, error=f"{CONFIG_FILE}: {exc}")
            if _declared["settings"] is None:
                _declared["settings"] = _validate({**_env_defaults(), "enabled": True})
    return _declared["settings"]


def _sync_declared_acls(settings):
    """Materialise the declared access lists as nginx include files."""
    os.makedirs(config.ACL_CONF_DIR, exist_ok=True)
    for name, cidrs in (settings.get("access_lists") or {}).items():
        body = "# Managed by Splitter (declarative ingress config)\n" + "".join(f"allow {c};\n" for c in cidrs) + "deny all;\n"
        path = os.path.join(config.ACL_CONF_DIR, f"{name}.conf")
        try:
            if open(path, encoding="utf-8").read() == body:
                continue
        except OSError:
            pass
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(body)


# --------------------------------------------------------------------------
# Settings (JSON next to the other stores; env vars give first-boot defaults)
# --------------------------------------------------------------------------
def _env_defaults():
    d = dict(DEFAULTS)
    mode = (os.environ.get("SPLITTER_INGRESS") or "").strip().lower()
    if mode in ("swarm", "kubernetes", "auto"):
        d["enabled"], d["provider"] = True, mode
    elif mode in ("1", "true", "yes", "on"):
        d["enabled"] = True
    if os.environ.get("SPLITTER_INGRESS_DOMAIN"):
        d["base_domain"] = os.environ["SPLITTER_INGRESS_DOMAIN"].strip().lower()
    return d


def _write_settings(data):
    os.makedirs(config.DATA_DIR, exist_ok=True)
    tmp = SETTINGS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
    os.replace(tmp, SETTINGS_FILE)


def _read_only():
    raise IngressError("Ingress settings are declarative in this mode — edit the ConfigMap / config file (SPLITTER_INGRESS_CONFIG).")


def get_settings():
    if INGRESS_ONLY:
        return dict(_load_declared())
    with _lock:
        out = _env_defaults()
        try:
            with open(SETTINGS_FILE, encoding="utf-8") as fh:
                out.update(json.load(fh))
        except (OSError, ValueError):
            pass
        out["namespaces"] = out.get("namespaces") or {}
        return out


def update_settings(patch):
    """Validate + persist the global settings. Returns the new settings."""
    if INGRESS_ONLY:
        _read_only()
    with _lock:
        cur = get_settings()
        if "enabled" in patch:
            cur["enabled"] = bool(patch["enabled"])
        if "provider" in patch:
            if patch["provider"] not in PROVIDERS:
                raise IngressError("Provider must be auto, swarm or kubernetes.")
            cur["provider"] = patch["provider"]
        if "base_domain" in patch:
            d = (patch["base_domain"] or "").strip().lower().strip(".")
            if not _HOST_RE.match(d):
                raise IngressError("Base domain must be a valid DNS name, e.g. apps.example.com.")
            cur["base_domain"] = d
        if "default_expose" in patch:
            cur["default_expose"] = bool(patch["default_expose"])
        if "swarm_auto_attach" in patch:
            cur["swarm_auto_attach"] = bool(patch["swarm_auto_attach"])
        if "http_port" in patch:
            try:
                port = int(patch["http_port"])
            except (TypeError, ValueError):
                raise IngressError("HTTP port must be a number.")
            if not 1 <= port <= 65535 or port in (config.PORT, 8443):
                raise IngressError("HTTP port is out of range or reserved by Splitter.")
            cur["http_port"] = port
        if "interval" in patch:
            try:
                iv = int(patch["interval"])
            except (TypeError, ValueError):
                raise IngressError("Interval must be a number of seconds.")
            if not 2 <= iv <= 300:
                raise IngressError("Interval must be 2–300 seconds.")
            cur["interval"] = iv
        _write_settings(cur)
    wake()
    return cur


def set_namespace_policy(ns, expose="inherit", access_list="", rate_rps=0):
    """expose: True / False / "inherit"."""
    if INGRESS_ONLY:
        _read_only()
    if not _NS_RE.match(ns or ""):
        raise IngressError("Invalid namespace name.")
    if expose not in (True, False, "inherit"):
        raise IngressError("expose must be true, false or inherit.")
    access_list = (access_list or "").strip()
    if access_list:
        if not _ACL_RE.match(access_list) or not storage.access_get(access_list):
            raise IngressError(f"No such access list: {access_list!r}.")
    try:
        rate_rps = int(rate_rps or 0)
    except (TypeError, ValueError):
        raise IngressError("Rate limit must be a number of requests per second.")
    if not 0 <= rate_rps <= 100000:
        raise IngressError("Rate limit must be 0–100000 requests/second (0 = off).")
    with _lock:
        cur = get_settings()
        pol = {"expose": expose, "access_list": access_list, "rate_rps": rate_rps}
        if expose == "inherit" and not access_list and not rate_rps:
            cur["namespaces"].pop(ns, None)
        else:
            cur["namespaces"][ns] = pol
        _write_settings(cur)
    wake()
    return get_settings()["namespaces"].get(ns, {"expose": "inherit", "access_list": "", "rate_rps": 0})


def namespace_policy(settings, ns):
    pol = {"expose": "inherit", "access_list": "", "rate_rps": 0}
    pol.update((settings.get("namespaces") or {}).get(ns) or {})
    return pol


def namespace_exposed(settings, ns):
    pol = namespace_policy(settings, ns)
    if pol["expose"] in (True, False):
        return pol["expose"]
    if ns in SYSTEM_NAMESPACES:
        return False
    return bool(settings.get("default_expose", True))


# --------------------------------------------------------------------------
# Kubernetes provider (in-cluster API, stdlib only)
# --------------------------------------------------------------------------
_SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"


def k8s_endpoint():
    """(base_url, token, ssl_context) for the API server, or None off-cluster.
    SPLITTER_K8S_API / SPLITTER_K8S_TOKEN / SPLITTER_K8S_INSECURE override (tests)."""
    base = os.environ.get("SPLITTER_K8S_API")
    token = os.environ.get("SPLITTER_K8S_TOKEN")
    insecure = os.environ.get("SPLITTER_K8S_INSECURE") == "1"
    if not base:
        host, port = os.environ.get("KUBERNETES_SERVICE_HOST"), os.environ.get("KUBERNETES_SERVICE_PORT", "443")
        if not host or not os.path.exists(os.path.join(_SA_DIR, "token")):
            return None
        base = f"https://{host if ':' not in host else '[' + host + ']'}:{port}"
    if not token:
        try:
            with open(os.path.join(_SA_DIR, "token"), encoding="utf-8") as fh:
                token = fh.read().strip()
        except OSError:
            token = ""
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    elif os.path.exists(os.path.join(_SA_DIR, "ca.crt")):
        ctx.load_verify_locations(os.path.join(_SA_DIR, "ca.crt"))
    return base, token, ctx


def k8s_available():
    return k8s_endpoint() is not None


def _k8s_get(path):
    ep = k8s_endpoint()
    if not ep:
        raise RuntimeError("not running inside a Kubernetes cluster")
    base, token, ctx = ep
    req = urllib.request.Request(base + path, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"kubernetes API {path} -> HTTP {exc.code}: {exc.read()[:160].decode('utf-8', 'replace')}")


def _pick_port(ports, want):
    """Choose the service port: annotation (number or name) > http-ish name > first TCP."""
    tcp = [p for p in ports if (p.get("protocol") or "TCP") == "TCP"]
    if want:
        for p in tcp:
            if str(p.get("port")) == str(want) or p.get("name") == want:
                return p
    for p in tcp:
        if (p.get("name") or "").lower() in ("http", "web", "http-web", "www"):
            return p
    for p in tcp:
        if str(p.get("appProtocol") or "").lower() in ("http", "kubernetes.io/h2c"):
            return p
    return tcp[0] if tcp else None


def discover_kubernetes():
    """[service dict] for every Service in the cluster (see _norm for the shape)."""
    svcs = _k8s_get("/api/v1/services").get("items") or []
    ns_meta = {n["metadata"]["name"]: (n["metadata"].get("annotations") or {})
               for n in (_k8s_get("/api/v1/namespaces").get("items") or [])}
    slices = {}
    try:
        for es in _k8s_get("/apis/discovery.k8s.io/v1/endpointslices").get("items") or []:
            md = es["metadata"]
            owner = (md.get("labels") or {}).get("kubernetes.io/service-name")
            if owner:
                slices.setdefault((md["namespace"], owner), []).append(es)
    except RuntimeError:
        slices = None   # RBAC without endpointslices: treat every service as ready
    out = []
    for s in svcs:
        md, spec = s["metadata"], s.get("spec") or {}
        ns, name = md["namespace"], md["name"]
        if spec.get("type") == "ExternalName":
            continue
        if ns == "default" and name == "kubernetes":
            continue
        if "splitter.io/expose" in (md.get("labels") or {}):      # created by Splitter for its own mappings
            continue
        ann = md.get("annotations") or {}
        port = _pick_port(spec.get("ports") or [], ann.get("splitter.port"))
        if not port:
            continue
        cluster_ip = spec.get("clusterIP")
        ready = total = 0
        pod_servers = []
        if slices is not None:
            for es in slices.get((ns, name), []):
                tport = None
                for ep in es.get("ports") or []:
                    if ep.get("name") == port.get("name") or len(es.get("ports") or []) == 1:
                        tport = ep.get("port")
                for e in es.get("endpoints") or []:
                    total += 1
                    if (e.get("conditions") or {}).get("ready", True):
                        ready += 1
                        for a in e.get("addresses") or []:
                            if tport:
                                pod_servers.append(f"{a}:{tport}")
        else:
            ready = total = 1
        if cluster_ip and cluster_ip != "None":
            servers = [f"{cluster_ip}:{port['port']}"]
        else:                              # headless: talk to the pods directly
            servers = pod_servers
        out.append({"provider": "kubernetes", "namespace": ns, "name": name, "id": f"{ns}/{name}",
                    "port": port["port"], "servers": servers, "ready": ready, "total": total,
                    "meta": ann, "ns_meta": ns_meta.get(ns, {}), "reachable": True, "note": ""})
    return out


# --------------------------------------------------------------------------
# Swarm provider (Docker Engine API)
# --------------------------------------------------------------------------
def _self_networks():
    """Network IDs this Splitter container is attached to, or None when it isn't
    containerised (then any VIP is assumed reachable)."""
    try:
        cid = socket.gethostname()
        info = docker_detect._api_get(f"/containers/{cid}/json")
        return {n.get("NetworkID") for n in (info.get("NetworkSettings", {}).get("Networks") or {}).values()}, info.get("Id")
    except Exception:
        return None, None


_attach_tried = {}   # network id -> monotonic time of the last attempt (retry after 5 min)


def _own_service():
    """(service_id, service_name) of the Swarm service Splitter itself runs as."""
    try:
        info = docker_detect._api_get(f"/containers/{socket.gethostname()}/json")
        lab = (info.get("Config") or {}).get("Labels") or {}
        return lab.get("com.docker.swarm.service.id"), lab.get("com.docker.swarm.service.name")
    except Exception:
        return None, None


def attach_networks(net_ids):
    """Add overlay networks to Splitter's OWN Swarm service so it can reach the
    services on them. This updates the service spec (Swarm allocates the
    addresses, so no VIP clashes) and rolls the task — a few seconds of ingress
    downtime, once per new network. Returns (attached_ids, error|None)."""
    now = time.monotonic()
    todo = [n for n in net_ids if now - _attach_tried.get(n, -1e9) > 300]
    if not todo:
        return [], None
    for n in todo:
        _attach_tried[n] = now
    sid, _name = _own_service()
    if not sid:
        return [], "Splitter is not running as a Swarm service, cannot attach networks"
    try:
        svc = docker_detect._api_get(f"/services/{sid}")
        spec = svc["Spec"]
        have = {n.get("Target") for n in (spec["TaskTemplate"].get("Networks") or [])}
        add = [n for n in todo if n not in have]
        if not add:
            return [], None
        spec["TaskTemplate"].setdefault("Networks", []).extend({"Target": n} for n in add)
        conn = docker_detect._UnixHTTPConnection(docker_detect.DOCKER_SOCK, timeout=30)
        conn.request("POST", f"/services/{sid}/update?version={svc['Version']['Index']}", body=json.dumps(spec),
                     headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        if resp.status != 200:
            return [], f"service update failed: HTTP {resp.status} {body[:160].decode('utf-8', 'replace')}"
        return add, None
    except Exception as exc:                   # noqa: BLE001
        return [], str(exc)


def _attachable(net):
    """Only real overlay networks: attaching e.g. the predefined `host` network (a service
    on host networking lists it as a VIP network) makes every Splitter task fail to start."""
    net = net or {}
    return net.get("Driver") == "overlay" and net.get("Scope") == "swarm" and not net.get("Ingress") and net.get("Name") != "ingress"


def discover_swarm():
    if not docker_detect.swarm_active():
        raise RuntimeError("this node is not a Swarm manager")
    mine, self_id = _self_networks()
    _sid, own_name = _own_service()
    networks = {n["Id"]: n for n in docker_detect._api_get("/networks")}
    out = []
    for s in docker_detect._api_get("/services"):
        spec = s.get("Spec") or {}
        labels = spec.get("Labels") or {}
        name = spec.get("Name")
        stack = labels.get("com.docker.stack.namespace") or "default"
        short = name[len(stack) + 1:] if name.startswith(stack + "_") else name
        endpoint = s.get("Endpoint") or {}
        vips = endpoint.get("VirtualIPs") or []
        want = labels.get("splitter.port")
        ports = [{"port": p.get("TargetPort"), "name": "", "protocol": (p.get("Protocol") or "tcp").upper()}
                 for p in (endpoint.get("Ports") or []) if p.get("TargetPort")]
        port = _pick_port(ports, want)
        port_n = int(want) if (want and str(want).isdigit()) else (port["port"] if port else 80)

        def _on_mine(nid):
            n = networks.get(nid) or {}
            return n.get("Name") not in ("ingress",) and (mine is None or nid in mine)

        servers, note, missing = [], "", []
        usable = [v for v in vips if _on_mine(v.get("NetworkID"))]
        if mine is None:
            # Splitter is on the host network, not on any overlay: VIPs are not routable
            # from here. Use the routing mesh instead — a published port answers on
            # 127.0.0.1 and Swarm load-balances the replicas.
            pub = [p for p in (endpoint.get("Ports") or []) if p.get("PublishedPort")]
            pick = next((p for p in pub if p.get("TargetPort") == port_n), pub[0] if pub else None)
            if pick:
                servers = [f"127.0.0.1:{pick['PublishedPort']}"]
            else:
                note = ("Splitter runs on the host network and this service publishes no port — publish one "
                        "(routing mesh) or run Splitter as a Swarm service (deploy/swarm/splitter-ingress.yml)")
        elif usable:
            servers = [f"{usable[0]['Addr'].split('/')[0]}:{port_n}"]
        elif vips:
            missing = [v["NetworkID"] for v in vips if _attachable(networks.get(v["NetworkID"]))]
            names = " ".join((networks.get(n) or {}).get("Name", n[:12]) for n in missing)
            note = (f"Splitter is not on network {names} — run: docker service update --network-add {names.split()[0] if names else '<net>'} "
                    f"{own_name or '<splitter-service>'}  (or enable auto-attach)") if missing else ""
        # task-level view: running count, plus pod-ish IPs for dnsrr services
        tasks = docker_detect._api_get("/tasks?filters=" + urllib.request.quote(json.dumps({"service": [name], "desired-state": ["running"]})))
        running = [t for t in tasks if (t.get("Status") or {}).get("State") == "running"]
        if not servers and not vips and mine is not None:
            for t in running:
                for att in t.get("NetworksAttachments") or []:
                    nid = (att.get("Network") or {}).get("ID")
                    if _on_mine(nid) and att.get("Addresses"):
                        servers.append(f"{att['Addresses'][0].split('/')[0]}:{port_n}")
        out.append({"provider": "swarm", "namespace": stack, "name": short, "id": name,
                    "port": port_n, "servers": servers, "ready": len(running),
                    "total": ((spec.get("Mode") or {}).get("Replicated") or {}).get("Replicas") or len(running),
                    "meta": labels, "ns_meta": {}, "reachable": bool(servers), "note": note,
                    "missing_nets": missing if not servers else []})
    return out


def resolve_provider(settings):
    p = settings.get("provider", "auto")
    if p != "auto":
        return p
    if k8s_available():
        return "kubernetes"
    if docker_detect.available() and docker_detect.swarm_active():
        return "swarm"
    return None


def discover(settings):
    p = resolve_provider(settings)
    if p == "kubernetes":
        return p, discover_kubernetes()
    if p == "swarm":
        return p, discover_swarm()
    raise RuntimeError("no Kubernetes API or Swarm manager found — run Splitter in a cluster, "
                       "or mount the Docker socket on a Swarm manager")


# --------------------------------------------------------------------------
# Policy + routing table
# --------------------------------------------------------------------------
def _truthy(v):
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _hosts_for(svc, base):
    custom = (svc["meta"].get("splitter.host") or "").strip()
    if custom:
        return [h.strip().lower() for h in custom.split(",") if h.strip()]
    # DNS labels: lowercase, underscores (swarm stack_service) -> dashes
    clean = lambda x: re.sub(r"[^a-z0-9-]", "-", x.lower()).strip("-")
    return [f"{clean(svc['name'])}.{clean(svc['namespace'])}.{base}"]


def build_routes(services, settings, acl_exists=lambda n: True):
    """Apply policy. Returns (routes, annotated_services, conflicts).

    Each annotated service gets: hosts, path, status (exposed | hidden | no-endpoints |
    unreachable | invalid | conflict), reason."""
    base = settings.get("base_domain") or "ingress.local"
    routes, seen, conflicts = [], {}, []
    for svc in sorted(services, key=lambda s: (s["namespace"], s["name"])):
        svc["hosts"] = _hosts_for(svc, base)
        svc["path"] = (svc["meta"].get("splitter.path") or "/").strip() or "/"
        svc["policy"] = namespace_policy(settings, svc["namespace"])
        flag = svc["meta"].get("splitter.expose")
        exposed = _truthy(flag) if flag is not None and str(flag).strip() != "" else namespace_exposed(settings, svc["namespace"])
        svc["status"], svc["reason"] = "exposed", ""
        if not exposed:
            svc["status"], svc["reason"] = "hidden", ("service label/annotation" if flag is not None else
                                                      "namespace policy" if svc["policy"]["expose"] is False else
                                                      "system namespace" if svc["namespace"] in SYSTEM_NAMESPACES else "default policy")
            continue
        bad = [h for h in svc["hosts"] if not _HOST_RE.match(h)]
        if bad or not _PATH_RE.match(svc["path"]):
            svc["status"], svc["reason"] = "invalid", f"bad host/path: {', '.join(bad) or svc['path']}"
            continue
        acl = (svc["meta"].get("splitter.access-list") or svc["policy"]["access_list"] or "").strip()
        if acl and (not _ACL_RE.match(acl) or not acl_exists(acl)):
            svc["status"], svc["reason"] = "invalid", f"unknown access list {acl!r}"
            continue
        if not svc["servers"]:
            svc["status"], svc["reason"] = "unreachable", svc.get("note") or "no address to proxy to"
            if svc["provider"] == "swarm":
                continue
        elif not svc["ready"]:
            svc["status"], svc["reason"] = "no-endpoints", "no ready endpoints — clients get 503"
        for h in svc["hosts"]:
            key = (h, svc["path"])
            if key in seen:
                svc["status"], svc["reason"] = "conflict", f"{h}{svc['path']} already served by {seen[key]}"
                conflicts.append({"host": h, "path": svc["path"], "service": svc["id"], "owner": seen[key]})
                break
            seen[key] = svc["id"]
        else:
            routes.append({"id": svc["id"], "namespace": svc["namespace"], "hosts": svc["hosts"], "path": svc["path"],
                           "servers": svc["servers"], "ready": svc["ready"], "access_list": acl,
                           "rate_rps": svc["policy"]["rate_rps"], "unreachable": not svc["servers"]})
    return routes, services, conflicts


# --------------------------------------------------------------------------
# nginx rendering
# --------------------------------------------------------------------------
def _up_name(route):
    return "ing_" + hashlib.sha1(f"{route['id']}|{route['path']}".encode()).hexdigest()[:10]


def _zone(ns):
    return "ing_rl_" + re.sub(r"[^a-zA-Z0-9]", "_", ns)[:40]


def render(routes, settings):
    port = int(settings.get("http_port") or 80)
    L = ["# Managed by Splitter — cluster ingress. Generated; do not edit.",
         f"# routes: {len(routes)}", ""]
    L += ["map $http_upgrade $splitter_ing_conn {", "    default upgrade;", "    ''      close;", "}", "",
          "log_format splitter_ingress '$remote_addr [$time_local] $host \"$request\" $status $body_bytes_sent '",
          "                           'rt=$request_time up=$upstream_addr';", ""]
    zones = sorted({r["namespace"] for r in routes if r["rate_rps"]})
    for ns in zones:
        rps = max(r["rate_rps"] for r in routes if r["namespace"] == ns and r["rate_rps"])
        L.append(f"limit_req_zone $binary_remote_addr zone={_zone(ns)}:10m rate={rps}r/s;")
    if zones:
        L.append("")
    for r in routes:
        if r["unreachable"]:
            continue
        L.append(f"upstream {_up_name(r)} {{")
        if len(r["servers"]) == 1:
            # nginx never retries a group with a single peer. A ClusterIP/VIP is one
            # address that fans out to many pods, so list it 3x (never marked down):
            # a retry then lands on a different pod after a pod vanishes.
            L += [f"    server {r['servers'][0]} max_fails=0;"] * 3
        else:
            L += [f"    server {srv};" for srv in r["servers"]]
        L += ["    keepalive 16;", "}", ""]
    L += ["server {", f"    listen {port} default_server;", "    server_name _;",
          "    access_log off;",
          "    location = /healthz { default_type text/plain; return 200 'ok\\n'; }",
          "    location / {", "        default_type application/json;",
          "        return 404 '{\"ok\":false,\"error\":\"no ingress route for this host\"}\\n';", "    }", "}", ""]
    by_host = {}
    for r in routes:
        for h in r["hosts"]:
            by_host.setdefault(h, []).append(r)
    for host in sorted(by_host):
        rs = sorted(by_host[host], key=lambda r: -len(r["path"]))
        L += ["server {", f"    listen {port};", f"    server_name {host};",
              f"    access_log {LOG_DIR}/access.log splitter_ingress;",
              f"    error_log {LOG_DIR}/error.log warn;", "    client_max_body_size 64m;"]
        for r in rs:
            loc = r["path"]
            L.append("    location / {" if loc == "/" else f"    location ^~ {loc} {{")
            if r["access_list"]:
                L.append(f"        include {config.ACL_CONF_DIR}/{r['access_list']}.conf;")
            if r["rate_rps"]:
                L.append(f"        limit_req zone={_zone(r['namespace'])} burst={max(10, r['rate_rps'] * 2)} nodelay;")
            if r["unreachable"] or not r["ready"]:
                L += ["        default_type application/json;",
                      "        return 503 '{\"ok\":false,\"error\":\"service has no ready endpoints\"}\\n';"]
            else:
                L += [f"        proxy_pass http://{_up_name(r)};",
                      "        proxy_http_version 1.1;",
                      "        proxy_set_header Host $host;",
                      "        proxy_set_header X-Real-IP $remote_addr;",
                      "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
                      "        proxy_set_header X-Forwarded-Proto $scheme;",
                      f"        proxy_set_header X-Splitter-Namespace {r['namespace']};",
                      "        proxy_set_header Upgrade $http_upgrade;",
                      "        proxy_set_header Connection $splitter_ing_conn;",
                      # A pod can vanish before kube-proxy/the VIP notices: fail fast on connect and
                      # retry (the retry lands on a live endpoint) instead of hanging for 60s.
                      "        proxy_connect_timeout 2s;",
                      "        proxy_next_upstream error timeout http_502 http_503 http_504;",
                      "        proxy_next_upstream_tries 5;",
                      "        proxy_next_upstream_timeout 10s;",
                      "        proxy_read_timeout 300s;"]
            L.append("    }")
        if not any(r["path"] == "/" for r in rs):
            # Only sub-paths are routed for this host: everything else must be a
            # clean 404, not nginx's default "Welcome" page from the built-in root.
            L += ["    location / {", "        default_type application/json;",
                  "        return 404 '{\"ok\":false,\"error\":\"no ingress route for this path\"}\\n';", "    }"]
        L += ["}", ""]
    return "\n".join(L)


@nm._locked
def _apply(content):
    """Write `content` to CONF_PATH if it changed; validate + reload; roll back on
    failure. Returns (changed, ok, steps)."""
    steps = []
    if config.SIMULATE:
        return True, True, [nm.StepResult("Write ingress config", True, f"[simulated] {CONF_PATH}", simulated=True)]
    try:
        current = open(CONF_PATH, encoding="utf-8").read()
    except OSError:
        current = None
    if current == content:
        return False, True, steps
    os.makedirs(os.path.dirname(CONF_PATH), exist_ok=True)
    os.makedirs(LOG_DIR, exist_ok=True)
    with open(CONF_PATH, "w", encoding="utf-8") as fh:
        fh.write(content)
    steps.append(nm.StepResult("Write ingress config", True, f"wrote {CONF_PATH}"))
    test = nm.test_config()
    steps.append(test)
    if not test["ok"]:
        try:
            if current is None:
                os.remove(CONF_PATH)
            else:
                with open(CONF_PATH, "w", encoding="utf-8") as fh:
                    fh.write(current)
        except OSError:
            pass
        steps.append(nm.StepResult("Roll back ingress config", True, "restored previous config after failed nginx -t"))
        return True, False, steps
    rl = nm.reload_nginx()
    steps.append(rl)
    return True, bool(rl["ok"]), steps


@nm._locked
def _remove_conf():
    try:
        if os.path.exists(CONF_PATH):
            os.remove(CONF_PATH)
            if nm.test_config()["ok"]:
                nm.reload_nginx()
            return True
    except OSError:
        pass
    return False


# --------------------------------------------------------------------------
# Sync loop
# --------------------------------------------------------------------------
def sync_once(force=False):
    """One discovery → policy → render → apply pass. Returns the STATE dict."""
    with _sync_lock:
        settings = get_settings()
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if INGRESS_ONLY and not _declared["good"]:
            # A replica that has never seen a valid config must not serve guessed defaults:
            # stay un-ready (nothing listens on the ingress port) so a rolling update stalls
            # / rolls back instead of replacing healthy replicas with a broken one.
            STATE.update(last_run=now, ok=False, error="no valid ingress config yet — not serving",
                         config_error=_declared["error"])
            return STATE
        if not settings["enabled"]:
            # Keep only the catch-all (/healthz + 404) so readiness probes and load
            # balancers stay healthy while ingress is switched off.
            if not config.SIMULATE:
                _apply(render([], settings))
            STATE.update(last_run=now, ok=None, error=None, provider=None, services=[], routes=0,
                         conflicts=[], hash=None, steps=[])
            return STATE
        try:
            provider, services = discover(settings)
            if INGRESS_ONLY:
                _sync_declared_acls(settings)
                acl_ok = lambda n: n in (settings.get("access_lists") or {})
            else:
                acl_ok = lambda n: bool(storage.access_get(n))
            routes, services, conflicts = build_routes(services, settings, acl_ok)
            if provider == "swarm" and settings.get("swarm_auto_attach") and cluster.is_leader():
                need = sorted({n for sv in services if sv.get("status") in ("unreachable",) for n in sv.get("missing_nets") or []})
                if need:
                    done, aerr = attach_networks(need)
                    if done or aerr:
                        STATE["attach"] = {"at": now, "networks": done, "error": aerr}
            content = render(routes, settings)
            digest = hashlib.sha1(content.encode()).hexdigest()[:12]
            changed, ok, steps = _apply(content) if (force or digest != STATE.get("hash")) else (False, True, [])
            STATE.update(last_run=now, ok=ok, error=None if ok else "nginx rejected the generated config (rolled back)",
                         config_error=_declared["error"] if INGRESS_ONLY else None,
                         provider=provider, services=services, routes=len(routes), conflicts=conflicts,
                         hash=digest if ok else STATE.get("hash"), steps=steps or STATE.get("steps", []))
            if changed:
                STATE["applied"] = now
        except Exception as exc:               # noqa: BLE001 — keep the loop alive, show the reason
            STATE.update(last_run=now, ok=False, error=str(exc))
        return STATE


def wake():
    _wake.set()


def start_scheduler():
    """Daemon thread: re-sync every `interval` seconds (and immediately on wake())."""
    global _started
    if _started or config.SIMULATE:
        return
    _started = True

    def _loop():
        while True:
            try:
                sync_once()
            except Exception:
                pass
            _wake.wait(timeout=max(2, int(get_settings().get("interval") or 5)))
            _wake.clear()

    threading.Thread(target=_loop, name="ingress-sync", daemon=True).start()


def snapshot():
    s = get_settings()
    out = dict(STATE)
    out["settings"] = s
    out["provider_resolved"] = resolve_provider(s) if s["enabled"] else None
    out["namespaces"] = namespace_summary(out.get("services") or [], s)
    out["services"] = [{k: v for k, v in svc.items() if k not in ("meta", "ns_meta")} for svc in out.get("services") or []]
    out["conf_path"] = CONF_PATH
    out["ingress_only"] = INGRESS_ONLY
    return out


def replica_status():
    """Small public summary for probes / `kubectl exec curl` (no settings, no secrets)."""
    return {"ok": STATE.get("ok") is not False, "ingress_only": INGRESS_ONLY, "provider": STATE.get("provider"),
            "routes": STATE.get("routes", 0), "services": len(STATE.get("services") or []),
            "last_run": STATE.get("last_run"), "applied": STATE.get("applied"), "hash": STATE.get("hash"),
            "error": STATE.get("error"), "config_error": _declared["error"] if INGRESS_ONLY else None}


def namespace_summary(services, settings):
    names = {s["namespace"] for s in services} | set((settings.get("namespaces") or {}).keys())
    out = []
    for ns in sorted(names):
        mine = [s for s in services if s["namespace"] == ns]
        pol = namespace_policy(settings, ns)
        out.append({"name": ns, "services": len(mine),
                    "exposed": sum(1 for s in mine if s.get("status") in ("exposed", "no-endpoints")),
                    "policy": pol, "effective_expose": namespace_exposed(settings, ns),
                    "system": ns in SYSTEM_NAMESPACES})
    return out
