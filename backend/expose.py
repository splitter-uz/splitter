"""
Expose mappings outside the cluster (cluster mode only).

Every replica listens on a mapping's port; this module makes that port reachable, the
way each platform does it. The leader reconciles continuously, so a deleted Service or a
`docker stack deploy` that reset the ports heals by itself.

  expose        Kubernetes                       Docker Swarm
  internal      ClusterIP Service                nothing published (overlay only)
  nodeport      NodePort Service                 a published port (routing mesh: every node)
  loadbalancer  LoadBalancer Service, own IP     - (rejected)

Kubernetes: a Stream mapping gets its own Service; Reverse Proxy mappings with the same
exposure share one, because HTTP is routed by host name.
Swarm: Splitter never changes the published ports of its own running service - that restarts
the replicas and, with start-first updates, can leave Docker's routing mesh dead for ALL ports
of the service (seen on Docker 29.6). Instead the stack publishes a pool up front and a mapping
whose own port isn't published also listens on a free pool port, like a Kubernetes NodePort.
"""
import hashlib
import json
import os
import re
import threading
import time
import urllib.parse

import cluster
import config
import docker_detect
import storage

KINDS = ("internal", "nodeport", "loadbalancer")
RESERVED = {config.PORT: "the dashboard", int(os.environ.get("SPLITTER_STATUS_PORT", "8090")): "the status endpoint"}
MANAGED = "splitter.io/expose"

STATUS = {}                       # "domain:port" -> {"kind", "address", "error"}
_wake = threading.Event()
_run = threading.Lock()
_started = False


def default_kind():
    d = os.environ.get("SPLITTER_DEFAULT_EXPOSE", "nodeport").strip().lower()
    if d == "clusterip":
        d = "internal"
    return d if d in KINDS and not (d == "loadbalancer" and cluster.MODE == "swarm") else "nodeport"


def _port(m):
    return int(m.get("listen_port") or config.LISTEN_PORT)


def _proto(m):
    return "udp" if m.get("transport") == "udp" else "tcp"


def _ident(m):
    return f"{m['domain']}:{_port(m)}"


def validate(kind, node_port, lb_ip, listen_port):
    """Clean form values -> (kind, node_port|None, lb_ip|None). Raises ValueError."""
    import ipaddress
    kind = (kind or "").strip().lower() or default_kind()
    if kind not in KINDS:
        raise ValueError("Expose must be internal, nodeport or loadbalancer.")
    if kind == "loadbalancer" and cluster.MODE == "swarm":
        raise ValueError("Docker Swarm has no load balancer of its own - use Node port and put your balancer in front of the nodes.")
    if listen_port in RESERVED:
        raise ValueError(f"Port {listen_port} is used by {RESERVED[listen_port]} - pick another listen port.")
    np = None
    if kind == "nodeport" and str(node_port or "").strip():
        if not str(node_port).strip().isdigit():
            raise ValueError("Node port must be a number.")
        np = int(node_port)
        lo, hi = (30000, 32767) if cluster.MODE == "kubernetes" else (1, 65535)
        if not lo <= np <= hi:
            raise ValueError(f"Node port must be {lo}-{hi}.")
    ip = (lb_ip or "").strip() if kind == "loadbalancer" else ""
    if ip:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise ValueError("Load balancer IP is not a valid address.")
    return kind, np, ip or None


def active():
    return [m for m in storage.list_mappings() if m.get("enabled", True)]


# --------------------------------------------------------------------------
# Kubernetes
# --------------------------------------------------------------------------
def _selector():
    raw = os.environ.get("SPLITTER_POD_SELECTOR", "app=splitter")
    return dict(p.split("=", 1) for p in raw.split(",") if "=" in p)


# One replica per node (DaemonSet): node ports can keep the caller's address on every node.
NODEPORT_LOCAL = os.environ.get("SPLITTER_NODEPORT_POLICY", "").lower() == "local"


def _needs_client_ip(m):
    return bool(m.get("access_list"))


def desired_services(mappings, service, ns):
    """{name: Service manifest} for the given mappings."""
    out = {}
    for m in mappings:
        kind = m.get("expose") or default_kind()
        port, proto = _port(m), _proto(m).upper()
        if m.get("waf_bound"):
            key = f"{kind}|{m.get('lb_ip') or ''}"
            name = f"{service}-http-{kind}" + ("-" + hashlib.sha1(key.encode()).hexdigest()[:6] if m.get("lb_ip") else "")
        else:
            slug = re.sub(r"[^a-z0-9]+", "-", m["domain"].lower()).strip("-")[:28].strip("-")
            name = f"{service}-map-{slug}-{hashlib.sha1(_ident(m).encode()).hexdigest()[:6]}"
        svc = out.setdefault(name, {
            "apiVersion": "v1", "kind": "Service",
            "metadata": {"name": name, "namespace": ns, "labels": {MANAGED: service}, "annotations": {}},
            "spec": {"type": {"internal": "ClusterIP", "nodeport": "NodePort", "loadbalancer": "LoadBalancer"}[kind],
                     "selector": _selector(), "ports": []}})
        idents = [i for i in svc["metadata"]["annotations"].get("splitter.io/mappings", "").split(",") if i]
        svc["metadata"]["annotations"]["splitter.io/mappings"] = ",".join(idents + [_ident(m)])
        wanted = [(port, m.get("node_port"))]
        if m.get("waf_bound") and m.get("has_cert") and m.get("ssl_forced") and port != 80:
            wanted.append((80, None))             # the HTTP -> HTTPS redirect
        for p, np in wanted:
            if any(x["port"] == p and x["protocol"] == proto for x in svc["spec"]["ports"]):
                continue
            entry = {"name": f"{proto.lower()}-{p}", "port": p, "targetPort": p, "protocol": proto}
            if np:
                entry["nodePort"] = np
            svc["spec"]["ports"].append(entry)
        if kind != "internal":
            # Local keeps the caller's address (access lists need it) but only nodes running a
            # replica answer; Cluster answers on every node and hides the address.
            local = kind == "loadbalancer" or NODEPORT_LOCAL or _needs_client_ip(m)
            if local or "externalTrafficPolicy" not in svc["spec"]:
                svc["spec"]["externalTrafficPolicy"] = "Local" if local else "Cluster"
        if kind == "loadbalancer" and m.get("lb_ip"):
            svc["metadata"]["annotations"].update({"metallb.io/loadBalancerIPs": m["lb_ip"],
                                                   "metallb.io/allow-shared-ip": f"splitter-{service}"})
    for svc in out.values():
        svc["spec"]["ports"].sort(key=lambda p: (p["port"], p["protocol"]))
        svc["metadata"]["annotations"]["splitter.io/spec"] = hashlib.sha1(
            json.dumps(svc, sort_keys=True).encode()).hexdigest()
    return out


def _spec_hash(svc):
    return (svc["metadata"].get("annotations") or {}).get("splitter.io/spec")


def _sync_kubernetes(mappings):
    st = cluster.store()
    base = f"/api/v1/namespaces/{st.ns}/services"
    want = desired_services(mappings, st.service, st.ns)
    have = {s["metadata"]["name"]: s for s in
            st.request("GET", f"{base}?labelSelector=" + urllib.parse.quote(f"{MANAGED}={st.service}"))["items"]}
    errors, owner = {}, []
    owner_name = os.environ.get("SPLITTER_OWNER_SERVICE")      # uninstalling Splitter removes these Services too
    if owner_name and any(n not in have or _spec_hash(have[n]) != _spec_hash(want[n]) for n in want):
        o = st.request("GET", f"{base}/{owner_name}", missing_ok=True)
        if o:
            owner = [{"apiVersion": "v1", "kind": "Service", "name": owner_name, "uid": o["metadata"]["uid"]}]
    for name in have.keys() - want.keys():
        st.request("DELETE", f"{base}/{name}", missing_ok=True)
    for name, svc in want.items():
        cur = have.get(name)
        if cur and _spec_hash(cur) == _spec_hash(svc):
            continue
        svc["metadata"]["ownerReferences"] = owner
        try:
            if cur:
                body = json.loads(json.dumps(svc))
                body["metadata"]["resourceVersion"] = cur["metadata"]["resourceVersion"]
                body["spec"]["clusterIP"] = cur["spec"].get("clusterIP")
                # keep auto-assigned node ports stable across edits
                old = {(p["port"], p.get("protocol", "TCP")): p.get("nodePort") for p in cur["spec"].get("ports", [])}
                if svc["spec"]["type"] != "ClusterIP":
                    for p in body["spec"]["ports"]:
                        if not p.get("nodePort") and old.get((p["port"], p["protocol"])):
                            p["nodePort"] = old[(p["port"], p["protocol"])]
                have[name] = st.request("PUT", f"{base}/{name}", body)
            else:
                have[name] = st.request("POST", base, svc)
        except cluster.ClusterError as exc:
            msg = str(exc)
            try:
                msg = json.loads(msg[msg.index("{"):])["message"]
            except (ValueError, KeyError):
                pass
            errors[name] = msg[:300]
    status = {}
    for name, svc in want.items():
        live = have.get(name) or {}
        ports = {p["port"]: p for p in (live.get("spec") or {}).get("ports", [])}
        lb = [i.get("ip") or i.get("hostname") for i in ((live.get("status") or {}).get("loadBalancer") or {}).get("ingress") or []]
        for ident in svc["metadata"]["annotations"]["splitter.io/mappings"].split(","):
            port = int(ident.rsplit(":", 1)[1])
            kind = {"ClusterIP": "internal", "NodePort": "nodeport", "LoadBalancer": "loadbalancer"}[svc["spec"]["type"]]
            addr, note = None, errors.get(name)
            if kind == "internal":
                addr = f"{name}.{st.ns}.svc:{port}"
            elif kind == "nodeport" and (ports.get(port) or {}).get("nodePort"):
                addr = f"<node>:{ports[port]['nodePort']}"
            elif kind == "loadbalancer":
                addr = f"{lb[0]}:{port}" if lb else None
                note = note or (None if lb else "waiting for an external IP (is MetalLB or a cloud load balancer installed?)")
            status[ident] = {"kind": kind, "address": None if errors.get(name) else addr, "error": note, "service": name}
    return status


# --------------------------------------------------------------------------
# Docker Swarm
# --------------------------------------------------------------------------
def published(ports):
    """Endpoint ports of our service -> {(proto, port inside the replica): port on the nodes}."""
    return {(p.get("Protocol", "tcp"), p["TargetPort"]): p["PublishedPort"] for p in ports or [] if p.get("PublishedPort")}


def own_ports():
    svc = docker_detect._api_get(f"/services/{cluster.store().service_id}")
    return published(((svc.get("Endpoint") or {}).get("Ports")))


def pick_listen(m, mappings, pub):
    """The additional port `m` has to listen on to be reachable from outside, or None when its
    own port is published. Raises ValueError. `mappings` = all other mappings."""
    port, proto = _port(m), _proto(m)
    kind, want = m.get("expose") or default_kind(), m.get("node_port")
    http_ok = bool(m.get("waf_bound"))
    used = {}                                     # port in the replica -> mapping (None = shareable by HTTP host name)
    for o in mappings:
        if _proto(o) != proto:
            continue
        for p in (_port(o), o.get("extra_listen")):
            if p and not (http_ok and o.get("waf_bound") and o["domain"] != m["domain"]):
                used[p] = _ident(o)
    if port in used:
        raise ValueError(f"Port {port} is already used by {used[port]}")
    if kind == "internal":
        if (proto, port) in pub:
            raise ValueError(f"Port {port} is published on every node, so it can't be internal - pick a listen port outside the published ones.")
        return None
    free = {t: n for (pr, t), n in pub.items() if pr == proto and t not in used and t not in RESERVED}
    if want:
        target = next((t for t, n in free.items() if n == int(want)), None)
        if target is None:
            raise ValueError(f"Node port {want} is not available: use a free port that the Splitter stack publishes ({_ranges(free.values())}).")
        return None if target == port else target
    if port in free:
        return None
    keep = m.get("extra_listen")
    pool = [t for t in free if t not in (80, 443)]
    if keep in pool:
        return keep
    if http_ok:                                   # same port, other host name: share the node port as well
        for o in mappings:
            if o.get("waf_bound") and _port(o) == port and o.get("extra_listen") in pool:
                return o["extra_listen"]
        taken = {o.get("extra_listen") for o in mappings} | {_port(o) for o in mappings}
        pool = [t for t in pool if t not in taken]
    if not pool:
        raise ValueError(f"No free published {proto.upper()} port is left - publish more in the stack file (SPLITTER_PORT_POOL).")
    return max(pool)                              # from the top: people pick listen ports from the bottom


def _ranges(nums):
    out = []
    for n in sorted(nums):
        if out and n == out[-1][1] + 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in out) or "none left"


def assign(m):
    """Set what `m` needs in order to be reachable (Swarm). Raises ValueError."""
    if cluster.MODE != "swarm":
        m["extra_listen"] = None
        return
    others = [o for o in storage.list_mappings() if (o["domain"], _port(o)) != (m["domain"], _port(m)) and o.get("enabled", True)]
    m["extra_listen"] = pick_listen(m, others, own_ports())


def _sync_swarm(mappings):
    st, pub, status = cluster.store(), own_ports(), {}
    for m in mappings:
        kind, addr, err = m.get("expose") or default_kind(), None, None
        if kind == "loadbalancer":
            err = "Docker Swarm has no load balancer - choose Node port"
        elif kind == "internal":
            addr = f"{st.service}:{_port(m)}"
        else:
            node = pub.get((_proto(m), m.get("extra_listen") or _port(m)))
            addr = f"<node>:{node}" if node else None
            err = None if node else "its port is no longer published by the stack - save the mapping again to get a new one"
        status[_ident(m)] = {"kind": kind, "address": addr, "error": err}
    return status


# --------------------------------------------------------------------------
def sync_once():
    if not cluster.enabled() or not cluster.is_leader():
        return
    with _run:
        maps = active()
        new = _sync_kubernetes(maps) if cluster.MODE == "kubernetes" else _sync_swarm(maps)
        STATUS.clear()
        STATUS.update(new)


def wake():
    _wake.set()


def start_scheduler():
    global _started
    if _started or not cluster.enabled():
        return
    _started = True

    def _loop():
        while True:
            _wake.wait(timeout=10)
            _wake.clear()
            time.sleep(1)                         # let a burst of edits settle into one update
            try:
                sync_once()
            except Exception as exc:              # noqa: BLE001
                cluster.log.warning("expose: %s", exc)
                for v in STATUS.values():
                    v["error"] = str(exc)[:300]

    threading.Thread(target=_loop, name="expose", daemon=True).start()
