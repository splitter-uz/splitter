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
Swarm: the leader publishes exactly the ports the mappings use, by updating Splitter's own
service. Swarm replaces the replicas to do that, so edits are collected into one update. While
replicas with the old and the new port list run side by side Docker's routing mesh drops traffic
to ALL ports (seen on 29.6; start-first can even leave it dead), so they are replaced together:
measured 8 s, against 23 s one by one with two replicas. Ports from the stack file stay as they are.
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
PORTS_LABEL = "splitter.managed-ports"        # what we published, to tell it from the stack's own ports
# Publishing one of these on every node would cut off SSH or the Swarm itself.
NODE_PORTS = {("tcp", 22): "SSH", ("tcp", 2377): "Docker Swarm", ("tcp", 7946): "Docker Swarm",
              ("udp", 7946): "Docker Swarm", ("udp", 4789): "Docker Swarm"}
UPDATE_LABEL = "splitter.update-config"       # the stack's own update settings while ours are in place
SETTLE = 3                                    # seconds without further edits before the ports change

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
def _entries(ports):
    """API port list -> {(proto, port in the replica, port on the nodes)}"""
    return {(p.get("Protocol", "tcp"), p["TargetPort"], p.get("PublishedPort")) for p in ports or []}


def _parse_label(text):
    out = set()
    for item in filter(None, (text or "").split(",")):
        proto, target, pub = re.split(r"[/:]", item)
        out.add((proto, int(target), int(pub)))
    return out


def plan_ports(mappings, base, taken):
    """(ports to publish besides `base`, {mapping: why it can't be}). `taken`: {(proto, node port): owner}."""
    want, errors, owner = set(), {}, {(pr, pub): (t, "the Splitter stack") for pr, t, pub in base}
    for m in mappings:
        proto, port, ident = _proto(m), _port(m), _ident(m)
        kind = m.get("expose") or default_kind()
        in_base = [pub for pr, t, pub in base if (pr, t) == (proto, port)]
        if kind == "internal":
            if in_base:
                errors[ident] = f"Port {port} is published by the Splitter stack, so it can't be internal."
            continue
        if kind != "nodeport":
            errors[ident] = "Docker Swarm has no load balancer - choose Node port"
            continue
        if in_base and m.get("node_port") in (None, *in_base):
            continue
        pub = int(m.get("node_port") or port)
        used = NODE_PORTS.get((proto, pub)) or taken.get((proto, pub))
        target, by = owner.get((proto, pub), (port, None))
        if used or target != port:
            errors[ident] = f"Port {pub}/{proto} on the nodes is already used by {used or by} - set another node port."
            continue
        owner[(proto, pub)] = (port, ident)
        want.add((proto, port, pub))
    return want, errors


def _swarm_view():
    """(our service, ports of the stack file, ports we added, {(proto, node port): other service})"""
    me = cluster.store().service_id
    svc = docker_detect._api_get(f"/services/{me}")
    spec = svc["Spec"]
    current = _entries((spec.get("EndpointSpec") or {}).get("Ports"))
    managed = _parse_label((spec.get("Labels") or {}).get(PORTS_LABEL)) & current
    taken = {}
    for o in docker_detect._api_get("/services"):
        if o["ID"] != me:
            for pr, _t, pub in _entries((o.get("Endpoint") or {}).get("Ports")):
                taken[(pr, pub)] = "service " + o["Spec"]["Name"]
    return svc, current - managed, managed, taken


def check(m):
    """Raises ValueError when `m`, about to be saved, can't be exposed (Swarm)."""
    if cluster.MODE != "swarm":
        return
    others = [o for o in active() if _ident(o) != _ident(m)]
    _svc, base, _managed, taken = _swarm_view()
    err = plan_ports(others + [m], base, taken)[1].get(_ident(m))
    if err:
        raise ValueError(err)


_settling = {"want": None, "since": 0.0}


def _publish(svc, base, want):
    spec = json.loads(json.dumps(svc["Spec"]))
    keep = [p for p in (spec.get("EndpointSpec") or {}).get("Ports") or [] if _entries([p]) <= base]
    spec.setdefault("EndpointSpec", {})["Ports"] = keep + [
        {"Protocol": pr, "TargetPort": t, "PublishedPort": pub, "PublishMode": "ingress"} for pr, t, pub in sorted(want)]
    spec["Labels"] = {**(spec.get("Labels") or {}), PORTS_LABEL: ",".join(f"{pr}/{t}:{pub}" for pr, t, pub in sorted(want))}
    spec["Labels"].setdefault(UPDATE_LABEL, json.dumps(spec.get("UpdateConfig")))
    # pause, not rollback: a rollback would drop the ports again and we would retry for ever
    spec["UpdateConfig"] = {**(spec.get("UpdateConfig") or {}), "Parallelism": 0, "Order": "stop-first", "FailureAction": "pause"}
    cluster.store().request("POST", f"/services/{svc['ID']}/update?version={svc['Version']['Index']}", spec)


def _restore_update_config(svc):
    """Image updates are meant to roll the way the stack file says. Doesn't restart anything."""
    spec = json.loads(json.dumps(svc["Spec"]))
    orig = json.loads(spec["Labels"].pop(UPDATE_LABEL))
    spec.pop("UpdateConfig", None)
    if orig:
        spec["UpdateConfig"] = orig
    cluster.store().request("POST", f"/services/{svc['ID']}/update?version={svc['Version']['Index']}", spec)


def _sync_swarm(mappings):
    svc, base, managed, taken = _swarm_view()
    want, errors = plan_ports(mappings, base, taken)
    state = (svc.get("UpdateStatus") or {}).get("State") or ""
    rolling = state in ("updating", "rollback_started")
    if want == managed:
        _settling["want"] = None
        if state in ("", "completed") and UPDATE_LABEL in (svc["Spec"].get("Labels") or {}):
            _restore_update_config(svc)
    elif _settling["want"] != want:
        _settling.update(want=want, since=time.monotonic())
    elif not rolling and time.monotonic() - _settling["since"] >= SETTLE:
        cluster.log.info("expose: publishing %s", sorted(want))
        _publish(svc, base, want)
        _settling["want"], rolling, managed = None, True, want
    status = {}
    for m in mappings:
        ident, port, proto = _ident(m), _port(m), _proto(m)
        kind, addr, note = m.get("expose") or default_kind(), None, None
        if ident not in errors:
            if kind == "internal":
                addr = f"{cluster.store().service}:{port}"
            else:
                pubs = {pub for pr, t, pub in base | managed if (pr, t) == (proto, port)}
                pub = m.get("node_port") or (port if port in pubs else next(iter(pubs), port))
                addr = f"<node>:{pub}"
                if pub not in pubs or (rolling and (proto, port, pub) in managed):
                    note = "opening the port - the replicas are restarting"
                elif state == "paused":
                    errors[ident] = "Swarm paused the port update - see `docker service ps`"
        status[ident] = {"kind": kind, "address": addr, "error": errors.get(ident), "note": note}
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
            _wake.wait(timeout=SETTLE if _settling["want"] is not None else 10)
            _wake.clear()
            time.sleep(1)                         # let a burst of edits settle into one update
            try:
                sync_once()
            except Exception as exc:              # noqa: BLE001
                cluster.log.warning("expose: %s", exc)
                for v in STATUS.values():
                    v["error"] = str(exc)[:300]

    threading.Thread(target=_loop, name="expose", daemon=True).start()
