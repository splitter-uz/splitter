"""
Cluster mode — run Splitter as ONE service with N identical replicas.

SPLITTER_CLUSTER=swarm | kubernetes turns it on (unset = standalone, nothing here
runs). Every replica serves the same traffic; exactly one of them is the *leader*:

  * Leader      handles every dashboard/API request, runs the background jobs
                (backups, certificates, failover, port exposure…) and publishes the
                complete state as an immutable, versioned snapshot after each change.
  * Followers   pull new snapshots, validate and reload nginx, and forward any
                dashboard/API request they receive to the leader.

Nothing is kept on a volume: the snapshot lives in the orchestrator's own replicated
store, so no database is needed.

               lock / leader record                 snapshot
  swarm        labels of a Docker config (CAS)      a Docker config (encrypted)
  kubernetes   a coordination.k8s.io Lease (CAS)    a Secret

Both locks rely on the store's compare-and-swap (object version), never on clocks:
a replica takes over only after it has itself seen the record unchanged for TTL.
"""
import base64
import gzip
import hashlib
import hmac
import http.client
import io
import json
import logging
import os
import random
import signal
import socket
import subprocess
import tarfile
import threading
import time
import urllib.parse
import urllib.request

import config
import docker_detect

log = logging.getLogger("splitter.cluster")

MODE = os.environ.get("SPLITTER_CLUSTER", "").strip().lower()
if MODE in ("k8s", "kube"):
    MODE = "kubernetes"
NODE_ID = os.environ.get("POD_NAME") or socket.gethostname()
TTL = max(6, int(os.environ.get("SPLITTER_CLUSTER_TTL", "15")))
TICK = 2
RENEW_EVERY = TTL / 3
KEEP_SNAPSHOTS = 3
MAX_SNAPSHOT = 900 * 1024          # Docker configs and k8s Secrets both cap near 1 MB
KEY_FILE = os.environ.get("SPLITTER_CLUSTER_KEY_FILE", "/run/secrets/splitter_cluster_key")
FORWARDED = "X-Splitter-Forwarded"

HTTP_CONF_DIR = os.path.join(os.path.dirname(config.STREAM_CONF_DIR.rstrip("/")), "conf.d")
LE_DIR = "/etc/letsencrypt"
NGINX_PID = os.environ.get("SPLITTER_NGINX_PID", "/run/nginx.pid")

_lock = threading.RLock()          # serialises publish/apply
_count = threading.Lock()
_state = {"leader": None, "addrs": [], "is_leader": False, "gen": 0, "digest": None, "applied_at": None,
          "error": None, "renewed": 0.0, "seen_version": None, "seen_at": 0.0, "synced": False,
          "reload_due": False, "stopping": False, "rechecked": 0.0, "pending": None, "writers": 0}
_app = None
_store = None


def enabled():
    return MODE in ("swarm", "kubernetes")


def is_leader():
    """True when this process may change state. Always true outside cluster mode. A leader
    that couldn't renew steps down on its own before anybody else may take over."""
    if not enabled():
        return True
    return _state["is_leader"] and time.monotonic() - _state["renewed"] < TTL * 0.8


class ClusterError(Exception):
    pass


class Conflict(ClusterError):
    """Somebody else changed the lock record first."""


# --------------------------------------------------------------------------
# Snapshot: every file that defines what this instance serves
# --------------------------------------------------------------------------
_SKIP_DATA = {"docker_events.json"}
# Rendered by every replica on its own (ingress discovery) — never replicated.
_SKIP_CONF = {"splitter-ingress.conf"}


def _managed_files():
    """{archive name: path} of every replicated file."""
    out = {}

    def add(prefix, base, rel):
        path = os.path.join(base, rel)
        if os.path.islink(path) or os.path.isfile(path):
            out[f"{prefix}/{rel}"] = path

    def walk(prefix, base):
        for root, _dirs, files in os.walk(base):
            for f in files:
                if not f.endswith(".tmp"):
                    add(prefix, base, os.path.relpath(os.path.join(root, f), base))

    if os.path.isdir(config.DATA_DIR):
        for f in os.listdir(config.DATA_DIR):
            if (f.endswith(".json") and f not in _SKIP_DATA and not f.startswith("netstub_")) or f == "secret_key":
                add("data", config.DATA_DIR, f)
    walk("data/error_pages", config.ERROR_PAGES_DIR)
    walk("data/error_pages_nginx", config.ERROR_PAGES_NGINX_DIR)
    walk("ssl", config.SSL_DIR)
    walk("acl", config.ACL_CONF_DIR)
    walk("letsencrypt", LE_DIR)
    if os.path.isdir(config.STREAM_CONF_DIR):
        for f in os.listdir(config.STREAM_CONF_DIR):
            if f.endswith(".conf"):
                add("stream", config.STREAM_CONF_DIR, f)
    if os.path.isdir(HTTP_CONF_DIR):
        for f in os.listdir(HTTP_CONF_DIR):
            if f.startswith("splitter-") and f not in _SKIP_CONF and not f.endswith(".tmp"):
                add("http", HTTP_CONF_DIR, f)
        walk("http/splitter-snippets", os.path.join(HTTP_CONF_DIR, "splitter-snippets"))
    if os.path.isdir(config.WAF_MODSEC_DIR):      # engine mode etc.; the rule set itself ships in the image
        for f in os.listdir(config.WAF_MODSEC_DIR):
            if f.endswith(".conf"):
                add("modsec", config.WAF_MODSEC_DIR, f)
    return out


def _dest(name):
    """Archive name -> local path (None for anything unexpected)."""
    if name.startswith("/") or ".." in name.split("/"):
        return None
    for prefix, base in (("data/", config.DATA_DIR), ("ssl/", config.SSL_DIR), ("acl/", config.ACL_CONF_DIR),
                         ("stream/", config.STREAM_CONF_DIR), ("http/", HTTP_CONF_DIR), ("letsencrypt/", LE_DIR),
                         ("modsec/", config.WAF_MODSEC_DIR)):
        if name.startswith(prefix):
            return os.path.join(base, name[len(prefix):])
    return None


def pack():
    """Deterministic tar.gz of the managed files -> (bytes, digest)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, path in sorted(_managed_files().items()):
            info = tarfile.TarInfo(name)
            try:
                if os.path.islink(path):
                    info.type, info.linkname = tarfile.SYMTYPE, os.readlink(path)
                    tar.addfile(info)
                    continue
                with open(path, "rb") as fh:
                    data = fh.read()
                info.size, info.mode = len(data), os.stat(path).st_mode & 0o777
            except OSError:
                continue                      # vanished between listing and reading
            tar.addfile(info, io.BytesIO(data))
    raw = buf.getvalue()
    return gzip.compress(raw, 9, mtime=0), hashlib.sha256(raw).hexdigest()


def unpack(blob):
    """Make the local files match a snapshot. Returns True when nginx config changed."""
    raw = gzip.decompress(blob)
    want, conf_changed = {}, False
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        for m in tar.getmembers():
            path = _dest(m.name)
            if path and (m.isfile() or m.issym()):
                want[m.name] = (path, m.linkname if m.issym() else None,
                                None if m.issym() else tar.extractfile(m).read(), m.mode)
    for name, path in _managed_files().items():
        if name not in want:
            try:
                os.remove(path)
                conf_changed |= not name.startswith("data/")
            except OSError:
                pass
    for name, (path, link, data, mode) in want.items():
        try:
            if link is not None:
                if os.path.islink(path) and os.readlink(path) == link:
                    continue
            elif not os.path.islink(path):
                with open(path, "rb") as fh:
                    if fh.read() == data:
                        continue
        except OSError:
            pass
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        if os.path.lexists(tmp):
            os.remove(tmp)
        if link is not None:
            os.symlink(link, tmp)
        else:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode or 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            os.chmod(tmp, mode or 0o600)
        os.replace(tmp, path)
        conf_changed |= not name.startswith("data/") or name.startswith("data/error_pages_nginx/")
    return conf_changed


# --------------------------------------------------------------------------
# Encryption (Swarm): Docker configs are readable by any manager client, and the
# snapshot holds private keys. AES-256-CBC via openssl, then HMAC-SHA256.
# --------------------------------------------------------------------------
def _key():
    env = os.environ.get("SPLITTER_CLUSTER_KEY")
    if env:
        return env.encode()
    try:
        with open(KEY_FILE, "rb") as fh:
            return fh.read().strip()
    except OSError:
        return b""


def _openssl(args, data, key):
    p = subprocess.run(["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "20000", "-pass", "env:SPLITTER_ENC", *args],
                       input=data, capture_output=True, env={**os.environ, "SPLITTER_ENC": hashlib.sha256(b"enc" + key).hexdigest()})
    if p.returncode:
        raise ClusterError("openssl: " + p.stderr.decode("utf-8", "replace")[:160])
    return p.stdout


def encrypt(data, key):
    body = _openssl(["-salt"], data, key)
    return hmac.new(hashlib.sha256(b"mac" + key).digest(), body, "sha256").digest() + body


def decrypt(blob, key):
    tag, body = blob[:32], blob[32:]
    if not hmac.compare_digest(tag, hmac.new(hashlib.sha256(b"mac" + key).digest(), body, "sha256").digest()):
        raise ClusterError("snapshot cannot be decrypted — the cluster key differs from the one it was written with")
    return _openssl(["-d"], body, key)


# --------------------------------------------------------------------------
# Stores. record = {"holder", "addrs": [...], "beat", "gen", "ref", "digest"}
# --------------------------------------------------------------------------
class SwarmStore:
    LABEL = "splitter.cluster"

    def __init__(self):
        if not docker_detect.swarm_active():
            raise ClusterError("SPLITTER_CLUSTER=swarm needs /var/run/docker.sock of a Swarm manager node")
        self.key = _key()
        if len(self.key) < 16:
            raise ClusterError(f"cluster key missing or shorter than 16 characters — create the Docker secret "
                               f"mounted at {KEY_FILE} (openssl rand -hex 32 | docker secret create splitter_cluster_key -)")
        me = docker_detect._api_get(f"/containers/{socket.gethostname()}/json")
        labels = (me.get("Config") or {}).get("Labels") or {}
        self.service_id = labels.get("com.docker.swarm.service.id")
        self.service = labels.get("com.docker.swarm.service.name")
        if not self.service_id:
            raise ClusterError("SPLITTER_CLUSTER=swarm but this container is not part of a Swarm service")
        self.name = f"{self.service}-state"
        nets = (me.get("NetworkSettings") or {}).get("Networks") or {}
        self._nets = nets
        self.lock_id = None

    def addrs(self):
        """Overlay addresses other replicas can reach us on."""
        me = docker_detect._api_get(f"/containers/{socket.gethostname()}/json")
        nets = (me.get("NetworkSettings") or {}).get("Networks") or {}
        out = []
        for n, v in sorted(nets.items()):
            ip = v.get("IPAddress") or ((v.get("IPAMConfig") or {}).get("IPv4Address"))
            if ip and n not in ("ingress", "docker_gwbridge", "bridge"):
                out.append(ip)
        return out

    @staticmethod
    def request(method, path, body=None, missing_ok=False):
        conn = docker_detect._UnixHTTPConnection(docker_detect.DOCKER_SOCK, timeout=20)
        try:
            conn.request(method, path, body=None if body is None else json.dumps(body),
                         headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            data = resp.read()
        finally:
            conn.close()
        if resp.status == 404 and missing_ok:
            return None
        if resp.status in (200, 201, 204):
            return json.loads(data) if data.strip() else {}
        msg = data[:300].decode("utf-8", "replace").strip()
        if resp.status == 409 or "out of sequence" in msg:
            raise Conflict(msg)
        raise ClusterError(f"docker {method} {path.split('?')[0]} -> HTTP {resp.status}: {msg}")

    def _configs(self):
        flt = urllib.parse.quote(json.dumps({"label": [f"{self.LABEL}={self.name}"]}))
        return docker_detect._api_get(f"/configs?filters={flt}")

    def read(self):
        # One small object. Listing would return the snapshots' data as well, every tick.
        c = self.request("GET", f"/configs/{self.name}", missing_ok=True)
        if c is None:
            return None, None
        self.lock_id = c["ID"]
        return json.loads(c["Spec"]["Labels"].get("record") or "{}"), c["Version"]["Index"]

    def write(self, rec, version):
        labels = {self.LABEL: self.name, "record": json.dumps(rec, sort_keys=True)}
        spec = {"Name": self.name, "Labels": labels}
        if version is None:
            self.request("POST", "/configs/create", {**spec, "Data": base64.b64encode(b"splitter cluster lock").decode()})
        else:
            # Only labels of a config are mutable; ?version= makes it a compare-and-swap.
            self.request("POST", f"/configs/{self.lock_id}/update?version={version}",
                         {**spec, "Data": base64.b64encode(b"splitter cluster lock").decode()})

    def put(self, gen, digest, blob):
        name = f"{self.name}-{gen}-{digest[:8]}-{os.urandom(2).hex()}"
        self.request("POST", "/configs/create", {"Name": name, "Labels": {self.LABEL: self.name, "gen": str(gen)},
                                                 "Data": base64.b64encode(encrypt(blob, self.key)).decode()})
        return name

    def get(self, ref):
        c = docker_detect._api_get(f"/configs/{urllib.parse.quote(ref)}")
        return decrypt(base64.b64decode(c["Spec"]["Data"]), self.key)

    def prune(self, keep_ref):
        snaps = sorted((c for c in self._configs() if c["Spec"]["Labels"].get("gen")),
                       key=lambda c: int(c["Spec"]["Labels"]["gen"]), reverse=True)
        for c in snaps[KEEP_SNAPSHOTS:]:
            if c["Spec"]["Name"] != keep_ref:
                self.request("DELETE", f"/configs/{c['ID']}")


class KubeStore:
    def __init__(self):
        import ingress
        if not ingress.k8s_available():
            raise ClusterError("SPLITTER_CLUSTER=kubernetes but no in-cluster API access (ServiceAccount token)")
        self._endpoint = ingress.k8s_endpoint
        self.ns = os.environ.get("POD_NAMESPACE") or self._sa_namespace()
        self.service = os.environ.get("SPLITTER_CLUSTER_NAME", "splitter")
        self.name = f"{self.service}-state"
        self.lease = f"/apis/coordination.k8s.io/v1/namespaces/{self.ns}/leases"
        self.secrets = f"/api/v1/namespaces/{self.ns}/secrets"

    @staticmethod
    def _sa_namespace():
        try:
            with open("/var/run/secrets/kubernetes.io/serviceaccount/namespace", encoding="utf-8") as fh:
                return fh.read().strip()
        except OSError:
            return "default"

    def addrs(self):
        ip = os.environ.get("POD_IP")
        return [ip] if ip else [socket.gethostbyname(socket.gethostname())]

    def request(self, method, path, body=None, missing_ok=False):
        base, token, ctx = self._endpoint()
        req = urllib.request.Request(base + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                     headers={"Authorization": f"Bearer {token}", "Accept": "application/json",
                                              "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
                return json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            msg = exc.read()[:400].decode("utf-8", "replace")
            if exc.code == 404 and missing_ok:
                return None
            if exc.code == 409:
                raise Conflict(msg)
            raise ClusterError(f"kubernetes {method} {path} -> HTTP {exc.code}: {msg}")

    def read(self):
        obj = self.request("GET", f"{self.lease}/{self.name}", missing_ok=True)
        if obj is None:
            return None, None
        rec = (obj["metadata"].get("annotations") or {}).get("splitter.io/record") or "{}"
        return json.loads(rec), obj["metadata"]["resourceVersion"]

    def write(self, rec, version):
        meta = {"name": self.name, "namespace": self.ns, "annotations": {"splitter.io/record": json.dumps(rec, sort_keys=True)}}
        body = {"apiVersion": "coordination.k8s.io/v1", "kind": "Lease", "metadata": meta,
                "spec": {"holderIdentity": rec.get("holder") or "", "leaseDurationSeconds": TTL}}
        if version is None:
            self.request("POST", self.lease, body)
        else:
            meta["resourceVersion"] = version
            self.request("PUT", f"{self.lease}/{self.name}", body)

    def put(self, gen, digest, blob):
        name = f"{self.name}-{gen}-{digest[:8]}-{os.urandom(2).hex()}"
        self.request("POST", self.secrets, {
            "apiVersion": "v1", "kind": "Secret", "type": "splitter.io/state", "immutable": True,
            "metadata": {"name": name, "namespace": self.ns, "labels": {"splitter.io/state": self.name, "splitter.io/gen": str(gen)}},
            "data": {"state": base64.b64encode(blob).decode()}})
        return name

    def get(self, ref):
        return base64.b64decode(self.request("GET", f"{self.secrets}/{ref}")["data"]["state"])

    def prune(self, keep_ref):
        items = self.request("GET", f"{self.secrets}?labelSelector=" + urllib.parse.quote(f"splitter.io/state={self.name}"))["items"]
        items.sort(key=lambda s: int(s["metadata"]["labels"].get("splitter.io/gen", 0)), reverse=True)
        for s in items[KEEP_SNAPSHOTS:]:
            if s["metadata"]["name"] != keep_ref:
                self.request("DELETE", f"{self.secrets}/{s['metadata']['name']}", missing_ok=True)


# --------------------------------------------------------------------------
# Leader / follower loop
# --------------------------------------------------------------------------
def _pull(rec, reload=True):
    """Apply the snapshot the record points at (no-op when already on it)."""
    if not rec.get("ref") or rec.get("digest") == _state["digest"]:
        _state["gen"] = rec.get("gen", 0)
        return
    if unpack(_store.get(rec["ref"])):
        _state["reload_due"] = True               # stays set until a reload really worked
    if _app is not None:
        _refresh_secret()
    if _state["reload_due"] and reload:
        import nginx_manager as nm
        # The leader validated this config already and the reload is verified, so no separate
        # `nginx -t`. Followers spread out: parsing the WAF rules is CPU-heavy, and
        # many replicas doing it in the same instant can starve a small node.
        if _app is not None:
            time.sleep(random.uniform(0, 2))
        nm._heal_missing_log_dirs()
        res = nm.reload_verified()
        if not res["ok"] and nm.test_config()["ok"]:      # e.g. it set aside a backend that is gone
            res = nm.reload_verified()
        if not res["ok"]:
            raise ClusterError("could not load the cluster state: " + str(res.get("detail"))[-300:])
        _state["reload_due"] = False
    _state.update(gen=rec.get("gen", 0), digest=rec["digest"], applied_at=time.time())
    log.info("cluster: applied state generation %s", rec.get("gen"))


def _refresh_secret():
    if os.environ.get("SPLITTER_SECRET_KEY"):
        return
    try:
        with open(os.path.join(config.DATA_DIR, "secret_key"), encoding="utf-8") as fh:
            key = fh.read().strip()
        if key:
            config.SECRET_KEY = key
            if _app is not None:
                _app.config["SECRET_KEY"] = key
    except OSError:
        pass


def _record(rec, **patch):
    out = {k: (rec or {}).get(k) for k in ("gen", "ref", "digest")}
    out["gen"] = out["gen"] or 0
    out.update(holder=NODE_ID, addrs=_store.addrs(), beat=os.urandom(4).hex())
    out.update(patch)
    return out


def _saw(rec, version):
    if version != _state["seen_version"]:
        _state.update(seen_version=version, seen_at=time.monotonic())
    _state.update(leader=(rec or {}).get("holder") or None, addrs=(rec or {}).get("addrs") or [])


def publish():
    """Leader: store the current files as a new generation if anything changed.
    Raises when the state could not be made durable."""
    if not enabled():
        return False
    with _lock:
        if not is_leader():
            raise ClusterError("this replica is no longer the leader — retry")
        blob, digest = pack()
        if digest == _state["digest"]:
            return False
        if len(blob) > MAX_SNAPSHOT:
            raise ClusterError(f"cluster state is {len(blob) // 1024} KB, the store accepts at most {MAX_SNAPSHOT // 1024} KB "
                               "— remove large custom error pages or unused certificates")
        rec, version = _store.read()
        if (rec or {}).get("holder") != NODE_ID:
            _state["is_leader"] = False
            raise Conflict("leadership moved to another replica — retry")
        gen = (rec.get("gen") or 0) + 1
        ref = _store.put(gen, digest, blob)
        _store.write(_record(rec, gen=gen, ref=ref, digest=digest), version)
        _state.update(gen=gen, digest=digest, renewed=time.monotonic(), applied_at=time.time())
        try:
            _store.prune(ref)
        except ClusterError as exc:
            log.warning("cluster: snapshot cleanup: %s", exc)
        return True


def _step(reload=True):
    """One pass: renew, take over, or follow."""
    with _lock:
        t0 = time.monotonic()
        rec, version = _store.read()
        _saw(rec, version)
        if _state["stopping"]:                    # draining: don't take back what release() gave up
            return
        mine = bool(rec) and rec.get("holder") == NODE_ID
        if mine:
            if not _state["is_leader"]:
                _pull(rec, reload)                # e.g. restarted in place with the same name
            if not is_leader() or t0 - _state["renewed"] >= RENEW_EVERY:
                _store.write(_record(rec), version)
                _state.update(is_leader=True, renewed=t0)
        else:
            if _state["is_leader"]:
                log.warning("cluster: leadership lost to %s", (rec or {}).get("holder"))
            _state["is_leader"] = False
            if rec:
                _pull(rec, reload)
            expired = time.monotonic() - _state["seen_at"] > TTL
            if not rec or not rec.get("holder") or expired:
                _store.write(_record(rec), version)      # CAS: exactly one candidate wins
                _state.update(is_leader=True, renewed=t0, leader=NODE_ID)
                log.info("cluster: %s is now the leader (generation %s)", NODE_ID, (rec or {}).get("gen") or 0)
        _state["synced"] = bool(_state["is_leader"] or (rec and rec.get("ref")))
    if _app is not None and time.monotonic() - _state["rechecked"] > 10:
        import nginx_manager as nm
        _state["rechecked"] = time.monotonic()
        if nm.unresolved_backends():
            for name in nm.recheck_unresolved():
                log.info("cluster: backend %s resolves again", name)
    if is_leader() and _app is not None:
        _publish_background()


def _publish_background():
    """Publish what background jobs changed. Only once the files were identical on two
    passes and no request is writing, so a config that is still being validated (and
    may be rolled back) never reaches the followers."""
    digest = pack()[1]
    if digest == _state["digest"]:
        _state["pending"] = None
    elif digest != _state["pending"] or _state["writers"]:
        _state["pending"] = digest
    else:
        publish()


def begin_write():
    with _count:
        _state["writers"] += 1


def end_write():
    """A state-changing request finished: make it durable before answering. With another
    write still in flight the background pass publishes a moment later instead."""
    with _count:
        _state["writers"] -= 1
        alone = _state["writers"] == 0
    if alone:
        publish()


def tick(reload=True):
    try:
        _step(reload)
        _state["error"] = None
    except Conflict:
        pass                                      # lost a race; the next read settles it
    except Exception as exc:                      # noqa: BLE001 — keep serving traffic whatever happens
        if str(exc) != _state["error"]:
            log.error("cluster: %s", exc)
        _state["error"] = str(exc)


def boot():
    """Before the app loads its files: join, and pull the current state. Waits until there
    is a state to work from (or this replica created it)."""
    global _store
    if not enabled():
        return
    while _store is None:
        try:
            _store = SwarmStore() if MODE == "swarm" else KubeStore()
        except Exception as exc:                  # noqa: BLE001
            print(f" ! cluster: {exc} — retrying", flush=True)
            time.sleep(5)
    while not _state["synced"]:
        tick(reload=True)
        if _state["error"]:
            print(f" ! cluster: {_state['error']}", flush=True)
        if not _state["synced"]:
            time.sleep(1)
    _refresh_secret()
    print(f" * cluster: {MODE}, replica {NODE_ID}, {'LEADER' if is_leader() else 'follower of ' + str(_state['leader'])}", flush=True)


def release():
    """Hand leadership over right away (graceful stop) instead of letting it expire."""
    if not enabled():
        return
    _state["stopping"] = True
    if not _state["is_leader"]:
        return
    try:
        publish()
    except Exception:                             # noqa: BLE001
        pass
    try:
        with _lock:
            rec, version = _store.read()
            if (rec or {}).get("holder") == NODE_ID:
                _store.write(_record(rec, holder="", addrs=[]), version)
            _state["is_leader"] = False
    except Exception as exc:                      # noqa: BLE001
        log.warning("cluster: release: %s", exc)


def start(app):
    """Attach to the Flask app and start the loop."""
    global _app
    if not enabled():
        return
    _app = app

    def _loop():
        while True:
            tick()
            time.sleep(TICK)

    threading.Thread(target=_loop, name="cluster", daemon=True).start()

    def _stop(*_a):
        # New connections already go elsewhere; let nginx finish the open ones.
        def _drain():
            release()
            subprocess.run([config.NGINX_BIN, "-s", "quit"], capture_output=True)
            deadline = time.monotonic() + int(os.environ.get("SPLITTER_DRAIN_SECONDS", "15"))
            while time.monotonic() < deadline and os.path.exists(NGINX_PID):   # removed by nginx when it is done
                time.sleep(0.2)
            os._exit(0)
        threading.Thread(target=_drain, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)


# --------------------------------------------------------------------------
# Request forwarding: any replica answers the dashboard
# --------------------------------------------------------------------------
_LOCAL_PATHS = ("/static/", "/api/cluster/replica", "/api/ingress/replica")
_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
        "transfer-encoding", "upgrade", "host", "content-length"}


def _peer_token():
    return hmac.new(config.SECRET_KEY.encode(), b"splitter-peer", "sha256").hexdigest()


def _from_peer(request):
    """Only a replica holding the shared session secret can mark a request as forwarded."""
    return hmac.compare_digest(request.headers.get(FORWARDED, "").encode(), _peer_token().encode())


def forward(request):
    """None = handle here (we are the leader). Otherwise (status, headers, body iterator)."""
    if not enabled() or is_leader() or request.path.startswith(_LOCAL_PATHS):
        return None
    if _from_peer(request):                       # the sender's view was stale
        return 503, [("Content-Type", "application/json"), ("Retry-After", "2")], [b'{"ok":false,"error":"Leader is changing - retry in a moment."}']
    headers = {k: v for k, v in request.headers if k.lower() not in _HOP and k.lower() != FORWARDED.lower()}
    headers["Host"] = request.host
    headers[FORWARDED] = _peer_token()
    prior = request.headers.get("X-Forwarded-For")
    headers["X-Forwarded-For"] = f"{prior}, {request.remote_addr}" if prior else (request.remote_addr or "")
    body = request.get_data(cache=False)
    path = request.full_path if request.query_string else request.path
    for addr in _state["addrs"]:
        conn = http.client.HTTPConnection(addr, config.PORT, timeout=3)
        try:
            conn.connect()
        except OSError:
            continue                              # nothing was sent yet, trying the next address is safe
        try:
            conn.sock.settimeout(300)
            conn.request(request.method, urllib.parse.quote(path, safe="/?&=%:+,;@~!$'()*[]"), body=body or None, headers=headers)
            resp = conn.getresponse()
        except (OSError, http.client.HTTPException) as exc:
            conn.close()
            return 502, [("Content-Type", "application/json")], [json.dumps({"ok": False, "error": f"Leader did not answer: {exc}"}).encode()]
        out = [(k, v) for k, v in resp.getheaders() if k.lower() not in _HOP - {"content-length"}]

        def stream():
            try:
                while True:
                    chunk = resp.read1(65536)
                    if not chunk:
                        return
                    yield chunk
            finally:
                conn.close()
        return resp.status, out, stream()
    return 503, [("Content-Type", "application/json"), ("Retry-After", "3")], [b'{"ok":false,"error":"No leader yet - a new one is being elected, retry in a few seconds."}']


def client_ip(request):
    """Real caller of a request another replica forwarded to us (peers only)."""
    if enabled() and _from_peer(request):
        return (request.headers.get("X-Forwarded-For") or "").split(",")[0].strip() or request.remote_addr
    return request.remote_addr


def status():
    """Public-safe replica status (probes, dashboard)."""
    return {"enabled": enabled(), "mode": MODE or None, "replica": NODE_ID, "leader": _state["leader"],
            "is_leader": is_leader() if enabled() else True, "generation": _state["gen"],
            "digest": (_state["digest"] or "")[:12] or None, "error": _state["error"]}


def store():
    return _store
