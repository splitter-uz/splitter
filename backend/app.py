"""
Splitter — web UI + REST API for managing a Layer-4 Nginx stream proxy
with dynamic interface detection, static/DHCP IP provisioning, upstream
load-balancing pools and automated SSL (upload or openssl self-signed).

Run:  sudo ./run.sh     (or install via ./setup.sh — see README)
"""
import datetime
import ipaddress
import json
import logging
import os
import re
import shlex
import uuid
from functools import wraps

from flask import (
    g,
    Flask, Response, jsonify, redirect, render_template, request, session,
)

import access
import activity
import auth
import backup
import cluster
import config
import docker_detect
import docker_events
import docker_reconcile
import error_pages
import expose
import failover
import firewall
import health
import ingress
import letsencrypt as le
import metrics
import net_detect
import net_settings
import nginx_manager as nm
import nginx_status
import openapi
import config_snippets
import logrotate
import snippets
import storage
import waf

from validators import (
    ValidationError,
    clean_acl_name,
    clean_backend_pool,
    clean_cidr_list,
    clean_domain,
    clean_email,
    clean_fw_action,
    clean_fw_direction,
    clean_fw_protocol,
    clean_fw_source,
    clean_fwdproxy_name,
    clean_hash_key,
    clean_health_url,
    clean_interface,
    clean_ip,
    clean_scheme,
    clean_mac,
    clean_port,
    clean_port_range,
    clean_prefix,
    clean_rate,
    clean_sni_list,
    clean_time,
    clean_transport,
    clean_uint,
    clean_vlan_id,
    clean_error_page_key,
    clean_http_methods,
    clean_backend,
)


def _parse_lb(form):
    """
    Pull the backend pool + load-balancing config out of a form.
    Returns a dict ready to merge into a mapping. Raises ValidationError.
    """
    # Backend pool: prefer the rich JSON payload (per-server params); fall back
    # to simple repeated `backends` fields.
    raw = form.get("backends_json")
    if raw:
        try:
            items = json.loads(raw)
        except (ValueError, TypeError):
            raise ValidationError("Malformed backend pool data.")
        # A JSON scalar/object here used to fall through to `for it in items`
        # and 500 with "'int' object is not iterable" — reject it up front.
        if not isinstance(items, list):
            raise ValidationError("Malformed backend pool data.")
    else:
        items = [b for b in (form.getlist("backends") or [form.get("backend")]) if b]
    # Docker-discovered backends: an item may reference a container by name
    # ({"docker_container": "web", "docker_port": 80, ...}) instead of a static
    # address. Resolve it to the container's live IP:PORT now; the reconciler
    # (docker_reconcile) keeps it current as containers restart.
    for it in items:
        if isinstance(it, dict) and it.get("docker_container") and not it.get("server"):
            name = str(it["docker_container"]).strip()
            resolved = docker_detect.resolve(name, it.get("docker_port"))
            if not resolved:
                raise ValidationError(
                    f"Docker container {name!r} is not running or has no reachable "
                    f"IP/port — start it, or pick another container.")
            it["server"] = resolved
    backends = clean_backend_pool(items)

    method = (form.get("lb_method") or nm.DEFAULT_LB_METHOD).strip().lower()
    if method not in nm.LB_METHODS:
        raise ValidationError(f"Unknown load-balancing method: {method!r}")
    # nginx: "the backup parameter cannot be used along with the hash and
    # random load balancing methods" — `nginx -t` rejects the whole config,
    # so say so here instead of failing the apply with a rollback.
    if method in nm.NO_BACKUP_METHODS and any(b.get("backup") for b in backends):
        raise ValidationError(
            f"The {method!r} balancing method doesn't support 'backup' servers "
            "in nginx — clear the backup flag, or use round-robin / least_conn.")

    cfg = {
        "backends": backends,
        "lb_method": method,
        # Active-passive priority failover: only the lowest-priority tier with a
        # healthy backend serves; the failover scheduler promotes / fails back.
        "failover": _truthy(form.get("failover")),
        "hash_key": clean_hash_key(form.get("hash_key")),
        "hash_consistent": _truthy(form.get("hash_consistent")),
        "random_two": _truthy(form.get("random_two")),
        # Blank => None: a "timeouts" snippet (if picked) or the built-in
        # default fills it at render time — see snippets.resolve().
        "proxy_timeout": clean_time(form.get("proxy_timeout"), "proxy_timeout"),
        "proxy_connect_timeout": clean_time(
            form.get("proxy_connect_timeout"), "proxy_connect_timeout"),
    }
    return cfg


def _parse_rate(form):
    """Pull the optional rate-limit config out of a form. Returns a dict ready to
    merge into a mapping. Raises ValidationError. All limits are ignored unless
    `rate_limit` is on."""
    enabled = _truthy(form.get("rate_limit"))
    return {
        "rate_limit": enabled,
        # max simultaneous connections per client IP (limit_conn).
        "limit_conn": clean_uint(form.get("limit_conn"), "max connections", lo=1)
                      if enabled else None,
        # per-connection bandwidth caps (bytes/sec, e.g. 1m / 512k).
        "proxy_download_rate": clean_rate(form.get("proxy_download_rate"),
                                          "download rate") if enabled else None,
        "proxy_upload_rate": clean_rate(form.get("proxy_upload_rate"),
                                        "upload rate") if enabled else None,
    }


def _parse_health(form):
    """Optional HTTP health check. When on, backends are probed with a GET to
    `health_path` (scheme http/https) and considered up on the expected status
    (blank => any 2xx/3xx) instead of a bare TCP connect. Drives both the health
    column and failover promotion."""
    enabled = _truthy(form.get("health_check"))
    if not enabled:
        return {"health_check": False, "health_path": None,
                "health_scheme": None, "health_expect": None}
    return {
        # `health_path` may be a path (/healthz — probed per backend) or a full
        # custom URL (http://host:8080/health — probed exactly).
        "health_path": clean_health_url(form.get("health_path")),
        "health_check": True,
        "health_scheme": clean_scheme(form.get("health_scheme")),
        "health_expect": clean_uint(form.get("health_expect"),
                                    "expected status", lo=100, hi=599),
    }


# Advanced config is raw nginx text an admin/creator writes directly into the
# generated server block — capped generously but not unbounded (this ends up
# on disk and re-parsed by nginx -t on every apply).
_ADVANCED_CONFIG_MAX = 20_000
_LOCATION_CONFIG_MAX = 10_000


def _parse_http_opts(form):
    """Reverse-proxy (L7) options: WebSocket upgrade, HTTP/2, force-HTTPS +
    HSTS, per-path custom locations and a raw advanced-config passthrough.
    Stored on every mapping (so they survive a Stream <-> Reverse Proxy
    toggle) but only rendered by nginx_manager.render_http_conf, i.e. once
    the mapping is WAF-bound. Raises ValidationError."""
    ssl_forced = _truthy(form.get("ssl_forced"))
    hsts_enabled = ssl_forced and _truthy(form.get("hsts_enabled"))
    hsts_subdomains = hsts_enabled and _truthy(form.get("hsts_subdomains"))

    raw = form.get("locations_json")
    locations = []
    if raw:
        try:
            items = json.loads(raw)
        except (ValueError, TypeError):
            raise ValidationError("Malformed custom-locations data.")
        if not isinstance(items, list):
            raise ValidationError("Malformed custom-locations data.")
        for it in items:
            if not isinstance(it, dict):
                continue
            path = (it.get("path") or "").strip()
            cfg = (it.get("config") or "").strip()
            # Optional per-location backend pool (host:port list) and the HTTP
            # methods that should go to it — path- and method-based routing.
            raw_be = it.get("backends") or []
            if isinstance(raw_be, str):
                raw_be = re.split(r"[\s,]+", raw_be)
            backends = []
            for be in raw_be:
                if (be or "").strip():
                    cleaned = clean_backend(be)
                    if cleaned not in backends:
                        backends.append(cleaned)
            methods = clean_http_methods(it.get("methods") or [])
            loc_snips = snippets.validate_refs(it.get("snippets") or [], allowed=snippets.LOCATION_KINDS)
            if not path or (not cfg and not backends and not methods and not loc_snips):
                continue   # empty row
            if not path.startswith("/") and not path.startswith("="):
                raise ValidationError(f"Custom location path must start with '/' (got {path!r}).")
            if "\0" in path or "{" in path or "}" in path:
                raise ValidationError(f"Invalid character in location path: {path!r}")
            if methods and not backends:
                raise ValidationError(
                    f"Location {path}: methods only choose which backend pool serves the "
                    "request — add backends for this location (or clear the methods).")
            # Several rows may share a path to split it by method (GET -> A,
            # POST -> B, DELETE -> C): their method lists must not overlap, and
            # at most one row per path may be the method-less default.
            for other in locations:
                if other["path"] != path:
                    continue
                if not methods and not other["methods"]:
                    raise ValidationError(f"Location {path!r} is listed twice without methods — merge the two rows.")
                clash = sorted(set(methods) & set(other["methods"]))
                if clash:
                    raise ValidationError(
                        f"Location {path}: {', '.join(clash)} appears in two rows — each method can go to one pool only.")
            locations.append({"path": path, "config": cfg[:_LOCATION_CONFIG_MAX],
                              "backends": backends, "methods": methods, "snippets": loc_snips})

    return {
        "websocket_upgrade": _truthy(form.get("websocket_upgrade")),
        # Absent field (unchecked box) still means "on" for a BLANK/new form —
        # the checkbox defaults checked in the UI — but for an explicit off we
        # rely on the browser simply not sending it, same as every other
        # checkbox on this form.
        "http2": _truthy(form.get("http2")),
        # Backend-facing HTTP version (independent of the client-facing HTTP/2
        # toggle above): nginx defaults proxy_http_version to 1.0, which some
        # backends need bumped to 1.1 for keep-alive/chunked responses.
        # WebSocket already forces 1.1 on its own regardless of this flag.
        "proxy_http11": _truthy(form.get("proxy_http11")),
        "ssl_forced": ssl_forced,
        "hsts_enabled": hsts_enabled,
        "hsts_subdomains": hsts_subdomains,
        "advanced_config": (form.get("advanced_config") or "").strip()[:_ADVANCED_CONFIG_MAX],
        "locations": locations,
        # Uploaded error pages (Snippets → Error pages) nginx should serve for
        # their status codes on this L7 mapping. Keys as stored ("404", "500-599").
        "error_pages": _parse_error_page_keys(form),
    }


def _parse_error_page_keys(form):
    available = {e["key"] for e in error_pages.list_custom()}
    out = []
    for raw in form.getlist("error_pages"):
        key = clean_error_page_key(raw)
        if key not in available:
            raise ValidationError(f"No uploaded error page for {key!r} — add it on Snippets → Error pages first.")
        if key not in out:
            out.append(key)
    return out


def _truthy(v):
    return str(v or "").strip().lower() in ("1", "true", "yes", "on")


def _unresolvable_backend_hosts(backends):
    """Backend hostnames that DNS can't resolve. nginx resolves `server`
    hostnames once at config load, so an unresolvable name makes `nginx -t`
    fail with "host not found in upstream" and the whole mapping rolls back —
    a confusing error for the user (typically a typo or a Docker service name
    that only Docker's DNS knows). We catch it up front and explain. IP
    literals never need DNS and always pass."""
    import ipaddress
    import socket
    bad = []
    for b in backends or []:
        server = (b.get("server") if isinstance(b, dict) else b) or ""
        host = server.rsplit(":", 1)[0].strip() if ":" in server else server
        host = host.strip("[]")            # IPv6 literal brackets
        if not host:
            continue
        try:
            ipaddress.ip_address(host)     # IP literal — no resolution needed
            continue
        except ValueError:
            pass
        try:
            socket.getaddrinfo(host, None)
        except OSError:
            if host not in bad:
                bad.append(host)
    return bad

# Cluster mode: join and pull the shared state before anything below reads a file.
cluster.boot()

app = Flask(
    __name__,
    template_folder="../frontend/templates",
    static_folder="../frontend/static",
)
app.config["SECRET_KEY"] = config.SECRET_KEY
app.config["MAX_CONTENT_LENGTH"] = config.MAX_UPLOAD_BYTES * 4
# Make app.logger actually emit (the dev server logs to stderr -> journal).
logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")
app.logger.setLevel(logging.INFO)

# One-time on-disk migration: rename legacy `<domain>.conf` files to the new
# port-scoped `<domain>.<port>.conf` scheme so a domain can map on several ports.
try:
    nm.migrate_conf_files(storage.list_mappings())
except Exception as _exc:  # never let a migration hiccup stop the server
    app.logger.warning("conf-file migration skipped: %s", _exc)

# Error pages selected on L7 mappings are served by nginx from static exports;
# refresh them so a restored/fresh data dir has every file the configs expect.
try:
    error_pages.sync_static()
except Exception as _exc:
    app.logger.warning("error page export skipped: %s", _exc)

# Config snippets are real nginx include files; re-create any that are missing
# from conf.d (fresh volume, restore) so mappings that include them still load.
try:
    _written = config_snippets.sync_files()
    if _written:
        app.logger.info("config snippet files re-created: %s", ", ".join(_written))
except Exception as _exc:
    app.logger.warning("config snippet sync skipped: %s", _exc)

# Make sure nginx exposes its stub_status counters for the Monitoring page.
# Best-effort: a failure here is logged, never fatal — the page shows an
# "Enable" button that re-runs the same provisioning on demand.
try:
    if not nginx_status.provisioned():
        _ok, _steps = nginx_status.ensure_conf()
        if _ok:
            app.logger.info("nginx stub_status provisioned at %s", nginx_status.URL)
        else:
            app.logger.warning("nginx stub_status not provisioned: %s",
                               "; ".join(f"{st['name']}: {st['detail']}" for st in _steps if not st["ok"]))
except Exception as _exc:
    app.logger.warning("nginx stub_status provisioning skipped: %s", _exc)


# Every HTTP error status (routing 404/405, an aborted request, an
# unhandled exception reported as 500, ...) is handled by error_pages.py:
# a custom admin-uploaded page if one's been set for that code/range, else
# a built-in animated default — HTML for a browser, plain JSON for an
# /api/ path or an Accept: application/json caller either way. A
# successful (200-399) response never touches an errorhandler at all, so
# it passes through completely untouched.
error_pages.register(app)


@app.after_request
def _stamp_request_id(resp):
    # Correlates a request across logs/support even when nothing went
    # wrong — error_pages.request_id() lazily mints one if this request
    # never hit an error handler.
    resp.headers.setdefault("X-Request-Id", error_pages.request_id())
    return resp


# Session cookie only (no permanent lifetime) → login expires on browser close.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)


# --------------------------------------------------------------------------
# Authentication & authorization
# --------------------------------------------------------------------------
# Endpoints reachable without a session (login/setup flow + static assets).
_PUBLIC_ENDPOINTS = {
    "login_page", "auth_status", "do_login", "do_setup", "static", "ingress_replica_status",
    "cluster_replica_status",
}


def _api_key_from_request():
    key = request.headers.get("X-API-Key")
    if not key:
        h = request.headers.get("Authorization", "")
        if h[:7].lower() == "bearer ":
            key = h[7:].strip()
    return key or None


def _current_user():
    """The logged-in user: the browser session, else a valid API key."""
    user = session.get("user")
    if user:
        return user
    if not hasattr(g, "api_user"):
        key = _api_key_from_request()
        g.api_user = auth.verify_api_key(key) if key else None
        g.via_api_key = bool(g.api_user)
    return g.api_user


@app.before_request
def _ingress_only_gate():
    """Ingress-only replicas expose nothing but the status probe."""
    if ingress.INGRESS_ONLY and request.endpoint != "ingress_replica_status":
        return jsonify({"ok": False, "error": "ingress-only replica: no dashboard, see /api/ingress/replica"}), 404


# Things that belong to one host, not to a service that runs on any node.
_HOST_ONLY = ("/api/subinterfaces", "/api/firewall", "/api/network/", "/api/system/reboot", "/api/forward-proxies")


@app.before_request
def _cluster_gate():
    """Cluster mode: followers hand every request to the leader; the leader tracks
    writes so the new state is durable before the caller gets an answer."""
    if not cluster.enabled():
        return None
    fwd = cluster.forward(request)
    if fwd is not None:
        status, headers, body = fwd
        g.cluster_forwarded = True
        return app.response_class(body, status=status, headers=headers, direct_passthrough=True)
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        if request.path.startswith(_HOST_ONLY):
            return _err("Not available in cluster mode: this setting belongs to a single host, "
                        "while Splitter runs as a service on any node.")
        cluster.begin_write()
        g.cluster_write = True
    return None


@app.after_request
def _cluster_publish(resp):
    if g.pop("cluster_write", False):
        try:
            cluster.end_write()
            expose.wake()
        except Exception as exc:      # applied here, but not stored for the others
            app.logger.error("cluster publish failed: %s", exc)
            return app.response_class(json.dumps({
                "ok": False, "error": f"Applied on this replica but could not be saved for the cluster: {exc}"}),
                status=503, mimetype="application/json")
    return resp


@app.teardown_request
def _cluster_write_done(_exc):
    if g.pop("cluster_write", False):     # after_request did not run
        try:
            cluster.end_write()
        except Exception:
            pass


@app.before_request
def _require_login():
    ep = request.endpoint
    if ep is None or ep in _PUBLIC_ENDPOINTS:
        return
    if not _current_user():
        # /api/docs is an HTML page (Swagger UI), so send a browser to the
        # login page like any other page; real API calls get a JSON 401.
        if request.path.startswith("/api/") and ep != "api_docs":
            return _err("Authentication required.", code=401)
        return redirect("/login")


# Every role — for read-only endpoints that still shouldn't be reachable
# without an explicit role gate. `viewer` sees everything here, changes nothing.
ANY_ROLE = auth.ROLES


def require_role(*roles):
    """Gate an endpoint behind a session and (optionally) specific role(s)."""
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = _current_user()
            if not user:
                return _err("Authentication required.", code=401)
            if roles and user.get("role") not in roles:
                return _err("You do not have permission for this action.", code=403)
            return fn(*args, **kwargs)
        wrapper._roles = roles   # read by openapi.build()
        return wrapper
    return decorator


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _err(message, code=400, steps=None):
    payload = {"ok": False, "error": message}
    if steps is not None:
        payload["steps"] = steps
    return jsonify(payload), code


def _audit(action, target=None, detail=None, user=None, role=None):
    """Record an audit entry, defaulting actor to the current session user."""
    u = _current_user() or {}
    activity.record(
        user=user or u.get("username"),
        role=role or u.get("role"),
        action=action, target=target, detail=detail,
        ip=cluster.client_ip(request),
    )


def _macvlan_name(domain, idx):
    """
    Build a readable, unique, <=15-char macvlan device name, e.g. 'mv-site4'.
    Uniqueness is guaranteed by the index suffix.
    """
    label = re.sub(r"[^a-z0-9]", "", domain.split(".")[0].lower()) or "site"
    suffix = str(idx)
    budget = 15 - len("mv-") - len(suffix) - 1  # '-' between label and suffix
    label = label[:max(budget, 1)]
    return f"mv-{label}-{suffix}"


def _looks_like_pem(blob, _marker):
    try:
        text = blob.decode("ascii", "ignore")
    except Exception:
        return False
    return "-----BEGIN" in text and ("PRIVATE KEY" in text or "CERTIFICATE" in text)


# --------------------------------------------------------------------------
# Auth pages & endpoints
# --------------------------------------------------------------------------
@app.get("/login")
def login_page():
    if session.get("user"):
        return redirect("/")
    return render_template("auth.html")


@app.get("/api/auth/status")
def auth_status():
    """Public: lets the UI decide between the setup screen, login, or the app."""
    return jsonify({
        "ok": True,
        "needs_setup": not auth.any_users(),
        "authenticated": bool(_current_user()),
        "user": _current_user(),
    })


@app.get("/api/openapi.json")
@require_role(*ANY_ROLE)
def openapi_spec():
    """OpenAPI 3 description of this API, generated from the live route table."""
    return jsonify(openapi.build(app))


@app.get("/api/docs")
def api_docs():
    """Interactive API documentation (Swagger UI, served from bundled assets)."""
    return render_template("swagger.html")


@app.post("/api/setup")
def do_setup():
    """One-time creation of the initial admin. Refused once any user exists."""
    if auth.any_users():
        return _err("Setup already completed.", code=409)
    form = request.form
    try:
        user = auth.create_user(
            form.get("username"), form.get("password"), role="admin")
    except auth.AuthError as exc:
        return _err(str(exc))
    session["user"] = user
    _audit("setup", target=user["username"], detail="initial admin account created",
           user=user["username"], role=user["role"])
    return jsonify({"ok": True, "user": user})


@app.post("/api/login")
def do_login():
    username = (request.form.get("username") or "").strip()
    user = auth.verify(username, request.form.get("password"))
    if not user:
        _audit("login.failed", target=username or "(blank)", user=username or "—", role="—")
        return _err("Invalid username or password.", code=401)
    session["user"] = user
    _audit("login", user=user["username"], role=user["role"])
    return jsonify({"ok": True, "user": user})


@app.post("/api/logout")
def do_logout():
    _audit("logout")   # session still present — record before clearing
    session.clear()
    return jsonify({"ok": True})


# --------------------------------------------------------------------------
# User management (admin only)
# --------------------------------------------------------------------------
@app.get("/api/users")
@require_role("admin")
def list_users_api():
    return jsonify({"ok": True, "users": auth.list_users()})


@app.post("/api/users")
@require_role("admin")
def create_user_api():
    form = request.form
    try:
        user = auth.create_user(
            form.get("username"), form.get("password"),
            role=(form.get("role") or "creator").strip().lower())
    except auth.AuthError as exc:
        return _err(str(exc))
    _audit("user.create", target=user["username"], detail=f"role={user['role']}")
    return jsonify({"ok": True, "user": user})


@app.post("/api/users/<username>")
@require_role("admin")
def update_user_api(username):
    """Admin: change another user's role and/or reset their password."""
    if not auth.get_user(username):
        return _err("No such user.", code=404)
    form = request.form
    role = (form.get("role") or "").strip().lower()
    password = form.get("password") or ""
    changed = []
    try:
        if role:
            auth.set_role(username, role)
            changed.append(f"role={role}")
        if password:
            auth.set_password(username, password)
            changed.append("password reset")
    except auth.AuthError as exc:
        return _err(str(exc))
    if not changed:
        return _err("Nothing to update.")
    _audit("user.update", target=username, detail=", ".join(changed))
    return jsonify({"ok": True, "user": auth.get_user(username)})


@app.delete("/api/users/<username>")
@require_role("admin")
def delete_user_api(username):
    if username == _current_user()["username"]:
        return _err("You cannot delete your own account.")
    try:
        removed = auth.delete_user(username)
    except auth.AuthError as exc:
        return _err(str(exc))
    if not removed:
        return _err("No such user.", code=404)
    _audit("user.delete", target=username)
    return jsonify({"ok": True})


@app.get("/api/api-keys")
@require_role("admin")
def list_api_keys_api():
    return jsonify({"ok": True, "keys": auth.list_api_keys()})


@app.post("/api/api-keys")
@require_role("admin")
def create_api_key_api():
    """Admin: create a key that authenticates as the calling admin. The plaintext is returned once."""
    try:
        rec, key = auth.create_api_key(_current_user()["username"], request.form.get("name"))
    except auth.AuthError as exc:
        return _err(str(exc))
    _audit("apikey.create", target=rec["name"], detail=f"id={rec['id']}")
    return jsonify({"ok": True, "key": key, "record": rec})


@app.delete("/api/api-keys/<kid>")
@require_role("admin")
def revoke_api_key_api(kid):
    if not auth.revoke_api_key(kid):
        return _err("No such API key.", code=404)
    _audit("apikey.revoke", target=kid)
    return jsonify({"ok": True})


@app.post("/api/account/password")
@require_role(*ANY_ROLE)
def change_own_password():
    """Any logged-in user may change their own password."""
    me = _current_user()["username"]
    if not auth.verify(me, request.form.get("current_password")):
        return _err("Current password is incorrect.", code=403)
    try:
        ok = auth.set_password(me, request.form.get("new_password"))
    except auth.AuthError as exc:
        return _err(str(exc))
    if ok:
        _audit("password.change", target=me, detail="own password")
    return jsonify({"ok": bool(ok)})


# --------------------------------------------------------------------------
# Pages & read endpoints
# --------------------------------------------------------------------------
@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/config")
def get_config():
    return jsonify({"ok": True, "config": config.as_dict()})


@app.get("/api/interfaces")
def get_interfaces():
    return jsonify({"ok": True, "interfaces": net_detect.list_interfaces()})


@app.get("/api/settings")
def get_settings():
    """Tool-wide settings (e.g. whether mappings create a sub-interface)."""
    return jsonify({"ok": True, "settings": storage.settings_all()})


@app.post("/api/settings")
@require_role("admin")
def update_settings():
    """Admin: change a tool-wide setting. Currently only subinterface_enabled."""
    form = request.form
    patch = {}
    steps = []
    if "subinterface_enabled" in form:
        patch["subinterface_enabled"] = _truthy(form.get("subinterface_enabled"))
    if "log_keep_days" in form:
        try:
            patch["log_keep_days"] = clean_uint(form.get("log_keep_days"), "keep days", lo=1) or 7
            if patch["log_keep_days"] > 365:
                return _err("keep days must be 1-365.")
        except ValidationError as exc:
            return _err(str(exc))
        patch["log_compress"] = _truthy(form.get("log_compress"))
        ms = (form.get("log_max_size") or "").strip()
        if ms and not re.match(r"^\d+[kKmMgG]?$", ms):
            return _err("max size must be a number with an optional k/M/G suffix, e.g. 100M.")
        patch["log_max_size"] = ms
    if "default_access_list" in form:
        sel = (form.get("default_access_list") or "").strip()
        if sel and not storage.access_get(sel):
            return _err(f"No such access list: {sel}")
        patch["default_access_list"] = sel
        # Keep the special _default.conf snippet in sync with the new default.
        _p, res = nm.write_default_acl(storage.access_get(sel) if sel else None)
        steps.append(res)
    if not patch:
        return _err("Nothing to update.")
    settings = storage.settings_update(patch)
    if "default_access_list" in patch:
        steps.append(nm.reload_nginx())
    _audit("settings.update", detail=", ".join(f"{k}={v}" for k, v in patch.items()))
    return jsonify({"ok": True, "settings": settings, "steps": steps})


# --------------------------------------------------------------------------
# Docker container discovery — power the "Docker" page and container backends.
# --------------------------------------------------------------------------
@app.get("/api/docker/status")
def docker_status():
    """Whether the Docker socket is reachable + a running-container count."""
    return jsonify({"ok": True, **docker_detect.status()})


@app.get("/api/docker/containers")
@require_role(*ANY_ROLE)
def docker_containers():
    """Running containers (name, image, IPs, ports) for the Docker page picker."""
    if not docker_detect.available():
        return _err("Docker socket not available — mount /var/run/docker.sock "
                    "into the Splitter container to enable container discovery.",
                    code=503)
    try:
        return jsonify({"ok": True, "containers": docker_detect.list_containers()})
    except Exception as exc:                        # noqa: BLE001
        return _err(f"Could not query Docker: {exc}", code=502)


@app.get("/api/docker/services")
@require_role(*ANY_ROLE)
def docker_services():
    """Swarm services (name, replicas, published ports) for the Docker page when
    this node is a swarm manager."""
    if not docker_detect.available():
        return _err("Docker socket not available.", code=503)
    if not docker_detect.swarm_active():
        return _err("Not a Swarm manager node.", code=409)
    try:
        return jsonify({"ok": True, "services": docker_detect.list_services()})
    except Exception as exc:                        # noqa: BLE001
        return _err(f"Could not query Swarm services: {exc}", code=502)


# --------------------------------------------------------------------------
# WAF (ModSecurity + OWASP CRS) — status + control (admin only)
# --------------------------------------------------------------------------
@app.get("/api/waf/status")
@require_role("admin")
def waf_status():
    return jsonify({"ok": True,
                    "status": waf.status(),
                    "events": waf.recent_events()})


@app.post("/api/waf/install")
@require_role("admin")
def waf_install():
    """(Re)install the WAF in the background (runs setup.sh --waf-only)."""
    res = waf.install()
    _audit("waf.install", detail="started" if res.get("running") else "noop")
    return jsonify({"ok": res.get("ok", True), "install": waf.install_state(),
                    "status": waf.status()})


def _backend_summary(mapping):
    """Short 'host:port (+N)' description of a mapping's backend pool."""
    backends = mapping.get("backends") or (
        [{"server": mapping["backend"]}] if mapping.get("backend") else [])
    if not backends:
        return "—"
    first = backends[0].get("server") if isinstance(backends[0], dict) else backends[0]
    extra = len(backends) - 1
    return f"{first}" + (f"  (+{extra})" if extra > 0 else "")


@app.get("/api/waf/apps")
@require_role("admin")
def waf_apps():
    """List every mapping with its WAF eligibility and bind state."""
    apps = []
    for m in storage.list_mappings():
        eligible, reason = nm.waf_eligible(m)
        apps.append({
            "domain": m["domain"],
            "backend": _backend_summary(m),
            "transport": (m.get("transport") or "tcp").lower(),
            "protocol": (m.get("protocol") or "").lower(),
            "listen_port": m.get("listen_port"),
            "has_cert": bool(m.get("has_cert")),
            "enabled": m.get("enabled", True),
            "eligible": eligible,
            "reason": reason,
            "bound": bool(m.get("waf_bound")),
        })
    return jsonify({"ok": True, "apps": apps, "waf_installed": waf.installed()})


def _form_mapping():
    """Resolve the mapping named by a form's `domain` (+ optional `port`, which
    disambiguates a domain mapped on several ports). Returns (mapping, error)."""
    try:
        domain = clean_domain(request.form.get("domain") or "")
        port = None
        if request.form.get("port"):
            port = clean_port(request.form.get("port"), config.LISTEN_PORT)
    except ValidationError as exc:
        return None, _err(str(exc))
    mapping = storage.get(domain, port)
    if not mapping:
        return None, _err("No such mapping.", code=404)
    return mapping, None


@app.post("/api/waf/bind")
@require_role("admin")
def waf_bind():
    """Bind a mapping's app to the WAF (switch it to L7 HTTP reverse proxy)."""
    mapping, err = _form_mapping()
    if err:
        return err
    domain = mapping["domain"]
    if not waf.installed():
        return _err("Install the WAF first (WAF page → Install).")
    eligible, reason = nm.waf_eligible(mapping)
    if not eligible:
        return _err(f"Cannot bind {domain}: {reason}")
    if mapping.get("waf_bound"):
        return jsonify({"ok": True, "steps": [], "bound": True})

    mapping["waf_bound"] = True
    mapping["updated"] = _now()
    steps = []
    if mapping.get("enabled", True):
        ok, steps = nm.bind_waf(mapping)
        if not ok:
            mapping["waf_bound"] = False   # bind_waf already rolled back to L4
            return _err(f"Bind failed for {domain} — reverted to Layer-4.",
                        code=500, steps=steps)
    storage.upsert(mapping)
    _audit("waf.bind", target=domain)
    return jsonify({"ok": True, "steps": steps, "bound": True})


@app.post("/api/waf/unbind")
@require_role("admin")
def waf_unbind():
    """Unbind a mapping's app from the WAF (back to the L4 stream proxy)."""
    mapping, err = _form_mapping()
    if err:
        return err
    domain = mapping["domain"]
    if not mapping.get("waf_bound"):
        return jsonify({"ok": True, "steps": [], "bound": False})

    mapping["waf_bound"] = False
    mapping["updated"] = _now()
    steps = []
    if mapping.get("enabled", True):
        ok, steps = nm.unbind_waf(mapping)
        if not ok:
            return _err(f"Unbind failed for {domain} (see steps).",
                        code=500, steps=steps)
    storage.upsert(mapping)
    _audit("waf.unbind", target=domain)
    return jsonify({"ok": True, "steps": steps, "bound": False})


@app.post("/api/waf/mode")
@require_role("admin")
def waf_set_mode():
    """Switch the ModSecurity engine: Off / DetectionOnly / On."""
    mode = (request.form.get("mode") or "").strip()
    ok, steps = waf.set_mode(mode)
    _audit("waf.mode", detail=f"mode={mode} ok={ok}")
    return jsonify({"ok": ok, "steps": steps,
                    "status": waf.status()})


@app.post("/api/waf/settings")
@require_role("admin")
def waf_update_settings():
    """Change the WAF listen port and/or per-IP rate limits, then reload."""
    form = request.form
    patch = {}
    for key in ("port", "login_rate", "api_rate"):
        if key in form and form.get(key) != "":
            patch[key] = form.get(key)
    if not patch:
        return _err("Nothing to update.")
    ok, steps = waf.apply_settings(patch)
    _audit("waf.settings", detail=", ".join(f"{k}={v}" for k, v in patch.items()))
    return jsonify({"ok": ok, "steps": steps, "status": waf.status()})


# --------------------------------------------------------------------------
# Forward Proxy — SNI-based transparent HTTPS relay (its own resource type,
# no backend of its own — see nginx_manager.render_forward_proxy_conf)
# --------------------------------------------------------------------------
@app.get("/api/forward-proxies")
@require_role(*ANY_ROLE)
def fwdproxy_index():
    return jsonify({"ok": True, "proxies": storage.fwdproxy_list()})


def _local_bind_ips():
    """Every IPv4 address a listener can bind right now: host interfaces (incl.
    VLAN/macvlan devices) plus managed sub-interfaces from the registry."""
    ips = {a["ip"] for i in net_detect.list_interfaces(include_virtual=True)
           for a in (i.get("addresses") or []) if a.get("ip")}
    ips.update(s["bind_ip"] for s in storage.subiface_list() if s.get("bind_ip"))
    ips.add(config.ALL_ADDRS)   # explicit "all addresses" choice
    return ips


def _build_fwdproxy(form, existing=None):
    name = clean_fwdproxy_name(form.get("name"))
    bind_ip = clean_ip(form.get("bind_ip"), "Bind IP")
    # A forward proxy never provisions an address — it binds one that already
    # exists. nginx -t actually bind()s stream listeners, so an address that's
    # on no interface fails the apply with "bind() … Cannot assign requested
    # address" and a rollback; say what's wrong instead.
    if bind_ip not in _local_bind_ips():
        raise ValidationError(
            f"Bind IP {bind_ip} isn't assigned to any interface or managed "
            "sub-interface on this host — pick an address from the list, or "
            "create a sub-interface with that IP first.")
    listen_port = clean_port(form.get("listen_port"), 443)
    allow_all = _truthy(form.get("allow_all"))
    allowed_domains = [] if allow_all else clean_sni_list(form.get("allowed_domains"))
    if not allow_all and not allowed_domains:
        raise ValidationError(
            "Add at least one allowed destination domain, or turn on "
            "'allow all destinations' (open relay).")
    access_list_sel = (form.get("access_list") or "").strip()
    if access_list_sel and access_list_sel != "__default__" and not storage.access_get(access_list_sel):
        raise ValidationError(f"No such access list: {access_list_sel}")
    return {
        "name": name,
        "label": (form.get("label") or "").strip() or name,
        "bind_ip": bind_ip,
        "listen_port": listen_port,
        "allow_all": allow_all,
        "allowed_domains": allowed_domains,
        "access_list": access_list_sel,
        "enabled": (existing or {}).get("enabled", True),
        "conf_path": (existing or {}).get("conf_path"),
        "created": (existing or {}).get("created", _now()),
        "updated": _now(),
    }


@app.post("/api/forward-proxies")
@require_role("admin", "creator")
def fwdproxy_create():
    try:
        fp = _build_fwdproxy(request.form)
    except ValidationError as exc:
        return _err(str(exc))
    if storage.fwdproxy_get(fp["name"]):
        return _err(f"A forward proxy named {fp['name']} already exists.")
    conflict = storage.fwdproxy_endpoint_conflict(fp["bind_ip"], fp["listen_port"])
    if conflict:
        return _err(f"{fp['bind_ip']}:{fp['listen_port']} is already used by "
                    f"forward proxy {conflict!r}.")

    try:
        steps = nm.apply_forward_proxy(fp)
    except nm.ProvisionError as exc:
        return _err(str(exc), code=500, steps=exc.steps)
    storage.fwdproxy_add(fp)
    _audit("fwdproxy.create", target=fp["name"],
           detail="allow-all" if fp["allow_all"] else f"{len(fp['allowed_domains'])} domain(s)")
    return jsonify({"ok": True, "proxy": fp, "steps": steps})


@app.post("/api/forward-proxies/<name>")
@require_role("admin", "creator")
def fwdproxy_update(name):
    existing = storage.fwdproxy_get(name)
    if not existing:
        return _err("No such forward proxy.", code=404)
    try:
        fp = _build_fwdproxy(request.form, existing=existing)
    except ValidationError as exc:
        return _err(str(exc))
    if fp["name"] != name:
        return _err("Renaming a forward proxy isn't supported — delete and recreate it.")
    conflict = storage.fwdproxy_endpoint_conflict(fp["bind_ip"], fp["listen_port"], exclude_name=name)
    if conflict:
        return _err(f"{fp['bind_ip']}:{fp['listen_port']} is already used by "
                    f"forward proxy {conflict!r}.")

    steps = []
    if fp.get("enabled", True):
        try:
            steps = nm.apply_forward_proxy(fp)
        except nm.ProvisionError as exc:
            return _err(str(exc), code=500, steps=exc.steps)
    storage.fwdproxy_add(fp)
    _audit("fwdproxy.update", target=name)
    return jsonify({"ok": True, "proxy": fp, "steps": steps})


@app.post("/api/forward-proxies/<name>/toggle")
@require_role("admin")
def fwdproxy_toggle(name):
    fp = storage.fwdproxy_get(name)
    if not fp:
        return _err("No such forward proxy.", code=404)
    fp["enabled"] = not fp.get("enabled", True)
    fp["updated"] = _now()
    if fp["enabled"]:
        try:
            steps = nm.apply_forward_proxy(fp)
        except nm.ProvisionError as exc:
            fp["enabled"] = False
            return _err(str(exc), code=500, steps=exc.steps)
    else:
        steps = nm.deprovision_forward_proxy(fp)
    storage.fwdproxy_add(fp)
    _audit("fwdproxy.toggle", target=name, detail=f"enabled={fp['enabled']}")
    return jsonify({"ok": True, "proxy": fp, "steps": steps})


@app.delete("/api/forward-proxies/<name>")
@require_role("admin", "creator")
def fwdproxy_delete(name):
    fp = storage.fwdproxy_get(name)
    if not fp:
        return _err("No such forward proxy.", code=404)
    steps = nm.deprovision_forward_proxy(fp, remove_logs=True)
    storage.fwdproxy_remove(name)
    _audit("fwdproxy.delete", target=name)
    return jsonify({"ok": True, "steps": steps})


# --------------------------------------------------------------------------
# Managed sub-interfaces — create / list / edit / delete (admin)
# A sub-interface owns a REAL macvlan device; mappings later select one to bind.
# --------------------------------------------------------------------------
def _alloc_subiface_name(label, taken=()):
    """Smallest free 'mv-<label>-<n>' device name not already registered."""
    idx = storage.allocate_subiface_index()
    while True:
        name = _macvlan_name(label or "sub", idx)
        if name not in taken and not storage.subiface_get(name):
            return name, idx
        idx += 1


def _build_subiface(form, existing=None):
    """Validate the sub-interface form into a provisioning record. Raises
    ValidationError. Does not touch the host."""
    allowed_ifaces = net_detect.interface_names()
    interface = clean_interface(form.get("interface") or config.NIC,
                                allowed=allowed_ifaces or None)
    vlan_id = clean_vlan_id(form.get("vlan_id"))
    if vlan_id:
        sel = net_detect.find(interface)
        if sel and sel.get("kind") == "vlan":
            raise ValidationError(
                f"{interface} is already a VLAN interface — clear the VLAN ID, "
                f"or pick a physical parent.")
    mac = clean_mac(form.get("mac"))                  # blank => random LAA MAC
    bind_prefix = clean_prefix(form.get("bind_prefix"), config.BIND_PREFIX)
    # Sub-interfaces are always statically addressed (DHCP creation removed).
    alloc_method = "static"
    bind_ip = clean_ip(form.get("bind_ip"), "bind IP address")

    if existing:
        name, idx = existing["name"], existing["subiface_index"]
    else:
        label = (form.get("label") or "").strip()
        name, idx = _alloc_subiface_name(label)

    return {
        "name": name,
        "interface": interface,
        "vlan_id": vlan_id,
        "mac": mac,
        "alloc_method": alloc_method,
        "bind_ip": bind_ip,
        "bind_prefix": bind_prefix,
        "subiface": name,                 # nginx_manager reads mapping['subiface']
        "subiface_index": idx,
        "subiface_kind": "macvlan",       # a real, self-owned device
        "created": (existing or {}).get("created", _now()),
        "updated": _now(),
    }


@app.get("/api/subinterfaces")
@require_role(*ANY_ROLE)
def list_subinterfaces():
    subs = [{**s, "in_use": storage.subiface_in_use(s["name"])}
            for s in storage.subiface_list()]
    return jsonify({"ok": True, "subinterfaces": subs})


def _subiface_ip_taken(bind_ip, exclude_name=None):
    """Who already holds `bind_ip`: a mapping ("domain:port") or another
    managed sub-interface (its device name). None if free. Mappings never
    own an IP any more, so the sub-interface registry is the real check —
    without it two sub-interfaces could be provisioned with the same address."""
    other = storage.bind_ip_in_use(bind_ip)
    if other:
        return other
    for s in storage.subiface_list():
        if s["name"] != exclude_name and s.get("bind_ip") == bind_ip:
            return f"sub-interface {s['name']}"
    return None


@app.post("/api/subinterfaces")
@require_role("admin")
def create_subinterface():
    try:
        rec = _build_subiface(request.form)
        if rec["bind_ip"]:
            other = _subiface_ip_taken(rec["bind_ip"])
            if other:
                return _err(f"Bind IP {rec['bind_ip']} is already used by {other}")
    except ValidationError as exc:
        return _err(str(exc))

    steps = []
    if not nm.provision_ip(rec, steps):
        return _err("Failed to provision sub-interface", code=500, steps=steps)
    nm.ensure_nonlocal_bind(steps)
    if rec.get("vlan_iface") and rec.get("vlan_created"):
        storage.vlan_owned_add(rec["vlan_iface"])
    storage.subiface_add(rec)
    _audit("subinterface.create", target=rec["name"],
           detail=f"{rec['interface']} · {rec.get('bind_ip')}")
    return jsonify({"ok": True, "subinterface": rec, "steps": steps})


@app.post("/api/subinterfaces/<name>")
@require_role("admin")
def update_subinterface(name):
    existing = storage.subiface_get(name)
    if not existing:
        return _err("No such sub-interface.", code=404)
    used_by = storage.subiface_in_use(name)
    if used_by:
        return _err(f"Sub-interface {name} is in use by {used_by} — detach that "
                    f"mapping first.", code=409)
    try:
        rec = _build_subiface(request.form, existing=existing)
        if rec["bind_ip"]:
            other = _subiface_ip_taken(rec["bind_ip"], exclude_name=name)
            if other:
                return _err(f"Bind IP {rec['bind_ip']} is already used by {other}")
    except ValidationError as exc:
        return _err(str(exc))

    steps = nm.deprovision_ip(existing, delete_vlan=False)
    if not nm.provision_ip(rec, steps):
        return _err("Failed to re-provision sub-interface", code=500, steps=steps)
    nm.ensure_nonlocal_bind(steps)
    if rec.get("vlan_iface") and rec.get("vlan_created"):
        storage.vlan_owned_add(rec["vlan_iface"])
    storage.subiface_add(rec)
    _audit("subinterface.update", target=name)
    return jsonify({"ok": True, "subinterface": rec, "steps": steps})


@app.delete("/api/subinterfaces/<name>")
@require_role("admin")
def delete_subinterface(name):
    rec = storage.subiface_get(name)
    if not rec:
        return _err("No such sub-interface.", code=404)
    used_by = storage.subiface_in_use(name)
    if used_by:
        return _err(f"Sub-interface {name} is in use by {used_by} — delete that "
                    f"mapping first.", code=409)
    vlan_iface = rec.get("vlan_iface")
    delete_vlan = bool(vlan_iface) and storage.vlan_owned_has(vlan_iface) and \
        not storage.vlan_iface_in_use(vlan_iface)
    steps = nm.deprovision_ip(rec, delete_vlan=delete_vlan)
    storage.subiface_remove(name)
    if delete_vlan:
        storage.vlan_owned_remove(vlan_iface)
    _audit("subinterface.delete", target=name)
    return jsonify({"ok": True, "steps": steps})


# --------------------------------------------------------------------------
# Host network settings — DNS + /etc/hosts (admin)
# --------------------------------------------------------------------------
@app.get("/api/network/dns")
@require_role("admin")
def get_dns():
    return jsonify({"ok": True, "servers": net_settings.read_dns(),
                    "path": config.RESOLV_CONF, "simulate": config.SIMULATE})


@app.post("/api/network/dns")
@require_role("admin")
def set_dns():
    servers = request.form.getlist("servers")
    step = net_settings.write_dns(servers)
    if not step["ok"]:
        return _err(step["detail"], steps=[step])
    _audit("network.dns", detail=", ".join(net_settings.read_dns()) or "(none)")
    return jsonify({"ok": True, "servers": net_settings.read_dns(), "steps": [step]})


@app.get("/api/network/hosts")
@require_role("admin")
def get_hosts():
    return jsonify({"ok": True, "text": net_settings.read_hosts(),
                    "path": config.HOSTS_FILE, "simulate": config.SIMULATE})


@app.post("/api/network/hosts")
@require_role("admin")
def set_hosts():
    step = net_settings.write_hosts(request.form.get("text") or "")
    if not step["ok"]:
        return _err(step["detail"], steps=[step])
    _audit("network.hosts", detail="updated /etc/hosts")
    return jsonify({"ok": True, "text": net_settings.read_hosts(), "steps": [step]})


# --------------------------------------------------------------------------
# Firewall — per-interface iptables rules, security-group style (admin)
# --------------------------------------------------------------------------
def _fw_allowed_interfaces():
    return {i["name"] for i in net_detect.list_interfaces(include_virtual=True)}


def _fw_public_iface(name):
    cfg = storage.fw_iface_get(name)
    rules = storage.fw_rule_list(name)
    return {**cfg, "rule_count": len(rules)}


@app.get("/api/firewall/overview")
@require_role(*ANY_ROLE)
def firewall_overview():
    """Every host interface (incl. Splitter-managed sub-interfaces) with its
    firewall settings and rule count, plus the master switch."""
    ifaces = [_fw_public_iface(i["name"])
              for i in net_detect.list_interfaces(include_virtual=True)]
    return jsonify({
        "ok": True,
        "enabled": storage.settings_all().get("firewall_enabled", False),
        "interfaces": ifaces,
        "simulate": config.SIMULATE,
        "dashboard_port": config.PORT,
    })


@app.get("/api/firewall/whoami")
@require_role(*ANY_ROLE)
def firewall_whoami():
    """The caller's own IP as a /32 (or /128) CIDR, for the rule form's "My IP"
    shortcut. Behind the WAF the peer address is loopback, so in that case fall
    back to the forwarding header nginx set."""
    ip = cluster.client_ip(request) or ""
    if ip in ("127.0.0.1", "::1"):
        fwd = (request.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
        ip = fwd or ip
    try:
        ip = clean_ip(ip)
    except ValidationError:
        return _err("Could not determine your IP address.")
    return jsonify({"ok": True, "cidr": f"{ip}/128" if ":" in ip else f"{ip}/32"})


@app.post("/api/firewall/settings")
@require_role("admin")
def firewall_toggle():
    """Flip the global master switch. Turning it on applies every interface
    already marked enabled; turning it off tears every managed chain down
    (independent of each interface's own flag)."""
    enabled = _truthy(request.form.get("enabled"))
    storage.settings_update({"firewall_enabled": enabled})
    if enabled:
        steps = []
        for name, cfg in storage.fw_iface_all().items():
            if cfg.get("enabled"):
                steps += firewall.apply_interface(name)
    else:
        steps = firewall.disable_all()
    _audit("firewall.toggle", detail=f"enabled={enabled}")
    return jsonify({"ok": True, "enabled": enabled, "steps": steps})


@app.post("/api/firewall/interfaces/<name>")
@require_role("admin")
def firewall_update_interface(name):
    """Enable/disable enforcement on one interface and set its default
    (fallback) policy for traffic that matches no rule."""
    try:
        name = clean_interface(name, allowed=_fw_allowed_interfaces())
    except ValidationError as exc:
        return _err(str(exc))
    form = request.form
    patch = {}
    if "enabled" in form:
        patch["enabled"] = _truthy(form.get("enabled"))
    if "inbound_policy" in form:
        patch["inbound_policy"] = clean_fw_action(form.get("inbound_policy"))
        if patch["inbound_policy"] == "reject":
            return _err("Default policy must be accept or drop.")
    if "outbound_policy" in form:
        patch["outbound_policy"] = clean_fw_action(form.get("outbound_policy"))
        if patch["outbound_policy"] == "reject":
            return _err("Default policy must be accept or drop.")
    if not patch:
        return _err("Nothing to update.")

    cfg = storage.fw_iface_set(name, patch)
    steps = []
    if storage.settings_all().get("firewall_enabled"):
        steps = firewall.apply_interface(name) if cfg["enabled"] else firewall.teardown_interface(name)
    _audit("firewall.interface.update", target=name,
           detail=", ".join(f"{k}={v}" for k, v in patch.items()))
    return jsonify({"ok": True, "interface": _fw_public_iface(name), "steps": steps})


@app.get("/api/firewall/rules")
@require_role(*ANY_ROLE)
def firewall_list_rules():
    interface = (request.args.get("interface") or "").strip() or None
    return jsonify({"ok": True, "rules": storage.fw_rule_list(interface)})


def _build_fw_rule(form, existing=None):
    interface = clean_interface(form.get("interface"), allowed=_fw_allowed_interfaces())
    return {
        **(existing or {}),
        "id": (existing or {}).get("id") or uuid.uuid4().hex[:12],
        "interface": interface,
        "direction": clean_fw_direction(form.get("direction")),
        "protocol": clean_fw_protocol(form.get("protocol")),
        "port_range": clean_port_range(form.get("port_range"), field="Port"),
        "source_cidr": clean_fw_source(form.get("source")),
        "action": clean_fw_action(form.get("action")),
        "priority": clean_uint(form.get("priority"), "Priority", lo=1, hi=65535) or 100,
        "description": (form.get("description") or "").strip()[:200],
        "enabled": _truthy(form.get("enabled")) if "enabled" in form else True,
        "created": (existing or {}).get("created", _now()),
        "updated": _now(),
    }


@app.post("/api/firewall/rules")
@require_role("admin")
def firewall_create_rule():
    try:
        rec = _build_fw_rule(request.form)
    except ValidationError as exc:
        return _err(str(exc))
    storage.fw_rule_add(rec)
    steps = []
    if storage.settings_all().get("firewall_enabled") and storage.fw_iface_get(rec["interface"])["enabled"]:
        steps = firewall.apply_interface(rec["interface"])
    _audit("firewall.rule.create", target=rec["interface"],
           detail=f"{rec['direction']} {rec['protocol']} {rec['port_range'] or 'any'} "
                  f"{rec['source_cidr']} -> {rec['action']}")
    return jsonify({"ok": True, "rule": rec, "steps": steps})


@app.post("/api/firewall/rules/<rule_id>")
@require_role("admin")
def firewall_update_rule(rule_id):
    existing = storage.fw_rule_get(rule_id)
    if not existing:
        return _err("No such firewall rule.", code=404)
    try:
        rec = _build_fw_rule(request.form, existing=existing)
    except ValidationError as exc:
        return _err(str(exc))
    storage.fw_rule_add(rec)
    steps = []
    if storage.settings_all().get("firewall_enabled") and storage.fw_iface_get(rec["interface"])["enabled"]:
        steps = firewall.apply_interface(rec["interface"])
        if rec["interface"] != existing["interface"] and storage.fw_iface_get(existing["interface"])["enabled"]:
            steps += firewall.apply_interface(existing["interface"])
    _audit("firewall.rule.update", target=rec["interface"], detail=rule_id)
    return jsonify({"ok": True, "rule": rec, "steps": steps})


@app.delete("/api/firewall/rules/<rule_id>")
@require_role("admin")
def firewall_delete_rule(rule_id):
    existing = storage.fw_rule_get(rule_id)
    if not existing:
        return _err("No such firewall rule.", code=404)
    storage.fw_rule_remove(rule_id)
    steps = []
    if storage.settings_all().get("firewall_enabled") and storage.fw_iface_get(existing["interface"])["enabled"]:
        steps = firewall.apply_interface(existing["interface"])
    _audit("firewall.rule.delete", target=existing["interface"], detail=rule_id)
    return jsonify({"ok": True, "steps": steps})


@app.post("/api/firewall/panic")
@require_role("admin")
def firewall_panic():
    """Emergency kill switch: tear down every managed chain and turn the
    master switch off, in one call."""
    steps = firewall.panic()
    _audit("firewall.panic", detail="all managed chains torn down")
    return jsonify({"ok": True, "steps": steps})


# --------------------------------------------------------------------------
# System — reboot the whole host (admin)
# --------------------------------------------------------------------------
@app.post("/api/system/reboot")
@require_role("admin")
def system_reboot():
    """Reboot the host OS. The command is scheduled a couple of seconds out so
    this HTTP response can flush before the box goes down."""
    argv = nm._privileged(shlex.split(config.REBOOT_CMD))
    printable = " ".join(shlex.quote(a) for a in argv)
    _audit("system.reboot", detail=printable)

    if config.SIMULATE:
        return jsonify({"ok": True, "simulate": True,
                        "message": f"[simulated] would run: {printable}"})

    try:
        # Detach with a short delay so the client gets a reply before the
        # network (and this process) dies with the reboot.
        import subprocess as _sp
        _sp.Popen(["sh", "-c", f"sleep 2; {printable}"],
                  stdout=_sp.DEVNULL, stderr=_sp.DEVNULL,
                  start_new_session=True)
    except Exception as exc:  # pragma: no cover - defensive
        return _err(f"Failed to schedule reboot: {exc}")

    return jsonify({"ok": True, "message": "Reboot scheduled — the host is going down now."})


@app.get("/api/random-mac")
def get_random_mac():
    from validators import random_mac
    return jsonify({"ok": True, "mac": random_mac()})


@app.get("/api/mappings")
def list_mappings():
    return jsonify({"ok": True, "mappings": storage.list_mappings()})


@app.get("/api/health")
@require_role(*ANY_ROLE)
def backend_health():
    """Probe every mapping's backend host:port and report a traffic-light status.

    Pass ?force=1 to bypass the short probe cache and re-check immediately.
    """
    return jsonify({"ok": True, **health.check_all(force=_truthy(request.args.get("force")))})


@app.get("/api/metrics")
@require_role(*ANY_ROLE)
def host_metrics():
    """Current host resource usage: CPU, memory, storage and network."""
    return jsonify({"ok": True, "metrics": metrics.snapshot()})


# --------------------------------------------------------------------------
# Cluster ingress (Swarm / Kubernetes) — see ingress.py
# --------------------------------------------------------------------------
@app.get("/api/cluster/replica")
def cluster_replica_status():
    """Public, minimal: which replica answered, who leads, which state it serves."""
    st = cluster.status()
    body = jsonify({"ok": not st["error"], **st})
    if cluster.enabled() and not os.path.exists(cluster.NGINX_PID):      # health checks use this
        return body, 503
    return body


@app.get("/api/cluster")
@require_role(*ANY_ROLE)
def cluster_status():
    """Cluster mode, leader, and how every mapping is reachable from outside."""
    return jsonify({"ok": True, **cluster.status(), "unresolved": nm.unresolved_backends() if cluster.enabled() else [],
                    "default_expose": expose.default_kind(),
                    "kinds": [k for k in expose.KINDS if not (k == "loadbalancer" and cluster.MODE == "swarm")],
                    "exposed": expose.STATUS})


@app.get("/api/ingress/replica")
def ingress_replica_status():
    """Public, minimal: liveness/diagnostics for probes (no settings, no secrets)."""
    return jsonify(ingress.replica_status())


@app.get("/api/ingress")
@require_role(*ANY_ROLE)
def ingress_status():
    """Settings, discovered services (with policy status) and namespaces."""
    return jsonify({"ok": True, **ingress.snapshot()})


@app.post("/api/ingress/settings")
@require_role("admin")
def ingress_update_settings():
    form = request.form
    patch = {}
    for key in ("provider", "base_domain", "http_port", "interval"):
        if key in form:
            patch[key] = form.get(key)
    for key in ("enabled", "default_expose", "swarm_auto_attach"):
        if key in form:
            patch[key] = _truthy(form.get(key))
    try:
        settings = ingress.update_settings(patch)
    except ingress.IngressError as exc:
        return _err(str(exc))
    _audit("ingress.settings", detail=", ".join(f"{k}={v}" for k, v in patch.items()))
    state = ingress.sync_once(force=True)
    return jsonify({"ok": True, "settings": settings, "sync_ok": state.get("ok"), "error": state.get("error")})


@app.post("/api/ingress/namespaces/<ns>")
@require_role("admin")
def ingress_namespace_policy(ns):
    form = request.form
    expose = (form.get("expose") or "inherit").strip().lower()
    expose = {"true": True, "on": True, "1": True, "false": False, "off": False, "0": False}.get(expose, expose)
    try:
        pol = ingress.set_namespace_policy(ns, expose, form.get("access_list"), form.get("rate_rps"))
    except ingress.IngressError as exc:
        return _err(str(exc))
    _audit("ingress.namespace", target=ns, detail=f"expose={pol['expose']} acl={pol['access_list'] or '-'} rate={pol['rate_rps']}")
    state = ingress.sync_once(force=True)
    return jsonify({"ok": True, "policy": pol, "sync_ok": state.get("ok"), "error": state.get("error")})


@app.post("/api/ingress/refresh")
@require_role("admin", "creator")
def ingress_refresh():
    """Re-discover and re-apply now."""
    state = ingress.sync_once(force=True)
    return jsonify({"ok": state.get("ok") is not False, **ingress.snapshot()})


@app.get("/api/ingress/config")
@require_role("admin", "creator")
def ingress_preview_config():
    """The nginx config the current discovery would produce (not applied)."""
    settings = ingress.get_settings()
    try:
        _p, services = ingress.discover(settings)
    except Exception as exc:                      # noqa: BLE001
        return _err(str(exc), code=503)
    routes, _s, _c = ingress.build_routes(services, settings, lambda n: bool(storage.access_get(n)))
    return jsonify({"ok": True, "config": ingress.render(routes, settings), "routes": len(routes)})


@app.get("/api/nginx/status")
@require_role(*ANY_ROLE)
def nginx_stub_status():
    """Live nginx stub_status counters (http layer): active / reading / writing /
    waiting connections, accepts / handled / requests totals and per-second rates."""
    return jsonify({"ok": True, **nginx_status.snapshot()})


@app.post("/api/nginx/status/provision")
@require_role("admin")
def nginx_stub_status_provision():
    """(Re)write the loopback-only stub_status server block, validate with
    nginx -t and reload. Idempotent."""
    ok, steps = nginx_status.ensure_conf(force=_truthy(request.form.get("force")))
    _audit("nginx.status.provision", detail="ok" if ok else "failed")
    return jsonify({"ok": ok, "steps": steps, "url": nginx_status.URL,
                    "error": None if ok else "Provisioning failed — see steps."})


@app.get("/api/interfaces/traffic")
@require_role(*ANY_ROLE)
def interfaces_traffic():
    """Live upload/download per interface (physical at top, sub-interfaces
    nested) for the Monitoring page throughput tree."""
    return jsonify({"ok": True, **metrics.per_interface()})


@app.get("/api/traffic")
@require_role(*ANY_ROLE)
def mapping_traffic():
    """Live per-mapping connection counts for the animated traffic column.

    A single `ss` call yields established-connection counts grouped by local IP;
    each mapping is matched on its bind IP. In simulation mode we synthesise a
    gently-moving value per mapping so the animation is visible off-host.
    """
    mappings = storage.list_mappings()
    if config.SIMULATE:
        import math
        import time
        now = time.time()
        traffic = {}
        for m in mappings:
            key = f"{m['domain']}:{m.get('listen_port') or config.LISTEN_PORT}"
            if (m.get("transport") or "tcp").lower() == "udp":
                traffic[key] = {"connections": None, "udp": True}
                continue
            seed = sum(ord(c) for c in m["domain"]) % 11
            n = max(0, round(5 + seed % 4 + 4 * math.sin(now / 4 + seed)))
            traffic[key] = {"connections": n}
        return jsonify({"ok": True, "traffic": traffic, "available": True})

    counts = nm.connection_counts()   # {"ip:port": count}
    traffic = {}
    for m in mappings:
        port = m.get("listen_port") or config.LISTEN_PORT
        key = f"{m['domain']}:{port}"
        if (m.get("transport") or "tcp").lower() == "udp":
            traffic[key] = {"connections": None, "udp": True}
            continue
        ip = m.get("bind_ip")
        if ip == config.ALL_ADDRS:
            # Wildcard listener: established sockets carry the real local IP.
            n = sum(c for a, c in (counts or {}).items() if a.endswith(f":{port}"))
        else:
            n = (counts or {}).get(f"{ip}:{port}", 0) if ip else 0
        traffic[key] = {"connections": n}
    return jsonify({"ok": True, "traffic": traffic, "available": counts is not None})


@app.get("/api/certs")
def list_certs():
    """Certificates a mapping can reuse: the SSL-page registry plus any legacy
    certs still owned by an existing mapping (deduped by name)."""
    seen, out = set(), []
    for c in storage.cert_list():
        seen.add(c["name"])
        out.append({"domain": c["name"], "ssl_mode": c.get("source", "cert")})
    for c in storage.cert_owners():
        if c["domain"] not in seen:
            seen.add(c["domain"])
            out.append(c)
    return jsonify({"ok": True, "certs": out})


# --------------------------------------------------------------------------
# SSL Management — managed certificate registry (upload / self-signed / delete)
# --------------------------------------------------------------------------
@app.get("/api/ssl/certs")
@require_role(*ANY_ROLE)
def ssl_list():
    certs = [{**c, "in_use": storage.cert_in_use(c["name"])} for c in storage.cert_list()]
    return jsonify({"ok": True, "certs": certs, "ssl_dir": config.SSL_DIR})


@app.post("/api/ssl/certs")
@require_role("admin", "creator")
def ssl_create():
    """Add a managed certificate: upload a cert+key, generate a self-signed one,
    or request one from Let's Encrypt (HTTP-01, via certbot)."""
    form = request.form
    mode = (form.get("mode") or "").strip().lower()
    try:
        name = clean_domain(form.get("name"))
    except ValidationError as exc:
        return _err(str(exc))
    if storage.cert_get(name):
        return _err(f"A certificate named {name} already exists.")

    steps = []
    cert_bytes = key_bytes = None   # set when this branch needs the generic save below
    extra_meta = {}
    if mode == "upload":
        cert_file = request.files.get("cert")
        key_file = request.files.get("key")
        if not (cert_file and cert_file.filename and key_file and key_file.filename):
            return _err("Upload both the certificate and the private key.")
        cert_bytes = cert_file.read()
        key_bytes = key_file.read()
        if len(cert_bytes) > config.MAX_UPLOAD_BYTES or len(key_bytes) > config.MAX_UPLOAD_BYTES:
            return _err("Uploaded file exceeds the size limit.")
        if not _looks_like_pem(cert_bytes, "CERTIFICATE"):
            return _err("Certificate does not look like a PEM/CRT file.")
        if not _looks_like_pem(key_bytes, "PRIVATE KEY"):
            return _err("Private key does not look like a PEM key file.")
        source = "upload"
    elif mode == "selfsigned":
        cert_bytes, key_bytes, step = nm.generate_self_signed(name)
        steps.append(step)
        if not step["ok"]:
            return _err(step["detail"], code=500, steps=steps)
        source = "selfsigned"
    elif mode == "letsencrypt":
        try:
            email = clean_email(form.get("email"))
            bind_ip = clean_ip(form.get("bind_ip"), "HTTP-01 bind IP") if form.get("bind_ip") else None
            extra_domains = [clean_domain(d) for d in
                             (form.get("extra_domains") or "").split(",") if d.strip()]
        except ValidationError as exc:
            return _err(str(exc))
        staging = _truthy(form.get("staging"))

        ok, le_steps = le.request_certificate(
            name, email, bind_ip, extra_domains=extra_domains, staging=staging)
        steps.extend(le_steps)
        if not ok:
            return _err("Could not obtain the Let's Encrypt certificate — see the step log.",
                        code=502, steps=steps)
        source = "letsencrypt"
        extra_meta = {"email": email, "bind_ip": bind_ip, "staging": staging,
                     "domains": [name] + extra_domains}
    else:
        return _err("Choose 'upload', 'selfsigned' or 'letsencrypt'.")

    if cert_bytes is not None:   # letsencrypt already saved its own cert files
        _c, _k, res = nm.save_certificate(name, cert_bytes, key_bytes)
        steps.append(res)
        if not res["ok"]:
            return _err(res["detail"], code=500, steps=steps)

    rec = {"name": name, "source": source, "created": _now(), **extra_meta, **nm.cert_info(name)}
    storage.cert_add(rec)
    _audit("ssl.create", target=name, detail=source)
    return jsonify({"ok": True, "cert": {**rec, "in_use": False}, "steps": steps})


@app.post("/api/ssl/certs/<name>/renew")
@require_role("admin", "creator")
def ssl_renew(name):
    """Force-renew a Let's Encrypt certificate."""
    try:
        name = clean_domain(name)
    except ValidationError as exc:
        return _err(str(exc))
    rec = storage.cert_get(name)
    if not rec:
        return _err("No such certificate.", code=404)
    if rec.get("source") != "letsencrypt":
        return _err("Only Let's Encrypt certificates can be renewed.")

    ok, steps = le.renew_certificate(name, bind_ip=rec.get("bind_ip"))
    if not ok:
        return _err("Renewal failed — see the step log.", code=502, steps=steps)

    rec = {**rec, **nm.cert_info(name), "renewed": _now()}
    storage.cert_add(rec)
    _audit("ssl.renew", target=name)
    return jsonify({"ok": True, "cert": {**rec, "in_use": storage.cert_in_use(name)}, "steps": steps})


@app.delete("/api/ssl/certs/<name>")
@require_role("admin", "creator")
def ssl_delete(name):
    try:
        name = clean_domain(name)
    except ValidationError as exc:
        return _err(str(exc))
    rec = storage.cert_get(name)
    if not rec:
        return _err("No such certificate.", code=404)
    if storage.cert_in_use(name):
        return _err(f"Certificate {name} is in use by a mapping — change that "
                    "mapping's SSL to none/another cert first.")
    steps = [nm.remove_certificate(name)]
    if rec.get("source") == "letsencrypt":
        steps.append(le.delete_certbot_data(name))
    storage.cert_remove(name)
    _audit("ssl.delete", target=name)
    return jsonify({"ok": True, "steps": steps})


# --------------------------------------------------------------------------
# Access lists — allow/deny CIDR lists a mapping can include (admin manages)
# --------------------------------------------------------------------------
def _acl_public(rec):
    """Trim a list record for the API (drop the full CIDR array from the index)."""
    return {
        "name": rec["name"],
        "label": rec.get("label") or rec["name"],
        "builtin": bool(rec.get("builtin")),
        "source_url": rec.get("source_url") or "",
        "include_private": bool(rec.get("include_private", True)),
        "refresh_hours": int(rec.get("refresh_hours") or 24),
        "count": rec.get("count", len(rec.get("entries") or [])),
        "last_refresh": rec.get("last_refresh"),
        "created": rec.get("created"),
        "updated": rec.get("updated"),
    }


@app.get("/api/access-lists")
def access_index():
    """Lists (for the Access Lists page and the mapping form dropdown)."""
    default = storage.settings_all().get("default_access_list", "")
    lists = [{**_acl_public(a), "in_use": bool(storage.access_in_use(a["name"]))}
             for a in storage.access_list()]
    return jsonify({"ok": True, "lists": lists, "default": default,
                    "acl_dir": config.ACL_CONF_DIR})


@app.get("/api/access-lists/<name>")
@require_role("admin")
def access_show(name):
    """Full record incl. entries — used to populate the edit form."""
    try:
        name = clean_acl_name(name)
    except ValidationError as exc:
        return _err(str(exc))
    rec = storage.access_get(name)
    if not rec:
        return _err("No such access list.", code=404)
    return jsonify({"ok": True, "list": {**rec, "in_use": bool(storage.access_in_use(name))}})


@app.post("/api/access-lists")
@require_role("admin")
def access_save():
    """Create or edit an access list, write its snippet and reload nginx."""
    form = request.form
    try:
        name = clean_acl_name(form.get("name"))
        entries = clean_cidr_list(form.get("entries"))
    except ValidationError as exc:
        return _err(str(exc))

    existing = storage.access_get(name)
    label = (form.get("label") or "").strip() or (existing or {}).get("label") or name
    source_url = (form.get("source_url") or "").strip()
    include_private = _truthy(form.get("include_private")) if "include_private" in form \
        else bool((existing or {}).get("include_private", True))
    try:
        refresh_hours = int(form.get("refresh_hours") or (existing or {}).get("refresh_hours") or 24)
    except ValueError:
        return _err("Refresh hours must be a whole number.")
    if refresh_hours < 1:
        refresh_hours = 24

    # A built-in list keeps its source/flag; only its label/private toggle and
    # (manually) entries can be touched here — refresh repopulates entries.
    builtin = bool((existing or {}).get("builtin"))
    if builtin:
        source_url = (existing or {}).get("source_url") or source_url

    rec = {
        **(existing or {}),
        "name": name,
        "label": label,
        "builtin": builtin,
        "entries": entries,
        "count": len(entries),
        "source_url": source_url,
        "include_private": include_private,
        "refresh_hours": refresh_hours,
        "created": (existing or {}).get("created", _now()),
        "updated": _now(),
    }
    rec.setdefault("last_refresh", None)
    storage.access_add(rec)
    steps = access.write_snippet(rec, reload=True)
    _audit("access.update" if existing else "access.create", target=name,
           detail=f"{len(entries)} network(s)" + (" · url" if source_url else ""))
    return jsonify({"ok": True, "list": _acl_public(rec), "steps": steps})


@app.post("/api/access-lists/<name>/refresh")
@require_role("admin")
def access_refresh(name):
    """Re-fetch an auto-refreshing list now."""
    try:
        name = clean_acl_name(name)
    except ValidationError as exc:
        return _err(str(exc))
    if not storage.access_get(name):
        return _err("No such access list.", code=404)
    ok, msg, steps = access.refresh(name)
    if not ok:
        return _err(msg, code=502, steps=steps)
    _audit("access.refresh", target=name, detail=msg)
    rec = storage.access_get(name)
    return jsonify({"ok": True, "message": msg, "list": _acl_public(rec), "steps": steps})


@app.delete("/api/access-lists/<name>")
@require_role("admin")
def access_delete(name):
    try:
        name = clean_acl_name(name)
    except ValidationError as exc:
        return _err(str(exc))
    rec = storage.access_get(name)
    if not rec:
        return _err("No such access list.", code=404)
    if rec.get("builtin"):
        return _err(f"{name} is a built-in list and can't be deleted.")
    holder = storage.access_in_use(name)
    if holder:
        return _err(f"Access list {name} is in use by {holder} — change that "
                    "mapping's access list first.")
    steps = [nm.remove_acl(name)]
    # If it was the global default, clear the default + refresh _default.conf.
    if storage.settings_all().get("default_access_list") == name:
        storage.settings_update({"default_access_list": ""})
        _p, res = nm.write_default_acl(None)
        steps.append(res)
    storage.access_remove(name)
    steps.append(nm.reload_nginx())
    _audit("access.delete", target=name)
    return jsonify({"ok": True, "steps": steps})


# --------------------------------------------------------------------------
# Create / update a mapping  (the "Save / Apply" button)
# --------------------------------------------------------------------------
@app.post("/api/mappings")
@require_role("admin", "creator")
def create_mapping():
    form = request.form
    allowed_ifaces = net_detect.interface_names()

    # Sub-interface creation is a global opt-in. When OFF (default), a mapping
    # binds nginx straight to the selected interface's existing primary IP — no
    # macvlan/VLAN/DHCP is provisioned (so the VLAN/MAC/static-IP form fields are
    # ignored). Several direct mappings may share one interface IP as long as
    # they listen on different ports.
    subiface_enabled = storage.settings_all().get("subinterface_enabled", False) and not cluster.enabled()

    # --- validate core fields ------------------------------------------------
    try:
        domain = clean_domain(form.get("domain"))
        # In managed mode the parent comes from the selected sub-interface, so the
        # form needn't send a (valid) interface; resolve it below from the record.
        # "0.0.0.0" is the "all addresses" choice: it isn't an interface, so the
        # recorded parent falls back to the default NIC.
        wildcard = ((form.get("subiface") if subiface_enabled else form.get("interface")) or "").strip() == config.ALL_ADDRS or cluster.enabled()
        interface = None if subiface_enabled else (config.NIC if wildcard else clean_interface(
            form.get("interface") or config.NIC,
            allowed=allowed_ifaces or None))
        lb = _parse_lb(form)               # backend pool + LB method/options/timeouts
        rate = _parse_rate(form)           # optional rate limiting
        healthcfg = _parse_health(form)    # optional HTTP health check
        http_opts = _parse_http_opts(form) # reverse-proxy (L7): websocket/HSTS/locations/…
        alloc_method = (form.get("alloc_method") or "static").strip().lower()
        if alloc_method not in ("static", "dhcp"):
            raise ValidationError(f"Unknown allocation method: {alloc_method!r}")
        bind_prefix = clean_prefix(form.get("bind_prefix"), config.BIND_PREFIX)
        listen_port = clean_port(form.get("listen_port"), config.LISTEN_PORT)
        transport = clean_transport(form.get("transport"))
        exposure = None
        if cluster.enabled():
            try:
                exposure = expose.validate(form.get("expose"), form.get("node_port"), form.get("lb_ip"), listen_port)
            except ValueError as exc:
                raise ValidationError(str(exc))
        vlan_id = clean_vlan_id(form.get("vlan_id"))
        mac = clean_mac(form.get("mac"))           # blank => random LAA MAC
        # The bind IP is never typed on the mapping form anymore — it comes from
        # the host interface (direct) or the selected managed sub-interface.
        bind_ip = None
    except ValidationError as exc:
        return _err(str(exc))

    # Identity is (domain, listen_port): a domain may map on several ports, each
    # its own mapping. When editing, the form carries the original identity so we
    # can allow the overwrite and detect a rename. Creating (or renaming onto) an
    # identity that already exists is rejected rather than silently clobbering it.
    orig_domain = (form.get("orig_domain") or "").strip() or None
    orig_port = None
    if form.get("orig_port"):
        try:
            orig_port = clean_port(form.get("orig_port"), config.LISTEN_PORT)
        except ValidationError:
            orig_port = None
    existing = storage.get(orig_domain, orig_port) if orig_domain else None
    is_edit = existing is not None
    if is_edit and orig_port is None:
        # Client sent orig_domain but no orig_port: pin the identity to the
        # record we matched, otherwise `(orig_domain, None) != (domain, port)`
        # reads as a rename and the save is rejected as a duplicate of itself.
        orig_port = existing.get("listen_port") or config.LISTEN_PORT
    renamed = is_edit and (orig_domain, orig_port) != (domain, listen_port)
    if (not is_edit or renamed) and storage.exists(domain, listen_port):
        return _err(f"{domain}:{listen_port} already exists — edit that mapping, "
                    f"or use a different port for a new one.")

    # Resolve where this mapping binds — a mapping never creates a device now.
    # bind_kind drives provisioning: "direct" = an existing interface IP,
    # "managed" = an IP owned by a sub-interface from the Sub-interfaces page.
    bind_subiface = None
    bind_kind = "direct"
    if wildcard:
        # Listen on every local IPv4 address: nothing to resolve or provision.
        interface = interface or config.NIC
        bind_ip = config.ALL_ADDRS
        alloc_method, vlan_id, mac = "static", None, None
    elif not subiface_enabled:
        # Direct bind to the chosen physical interface's existing primary IP.
        sel = net_detect.find(interface)
        addrs = (sel or {}).get("addresses") or []
        if not addrs:
            return _err(
                f"{interface} has no IPv4 address to bind to — assign one to the "
                f"interface, or enable sub-interface creation on the Interfaces "
                f"page to provision a new IP.")
        bind_ip = addrs[0]["ip"]
        bind_prefix = str(addrs[0].get("prefix") or bind_prefix)
        alloc_method, vlan_id, mac = "static", None, None
    else:
        # The dropdown lists managed sub-interfaces AND physical interfaces. A
        # registry hit binds that sub-interface; otherwise it's a physical
        # interface and we bind its existing IP directly.
        selected = (form.get("subiface") or "").strip()
        rec = storage.subiface_get(selected) if selected else None
        if rec:
            if not rec.get("bind_ip"):
                return _err(f"Sub-interface {selected} has no IP yet — "
                            "re-provision it on the Sub-interfaces page.")
            bind_kind, bind_subiface = "managed", selected
            interface = rec["interface"]
            bind_ip = rec["bind_ip"]
            bind_prefix = rec.get("bind_prefix") or bind_prefix
            vlan_id, mac = rec.get("vlan_id"), rec.get("mac")
            alloc_method = rec.get("alloc_method", "static")
        else:
            sel = net_detect.find(selected) if selected else None
            if not sel:
                return _err("Select a sub-interface or interface to bind to — "
                            "create a sub-interface on the Sub-interfaces page first.")
            addrs = sel.get("addresses") or []
            if not addrs:
                return _err(f"{selected} has no IPv4 address to bind to — assign "
                            "one, or pick a sub-interface with an IP.")
            interface = selected
            bind_ip = addrs[0]["ip"]
            bind_prefix = str(addrs[0].get("prefix") or bind_prefix)
            alloc_method, vlan_id, mac = "static", None, None

    # A Reverse Proxy mapping is served by host name, so it may share its port with other
    # Reverse Proxy mappings — it has to be L7 from the start for that.
    want_l7 = bool((existing or {}).get("waf_bound"))
    if not is_edit and (form.get("mode") or "") == "proxy" and waf.installed():
        want_l7 = nm.waf_eligible({
            "transport": transport, "protocol": form.get("protocol"), "sni_guard": _truthy(form.get("sni_guard")),
            "has_cert": (form.get("ssl_mode") or "none").strip().lower() in ("upload", "selfsigned", "existing")})[0]

    # A mapping binds an already-existing IP, so several mappings may share it as
    # long as their listen ports differ.
    if bind_ip:
        other = storage.bind_ip_in_use(
            bind_ip, exclude_domain=orig_domain or domain,
            exclude_port=orig_port if orig_domain else listen_port,
            listen_port=listen_port, http_domain=domain if want_l7 else None)
        if other:
            return _err(f"Bind {bind_ip}:{listen_port} is already used by {other}")

    has_cert = bool(existing and existing.get("has_cert"))

    # --- SSL: upload / self-signed / use-existing ---------------------------
    ssl_mode = (form.get("ssl_mode") or "none").strip().lower()
    cert_bytes = key_bytes = None
    selfsign_step = None
    # Preserve any existing cert (and its source) across updates that don't touch SSL.
    cert_domain = (existing or {}).get("cert_domain")

    if ssl_mode == "upload":
        cert_file = request.files.get("cert")
        key_file = request.files.get("key")
        if not (cert_file and cert_file.filename and key_file and key_file.filename):
            return _err("Upload both the certificate and the private key.")
        cert_bytes = cert_file.read()
        key_bytes = key_file.read()
        if len(cert_bytes) > config.MAX_UPLOAD_BYTES or len(key_bytes) > config.MAX_UPLOAD_BYTES:
            return _err("Uploaded file exceeds the size limit.")
        if not _looks_like_pem(cert_bytes, "CERTIFICATE"):
            return _err("Certificate does not look like a PEM/CRT file.")
        if not _looks_like_pem(key_bytes, "PRIVATE KEY"):
            return _err("Private key does not look like a PEM key file.")
        has_cert = True
        cert_domain = domain
    elif ssl_mode == "selfsigned":
        cert_bytes, key_bytes, selfsign_step = nm.generate_self_signed(domain)
        if not selfsign_step["ok"]:
            return _err(selfsign_step["detail"], code=500, steps=[selfsign_step])
        has_cert = True
        cert_domain = domain
    elif ssl_mode == "existing":
        try:
            sel = clean_domain(form.get("ssl_existing"))
        except ValidationError:
            return _err("Select an existing certificate.")
        if storage.cert_get(sel):
            # A certificate from the SSL-management registry.
            cert_domain = sel
            has_cert = True
        else:
            # Legacy: a cert still owned by another mapping.
            src = storage.get(sel)
            if not (src and src.get("has_cert")):
                return _err(f"No managed certificate found for {sel}.")
            cert_domain = src.get("cert_domain") or sel
        has_cert = True
    elif ssl_mode == "keep":
        # Edit without touching SSL: keep the existing cert exactly as-is.
        has_cert = bool(existing and existing.get("has_cert"))
        cert_domain = (existing or {}).get("cert_domain")
        ssl_mode = (existing or {}).get("ssl_mode", "none")

    # Re-encrypt to backend: preserve on a plain "keep" edit, else read the form.
    if (form.get("ssl_mode") or "none").strip().lower() == "keep":
        proxy_ssl = bool((existing or {}).get("proxy_ssl", True))
    else:
        proxy_ssl = _truthy(form.get("proxy_ssl"))

    # UDP is a datagram transport — nginx can't terminate TLS or read a TLS SNI
    # on it, so reject those combinations rather than silently dropping them.
    if transport == "udp":
        if has_cert:
            return _err("TLS termination isn't available for UDP — choose a TCP "
                        "protocol, or set SSL to none.")
        if _truthy(form.get("sni_guard")):
            return _err("Hostname (SNI) restriction needs TCP — it can't be used "
                        "with a UDP listener.")

    # SNI guard: only serve this exact hostname, drop any other. Uses ssl_preread,
    # so it is incompatible with terminating TLS on this listener.
    sni_guard = _truthy(form.get("sni_guard"))
    if sni_guard and has_cert:
        return _err("Hostname restriction (SNI) needs TLS passthrough — turn off "
                    "certificate termination for this mapping, or disable the "
                    "hostname restriction.")

    # Access list: "" => open, "__default__" => global default, "<name>" => list.
    access_list = (form.get("access_list") or "").strip()
    if access_list and access_list != "__default__" and not storage.access_get(access_list):
        return _err(f"No such access list: {access_list}")

    # Log format snippet: "" => built-in access-log line, "<name>" => snippet.
    log_format = (form.get("log_format") or "").strip()
    if log_format and not storage.logfmt_get(log_format):
        return _err(f"No such log format snippet: {log_format}")

    # Snippets picked on the form ("kind:name"): rate limit, timeouts, log
    # format, error pages, config snippets. Resolved at render time.
    try:
        snippet_refs = snippets.validate_refs(form.getlist("snippets"))
    except ValidationError as exc:
        return _err(str(exc))

    # --- assemble mapping & sub-interface naming ----------------------------
    if existing and isinstance(existing.get("subiface_index"), int):
        idx = existing["subiface_index"]
    else:
        idx = storage.allocate_subiface_index()

    # Binding was resolved above: a managed sub-interface (references it by name)
    # or a direct bind to an interface IP (no device owned).
    subiface = bind_subiface
    subiface_kind = bind_kind

    mapping = {
        "domain": domain,
        "interface": interface,              # selected parent (physical or vlan)
        "vlan_id": vlan_id,                  # 802.1Q tag, or None
        "mac": mac,                          # unique MAC of the macvlan device
        "alloc_method": alloc_method,
        "bind_ip": bind_ip,                  # filled by DHCP during apply
        "bind_prefix": bind_prefix,
        "listen_port": listen_port,          # per-mapping nginx listen port
        "transport": transport,              # tcp | udp
        "protocol": (form.get("protocol") or "").strip().lower() or None,
        "subiface": subiface,
        "subiface_index": idx,
        "subiface_kind": subiface_kind,
        "upstream_name": nm.upstream_name(domain, listen_port),
        "has_cert": has_cert,
        "ssl_mode": ssl_mode,
        "cert_domain": cert_domain,
        "proxy_ssl": proxy_ssl,   # re-encrypt to backend
        "sni_guard": sni_guard,   # only serve this hostname (passthrough)
        "access_list": access_list,   # "" | "__default__" | "<name>" allow/deny list
        "log_format": log_format,     # "" (built-in) | "<snippet name>" from the Snippets page
        "snippets": snippet_refs,     # ["ratelimit:x", "timeouts:y", "logformat:z", "errorpage:404", "config:c"]
        # Whether this app is bound to the WAF (L7 HTTP reverse proxy + ModSecurity)
        # instead of the default L4 stream proxy. Preserved across edits; toggled
        # from the WAF page's "Protected apps" list.
        "waf_bound": want_l7,
        # Failover: which priority tier is currently active (managed by the
        # failover scheduler). Preserved across edits; None => defaults to the
        # highest-priority tier on next render.
        "active_priority": (existing or {}).get("active_priority"),
        "conf_path": nm.conf_path_for(domain, listen_port),
        # Saving a mapping always provisions it live, so an edit re-activates a
        # previously disabled mapping. Use the Disable toggle to take it offline.
        "enabled": True,
        "created": (existing or {}).get("created", _now()),
        "updated": _now(),
    }
    if exposure:
        mapping.update(expose=exposure[0], node_port=exposure[1], lb_ip=exposure[2],
                       extra_listen=(existing or {}).get("extra_listen"))
        try:
            expose.assign(mapping)
        except ValueError as exc:
            return _err(str(exc))
    mapping.update(lb)   # backends, lb_method, hash_*, random_two, proxy_* timeouts
    mapping.update(rate)  # rate_limit, limit_conn, proxy_download_rate, proxy_upload_rate
    mapping.update(healthcfg)  # health_check, health_path, health_scheme, health_expect
    mapping.update(http_opts)  # websocket_upgrade, http2, ssl_forced, hsts_*, locations, advanced_config

    # nginx resolves backend hostnames at config load; an unresolvable one makes
    # `nginx -t` fail ("host not found in upstream") and rolls the mapping back.
    # Catch it here with an actionable message instead of that cryptic failure.
    bad_hosts = _unresolvable_backend_hosts(mapping.get("backends"))
    bad_hosts += [h for h in _unresolvable_backend_hosts(
        [b for loc in mapping.get("locations") or [] for b in loc.get("backends") or []])
        if h not in bad_hosts]
    if bad_hosts:
        return _err(
            "Backend host(s) can't be resolved: " + ", ".join(bad_hosts) + ". "
            "Use an IP:port or a DNS name that resolves. If these are Docker "
            "containers, add them with the 🐳 button of the backend pool — Splitter resolves the "
            "container name to its live IP for you.")

    try:
        steps = nm.apply_mapping(mapping, cert_bytes, key_bytes)
    except nm.ProvisionError as exc:
        failed = [f"{s['name']}: {s.get('detail', '')}"
                  for s in (exc.steps or []) if not s.get("ok")]
        app.logger.error("apply_mapping FAILED for %s: %s | failing steps: %s",
                         mapping.get("domain"), exc, " || ".join(failed) or "(none)")
        return _err(str(exc), code=500, steps=exc.steps)

    if selfsign_step is not None:
        steps.insert(0, selfsign_step)

    # Record VLAN ownership so teardown only removes tool-created VLANs.
    if mapping.get("vlan_iface") and mapping.get("vlan_created"):
        storage.vlan_owned_add(mapping["vlan_iface"])

    storage.upsert(mapping)
    # A rename (domain and/or port changed on edit) leaves the old record and its
    # config behind — tear those down and reload so only the new identity remains.
    if renamed:
        steps.append(nm.remove_conf(orig_domain, orig_port))
        steps.append(nm.remove_http_conf(orig_domain, orig_port))
        storage.delete(orig_domain, orig_port)
        steps.append(nm.reload_nginx())
    nbackends = len(mapping.get("backends") or ([mapping["backend"]] if mapping.get("backend") else []))
    _audit("mapping.update" if existing else "mapping.create",
           target=f"{domain}:{listen_port}",
           detail=f"{mapping.get('bind_ip') or '(dhcp)'} · {nbackends} backend(s)"
                  + (f" · {mapping.get('ssl_mode')}" if mapping.get("has_cert") else ""))
    return jsonify({"ok": True, "mapping": mapping, "steps": steps})


# --------------------------------------------------------------------------
# Delete a mapping
# --------------------------------------------------------------------------
def _req_port():
    """Optional ?port= that disambiguates a domain mapped on several ports."""
    p = request.args.get("port")
    if p is None:
        return None
    try:
        return clean_port(p, config.LISTEN_PORT)
    except ValidationError:
        return None


@app.delete("/api/mappings/<domain>")
@require_role("admin")
def delete_mapping(domain):
    try:
        domain = clean_domain(domain)
    except ValidationError as exc:
        return _err(str(exc))
    port = _req_port()
    mapping = storage.get(domain, port)
    if not mapping:
        return _err("No such mapping.", code=404)
    port = mapping.get("listen_port") or config.LISTEN_PORT
    # Delete the VLAN interface only if the tool created it AND no other mapping
    # still uses it — never operator pre-existing VLANs.
    vlan_iface = mapping.get("vlan_iface")
    delete_vlan = bool(vlan_iface) and storage.vlan_owned_has(vlan_iface) and \
        not storage.vlan_iface_in_use(vlan_iface, exclude_domain=domain, exclude_port=port)

    # Remove the cert only if THIS mapping owns it (upload/self-signed) AND no
    # other mapping still reuses it — shared certs are kept.
    owns_cert = mapping.get("has_cert") and \
        (mapping.get("cert_domain") or domain) == domain and \
        mapping.get("ssl_mode") in ("upload", "selfsigned")
    # …and never when the SSL page manages a cert of the same name — its files
    # live at the same <domain>.crt/.key path and belong to that registry.
    remove_cert = bool(owns_cert) and config.REMOVE_CERTS_ON_DELETE and \
        not storage.cert_get(domain) and \
        not storage.cert_in_use(domain, exclude_domain=domain, exclude_port=port)

    steps = nm.deprovision_mapping(mapping, delete_vlan=delete_vlan,
                                   remove_cert=remove_cert, remove_logs=True)
    storage.delete(domain, port)
    if delete_vlan:
        storage.vlan_owned_remove(vlan_iface)
    _audit("mapping.delete", target=f"{domain}:{port}",
           detail="cert removed" if remove_cert else None)
    return jsonify({"ok": True, "steps": steps})


# --------------------------------------------------------------------------
# Enable / disable a mapping without deleting it
# --------------------------------------------------------------------------
@app.post("/api/mappings/<domain>/toggle")
@require_role("admin")
def toggle_mapping(domain):
    """Flip a mapping between active and inactive.

    Disable = remove the nginx stream config + reload, so it stops serving. The
    record, its bind IP / sub-interface and any certificate are kept intact, so
    Enable just re-applies the stored mapping (re-writes the config + reloads).
    """
    try:
        domain = clean_domain(domain)
    except ValidationError as exc:
        return _err(str(exc))
    mapping = storage.get(domain, _req_port())
    if not mapping:
        return _err("No such mapping.", code=404)
    port = mapping.get("listen_port") or config.LISTEN_PORT

    enabled = mapping.get("enabled", True)
    if enabled:
        # Disable: config-only teardown — keep the IP, sub-interface and cert.
        # Remove both possible forms (L4 stream and L7 HTTP+WAF).
        steps = [nm.remove_conf(domain, port), nm.remove_http_conf(domain, port), nm.test_config()]
        if steps[-1]["ok"]:
            steps.append(nm.reload_nginx())
        mapping["enabled"] = False
        mapping["updated"] = _now()
        storage.upsert(mapping)
        _audit("mapping.disable", target=f"{domain}:{port}")
        return jsonify({"ok": True, "enabled": False, "steps": steps})

    # Enable: re-provision (IP is idempotent), re-write the config and reload.
    try:
        steps = nm.apply_mapping(mapping)   # reuses cert files already on disk
    except nm.ProvisionError as exc:
        return _err(str(exc), code=500, steps=exc.steps)
    mapping["enabled"] = True
    mapping["updated"] = _now()
    storage.upsert(mapping)
    _audit("mapping.enable", target=f"{domain}:{port}")
    return jsonify({"ok": True, "enabled": True, "steps": steps})


# --------------------------------------------------------------------------
# Diagnose a single mapping (live status + filtered nginx error log)
# --------------------------------------------------------------------------
@app.get("/api/mappings/<domain>/diagnose")
@require_role("admin")
def diagnose_mapping(domain):
    """Live diagnostics for one mapping, polled by the UI's Diagnose panel:

    - is the listener (bind_ip:443) actually bound?
    - is each upstream backend reachable (TCP connect)?
    - how many connections are currently established to the listener?
    - recent nginx error-log lines filtered to this mapping.
    """
    try:
        domain = clean_domain(domain)
    except ValidationError as exc:
        return _err(str(exc))
    mapping = storage.get(domain, _req_port())
    if not mapping:
        return _err("No such mapping.", code=404)

    bind_ip = mapping.get("bind_ip")
    port = mapping.get("listen_port") or config.LISTEN_PORT
    udp = (mapping.get("transport") or "tcp").lower() == "udp"
    force = _truthy(request.args.get("force"))

    servers = health._mapping_servers(mapping)
    # Same probe the Health column uses (HTTP health check when configured),
    # so Diagnose never disagrees with the dashboard about a backend's state.
    hc = health.hc_spec(mapping)
    backends = [{**health._check(srv, force=force, hc=hc), "enabled": enabled}
                for srv, enabled in servers]

    # Filter the error log to lines naming this mapping's listen IP or upstreams.
    patterns = ([bind_ip] if bind_ip else []) + [srv for srv, _ in servers]

    return jsonify({
        "ok": True,
        "domain": domain,
        "simulate": config.SIMULATE,
        "listener": {"ip": bind_ip, "port": port, "transport": "udp" if udp else "tcp",
                     "bound": bool(bind_ip) and nm.is_listening(bind_ip, port, udp=udp)},
        # UDP is connectionless — there are no "established" connections to count.
        "connections": None if udp else nm.count_connections(bind_ip, port),
        "backends": backends,
        "logs": nm.tail_error_log(patterns),
    })


# --------------------------------------------------------------------------
# Per-mapping traffic logs (Logs page, admin only)
# --------------------------------------------------------------------------
@app.get("/api/logs")
@require_role("admin")
def logs_overview():
    """Every mapping with the state of its per-mapping log files (existence,
    size) so the Logs page can render the picker list."""
    items = []
    for m in storage.list_mappings():
        port = m.get("listen_port") or config.LISTEN_PORT
        entry = {
            "domain": m["domain"],
            "port": port,
            "transport": (m.get("transport") or "tcp").lower(),
            "waf_bound": bool(m.get("waf_bound")),
            "enabled": m.get("enabled", True),
            "logs": {},
        }
        for kind, path in nm.log_paths_for(m["domain"], port).items():
            try:
                size = os.path.getsize(path) if os.path.exists(path) else None
            except OSError:
                size = None
            archives = [f for f in logrotate.log_files(path) if not f["live"]]
            entry["logs"][kind] = {"path": path, "exists": size is not None,
                                   "size": size, "archives": len(archives),
                                   "archived_bytes": sum(f["size"] for f in archives)}
        pol = logrotate.policy_for(m)
        entry["rotation"] = {**pol, "text": logrotate.describe(pol)}
        items.append(entry)
    items.sort(key=lambda e: (e["domain"], e["port"]))
    return jsonify({"ok": True, "dir": config.LOG_DIR,
                    "simulate": config.SIMULATE, "mappings": items,
                    "rotation": logrotate.status()})


def _logs_target(domain, port, kind):
    """Shared guard for the per-mapping log endpoints: the path comes from the
    STORED mapping, never from user input. Returns (mapping, path) or raises."""
    domain = clean_domain(domain)
    if kind not in ("access", "error"):
        raise ValidationError("kind must be 'access' or 'error'.")
    mapping = storage.get(domain, port)
    if not mapping:
        raise LookupError("No such mapping.")
    return mapping, nm.log_paths_for(domain, port)[kind]


def _parse_when(raw):
    """ISO-8601 (with offset or Z) => aware UTC datetime; None if blank."""
    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        dt = datetime.datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        raise ValidationError(f"Bad timestamp {raw!r} — use ISO 8601, e.g. 2026-09-09T15:40:00+05:00")
    if dt.tzinfo is None:
        dt = dt.astimezone()   # treat as server-local
    return dt.astimezone(datetime.timezone.utc)


@app.get("/api/logs/<domain>/<int:port>/<kind>/search")
@require_role("admin")
def logs_search(domain, port, kind):
    """Lines between ?from= and ?to= (ISO 8601) across the live log AND its
    rotated archives (plain or .gz), optional ?q= substring, ?limit= cap."""
    try:
        _m, path = _logs_target(domain, port, kind)
        start, end = _parse_when(request.args.get("from")), _parse_when(request.args.get("to"))
    except ValidationError as exc:
        return _err(str(exc))
    except LookupError as exc:
        return _err(str(exc), code=404)
    now = datetime.datetime.now(datetime.timezone.utc)
    end = end or now
    start = start or (end - datetime.timedelta(hours=1))
    if start > end:
        return _err("'from' must be before 'to'.")
    if end - start > datetime.timedelta(days=62):
        return _err("Window too large — search at most 62 days at a time.")
    try:
        limit = max(50, min(int(request.args.get("limit", 2000)), 10000))
    except (TypeError, ValueError):
        limit = 2000
    q = (request.args.get("q") or "").strip() or None
    res = logrotate.search(path, start, end, query=q, limit=limit)
    return jsonify({"ok": True, "domain": domain, "port": port, "kind": kind,
                    "from": start.isoformat(), "to": end.isoformat(), **res})


@app.get("/api/logs/<domain>/<int:port>/<kind>/files")
@require_role("admin")
def logs_files(domain, port, kind):
    """The live log and its rotated archives, oldest first."""
    try:
        mapping, path = _logs_target(domain, port, kind)
    except ValidationError as exc:
        return _err(str(exc))
    except LookupError as exc:
        return _err(str(exc), code=404)
    pol = logrotate.policy_for(mapping)
    return jsonify({"ok": True, "files": logrotate.log_files(path),
                    "rotation": {**pol, "text": logrotate.describe(pol)}})


@app.post("/api/logs/rotate")
@require_role("admin")
def logs_rotate_now():
    """Run logrotate now (?force=1 rotates even if not due)."""
    res = logrotate.run_once(force=_truthy(request.form.get("force")))
    _audit("logs.rotate", detail="forced" if res.get("forced") else "scheduled")
    return jsonify({"ok": bool(res.get("ok")), **res})


@app.get("/api/logs/rotation")
@require_role("admin")
def logs_rotation_status():
    return jsonify({"ok": True, **logrotate.status(), "conf": logrotate.render_conf()})


@app.get("/api/logs/<domain>/<int:port>/<kind>")
@require_role("admin")
def logs_tail(domain, port, kind):
    """Tail one mapping's access or error log, with optional substring search
    (?q=) and tail depth (?lines=, capped). Path is derived from the STORED
    mapping, never from user input, so it can't escape the log directory."""
    try:
        domain = clean_domain(domain)
    except ValidationError as exc:
        return _err(str(exc))
    if kind not in ("access", "error"):
        return _err("kind must be 'access' or 'error'.")
    if not storage.get(domain, port):
        return _err("No such mapping.", code=404)
    try:
        lines = max(10, min(int(request.args.get("lines", 500)), 5000))
    except (TypeError, ValueError):
        lines = 500
    q = (request.args.get("q") or "").strip() or None
    path = nm.log_paths_for(domain, port)[kind]
    res = nm.tail_mapping_log(path, lines=lines, query=q)
    res.update({"domain": domain, "port": port, "kind": kind})
    return jsonify(res)


@app.get("/api/logs/<domain>/<int:port>/<kind>/download")
@require_role("admin")
def logs_download(domain, port, kind):
    """Download one mapping's full access/error log file as-is. Path is
    derived from the STORED mapping, never from user input (same guard as
    logs_tail), so it can't escape the log directory."""
    try:
        domain = clean_domain(domain)
    except ValidationError as exc:
        return _err(str(exc))
    if kind not in ("access", "error"):
        return _err("kind must be 'access' or 'error'.")
    if not storage.get(domain, port):
        return _err("No such mapping.", code=404)
    path = nm.log_paths_for(domain, port)[kind]
    # ?file=<name> picks one of the rotated archives (validated against the
    # listing, so it can only ever be a sibling of this mapping's own log).
    want = (request.args.get("file") or "").strip()
    if want:
        match = next((f for f in logrotate.log_files(path) if f["name"] == want), None)
        if not match:
            return _err("No such archived log file.", code=404)
        path = match["path"]
    if not os.path.exists(path):
        return _err("Log file not written yet.", code=404)
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        return _err(f"Could not read log file: {exc}", code=500)
    fname = want or f"{domain}-{port}-{kind}.log"
    if want.endswith(".gz"):
        _audit("logs.download", target=f"{domain}:{port}", detail=want)
        return Response(raw, mimetype="application/gzip",
                        headers={"Content-Disposition": f'attachment; filename="{fname}"'})
    _audit("logs.download", target=f"{domain}:{port}", detail=kind)
    return Response(raw, mimetype="text/plain",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"'})


# --------------------------------------------------------------------------
# Activity / audit log (admin only)
# --------------------------------------------------------------------------
@app.get("/api/activity")
@require_role("admin")
def list_activity():
    """Recent audit events: who did what, when, from where."""
    try:
        limit = int(request.args.get("limit", 200))
    except (TypeError, ValueError):
        limit = 200
    limit = max(1, min(limit, activity.MAX_EVENTS))
    return jsonify({"ok": True, "events": activity.list_events(limit=limit)})


# --------------------------------------------------------------------------
# --------------------------------------------------------------------------
# Log format snippets (Snippets page): named nginx log_format bodies that a
# mapping can select (mapping form → Log format) instead of the built-in line.
# --------------------------------------------------------------------------
_LOGFMT_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,39}$")
_LOGFMT_CONTEXTS = ("stream", "http")
_LOGFMT_ESCAPES = ("default", "json", "none")

# Ready-made bodies the UI offers as starting points (never stored as-is).
LOG_FORMAT_PRESETS = [
    {"name": "stream_default", "context": "stream", "escape": "default",
     "label": "Stream — built-in",
     "description": "The default Layer-4 line: client, time, protocol, status, bytes, session time, upstream.",
     "format": "$remote_addr [$time_local] $protocol $status \n"
               "sent=$bytes_sent rcvd=$bytes_received time=$session_time upstream=\"$upstream_addr\""},
    {"name": "stream_json", "context": "stream", "escape": "json",
     "label": "Stream — JSON",
     "description": "One JSON object per session, ready for Loki / Elasticsearch / jq.",
     "format": "{\"ts\":\"$time_iso8601\",\"client\":\"$remote_addr\",\"proto\":\"$protocol\",\n"
               "\"status\":$status,\"sni\":\"$ssl_preread_server_name\",\n"
               "\"sent\":$bytes_sent,\"rcvd\":$bytes_received,\"session_time\":$session_time,\n"
               "\"upstream\":\"$upstream_addr\",\"upstream_connect_time\":\"$upstream_connect_time\"}"},
    {"name": "http_combined", "context": "http", "escape": "default",
     "label": "HTTP — combined + timings",
     "description": "Apache combined log plus request time and the upstream that served it.",
     "format": "$remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent \n"
               "\"$http_referer\" \"$http_user_agent\" rt=$request_time upstream=$upstream_addr"},
    {"name": "http_json", "context": "http", "escape": "json",
     "label": "HTTP — JSON",
     "description": "One JSON object per request with timings, sizes and the real client IP behind proxies.",
     "format": "{\"ts\":\"$time_iso8601\",\"client\":\"$remote_addr\",\"xff\":\"$http_x_forwarded_for\",\n"
               "\"host\":\"$host\",\"method\":\"$request_method\",\"uri\":\"$request_uri\",\n"
               "\"status\":$status,\"bytes\":$body_bytes_sent,\"referer\":\"$http_referer\",\n"
               "\"ua\":\"$http_user_agent\",\"rt\":$request_time,\"upstream\":\"$upstream_addr\",\n"
               "\"upstream_rt\":\"$upstream_response_time\",\"ssl\":\"$ssl_protocol\"}"},
    {"name": "http_minimal", "context": "http", "escape": "default",
     "label": "HTTP — minimal",
     "description": "Short line for busy sites: time, client, method, path, status, bytes, request time.",
     "format": "$time_iso8601 $remote_addr $request_method $request_uri $status $body_bytes_sent $request_time"},
]

LOG_FORMAT_VARIABLES = {
    "stream": ["$remote_addr", "$remote_port", "$server_addr", "$server_port", "$protocol",
               "$status", "$bytes_sent", "$bytes_received", "$session_time", "$time_local",
               "$time_iso8601", "$upstream_addr", "$upstream_bytes_sent", "$upstream_bytes_received",
               "$upstream_connect_time", "$ssl_preread_server_name", "$ssl_server_name",
               "$ssl_protocol", "$ssl_cipher"],
    "http": ["$remote_addr", "$remote_user", "$time_local", "$time_iso8601", "$request",
             "$request_method", "$request_uri", "$host", "$status", "$body_bytes_sent",
             "$bytes_sent", "$request_time", "$request_length", "$http_referer",
             "$http_user_agent", "$http_x_forwarded_for", "$upstream_addr",
             "$upstream_status", "$upstream_response_time", "$ssl_protocol", "$ssl_cipher",
             "$server_protocol", "$scheme"],
}


def _logfmt_public(rec):
    return {**rec, "in_use": _mapping_labels(storage.logfmt_usage(rec["name"]))}


@app.get("/api/log-formats")
@require_role(*ANY_ROLE)
def log_formats_list():
    return jsonify({"ok": True,
                    "formats": [_logfmt_public(r) for r in storage.logfmt_list()],
                    "presets": LOG_FORMAT_PRESETS,
                    "variables": LOG_FORMAT_VARIABLES})


@app.post("/api/log-formats")
@require_role("admin")
def log_formats_save():
    """Create or update a snippet. Mappings already using it are re-applied so
    the new line takes effect (nginx -t protects against a broken format)."""
    form = request.form
    name = (form.get("name") or "").strip()
    context = (form.get("context") or "stream").strip().lower()
    escape = (form.get("escape") or "default").strip().lower()
    fmt = (form.get("format") or "").replace("\r\n", "\n").strip("\n")
    description = (form.get("description") or "").strip()[:200]
    if not _LOGFMT_NAME_RE.match(name):
        return _err("Name must start with a letter and use only letters, digits, _ or - (max 40).")
    if context not in _LOGFMT_CONTEXTS:
        return _err("Context must be 'stream' or 'http'.")
    if escape not in _LOGFMT_ESCAPES:
        return _err("Escape must be default, json or none.")
    if not fmt.strip():
        return _err("Format is empty.")
    if len(fmt) > 4000:
        return _err("Format is too long (max 4000 characters).")
    if "$" not in fmt:
        return _err("Format has no nginx variables ($remote_addr, $status, …) — every line would be identical.")
    existing = storage.logfmt_get(name)
    rec = {
        "name": name, "context": context, "escape": escape, "format": fmt,
        "description": description,
        "created": (existing or {}).get("created", _now()), "updated": _now(),
    }
    storage.logfmt_add(rec)
    _audit("logformat.save", target=name, detail=f"context={context} escape={escape}")

    # Re-apply every enabled mapping that uses this snippet so its access_log
    # switches to the new line now. A format nginx rejects fails that mapping's
    # nginx -t and apply_mapping rolls it back to the previous config.
    steps, failed = _reapply_mappings(storage.logfmt_usage(name))
    resp = {"ok": not failed, "format": _logfmt_public(rec), "steps": steps}
    if failed:
        resp["error"] = ("Saved, but re-applying failed for: " + "; ".join(failed)
                         + ". Those mappings were rolled back to their previous config.")
    return jsonify(resp)


@app.delete("/api/log-formats/<name>")
@require_role("admin")
def log_formats_delete(name):
    used = _mapping_labels(storage.logfmt_usage(name))
    if used:
        return _err(f"'{name}' is used by {', '.join(used)} — switch those mappings to "
                    "another log format first.", code=409)
    if not storage.logfmt_remove(name):
        return _err("No such log format snippet.", code=404)
    _audit("logformat.delete", target=name)
    return jsonify({"ok": True})


# --------------------------------------------------------------------------
# Config snippets (Snippets page): named blocks of raw nginx directives that a
# mapping pulls in with `include` from its Advanced config / custom locations.
# --------------------------------------------------------------------------
def _cfgsnip_public(rec):
    used = config_snippets.usage(rec["name"])
    return {**rec,
            "path": config_snippets.path_for(rec["name"]),
            "include": config_snippets.include_line(rec["name"]),
            "in_use": _mapping_labels(used)}


@app.get("/api/config-snippets")
@require_role(*ANY_ROLE)
def config_snippets_list():
    return jsonify({"ok": True,
                    "snippets": [_cfgsnip_public(r) for r in storage.cfgsnip_list()],
                    "presets": config_snippets.PRESETS,
                    "dir": config.SNIPPET_DIR})


@app.post("/api/config-snippets")
@require_role("admin")
def config_snippets_save():
    form = request.form
    name = (form.get("name") or "").strip()
    scope = (form.get("scope") or "any").strip().lower()
    content = (form.get("content") or "").replace("\r\n", "\n").strip("\n")
    description = (form.get("description") or "").strip()[:200]
    if not config_snippets.NAME_RE.match(name):
        return _err("Name must start with a letter and use only letters, digits, _ or - (max 40).")
    if scope not in config_snippets.SCOPES:
        return _err("Scope must be server, location or any.")
    if not content.strip():
        return _err("Snippet content is empty.")
    if len(content) > config_snippets.MAX_CONTENT:
        return _err(f"Snippet is too long (max {config_snippets.MAX_CONTENT} characters).")
    if content.count("{") != content.count("}"):
        return _err("Unbalanced braces — every { needs a matching }.")
    existing = storage.cfgsnip_get(name)
    rec = {
        "name": name, "scope": scope, "content": content, "description": description,
        "created": (existing or {}).get("created", _now()), "updated": _now(),
    }
    ok, steps = config_snippets.write_snippet(rec)
    if not ok:
        # Keep the store consistent with what is on disk: the previous version
        # (if any) is what nginx is still running with.
        failed = "; ".join(f"{st['name']}: {st.get('detail', '')}" for st in steps if not st.get("ok"))
        return _err("nginx rejected the snippet — nothing changed. " + failed, steps=steps)
    storage.cfgsnip_add(rec)
    _audit("snippet.save", target=name, detail=f"scope={scope}")
    return jsonify({"ok": True, "snippet": _cfgsnip_public(rec), "steps": steps})


@app.delete("/api/config-snippets/<name>")
@require_role("admin")
def config_snippets_delete(name):
    if not storage.cfgsnip_get(name):
        return _err("No such config snippet.", code=404)
    used = _mapping_labels(config_snippets.usage(name))
    if used:
        return _err(f"'{name}' is included by {', '.join(used)} — remove it from "
                    "those mappings first.", code=409)
    storage.cfgsnip_remove(name)
    step = config_snippets.remove_snippet_file(name)
    _audit("snippet.delete", target=name)
    return jsonify({"ok": True, "steps": [step]})


# --------------------------------------------------------------------------
# Snippets — the unified catalogue for the mapping form's picker, plus CRUD for
# the two generic kinds (rate limits, timeouts). Log formats, error pages and
# config snippets keep their own endpoints above / below.
# --------------------------------------------------------------------------
_SNIP_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,39}$")


def _mapping_labels(mappings):
    return [f"{m['domain']}:{m.get('listen_port') or config.LISTEN_PORT}" for m in mappings]


def _reapply_mappings(mappings):
    """Re-apply enabled mappings (after something they render from changed).
    Returns (steps, failed_labels)."""
    steps, failed = [], []
    for m in mappings:
        if not m.get("enabled", True):
            continue
        label = f"{m['domain']}:{m.get('listen_port') or config.LISTEN_PORT}"
        try:
            steps.extend({**st, "name": f"[{label}] {st['name']}"} for st in nm.apply_mapping(m))
        except nm.ProvisionError as exc:
            failed.append(f"{label}: {exc}")
            steps.extend({**st, "name": f"[{label}] {st['name']}"} for st in (exc.steps or []))
    return steps, failed


def _snip_public(kind, rec):
    return {**rec, "kind": kind, "ref": f"{kind}:{rec['name']}",
            "summary": snippets.describe(kind, rec),
            "in_use": _mapping_labels(storage.snip_usage(f"{kind}:{rec['name']}"))}


@app.get("/api/snippets")
@require_role(*ANY_ROLE)
def snippets_catalog():
    """Everything the mapping form's Snippets picker can offer, by kind."""
    kinds = {
        "ratelimit": [_snip_public("ratelimit", r) for r in storage.snip_list("ratelimit")],
        "timeouts": [_snip_public("timeouts", r) for r in storage.snip_list("timeouts")],
        "logrotate": [_snip_public("logrotate", r) for r in storage.snip_list("logrotate")],
        "logformat": [{"name": r["name"], "ref": f"logformat:{r['name']}", "context": r["context"],
                       "summary": r["context"] + (f", escape={r['escape']}" if r.get("escape") not in (None, "default") else "")}
                      for r in storage.logfmt_list()],
        "errorpage": [{"name": e["key"], "ref": f"errorpage:{e['key']}", "summary": ""}
                      for e in error_pages.list_custom() if error_pages.nginx_codes(e["key"])],
        "config": [{"name": r["name"], "ref": f"config:{r['name']}", "scope": r.get("scope", "any"),
                    "summary": r.get("description") or ""}
                   for r in storage.cfgsnip_list()],
    }
    return jsonify({"ok": True, "kinds": kinds,
                    "labels": {k: v["label"] for k, v in snippets.KINDS.items()}})


def _snip_kind_or_404(kind):
    if kind not in ("ratelimit", "timeouts", "logrotate"):
        return _err("Unknown snippet kind — this endpoint serves ratelimit, timeouts and logrotate.", code=404)
    return None


@app.get("/api/snippets/<kind>")
@require_role(*ANY_ROLE)
def snippets_kind_list(kind):
    bad = _snip_kind_or_404(kind)
    if bad:
        return bad
    return jsonify({"ok": True, "items": [_snip_public(kind, r) for r in storage.snip_list(kind)]})


@app.post("/api/snippets/<kind>")
@require_role("admin")
def snippets_kind_save(kind):
    bad = _snip_kind_or_404(kind)
    if bad:
        return bad
    form = request.form
    name = (form.get("name") or "").strip()
    if not _SNIP_NAME_RE.match(name):
        return _err("Name must start with a letter and use only letters, digits, _ or - (max 40).")
    rec = {"name": name, "description": (form.get("description") or "").strip()[:200]}
    try:
        if kind == "ratelimit":
            rec["limit_conn"] = clean_uint(form.get("limit_conn"), "max connections", lo=1)
            rec["proxy_download_rate"] = clean_rate(form.get("proxy_download_rate"), "download rate")
            rec["proxy_upload_rate"] = clean_rate(form.get("proxy_upload_rate"), "upload rate")
            if not any(rec[k] for k in snippets.RATE_FIELDS):
                return _err("Set at least one limit (max connections, download or upload rate).")
        elif kind == "timeouts":
            rec["proxy_timeout"] = clean_time(form.get("proxy_timeout"), "proxy_timeout")
            rec["proxy_connect_timeout"] = clean_time(form.get("proxy_connect_timeout"), "proxy_connect_timeout")
            if not any(rec[k] for k in snippets.TIMEOUT_FIELDS):
                return _err("Set at least one timeout.")
        else:   # logrotate
            rec["keep_days"] = clean_uint(form.get("keep_days"), "keep days", lo=1)
            if not rec["keep_days"] or rec["keep_days"] > 365:
                return _err("keep days must be 1-365.")
            rec["compress"] = _truthy(form.get("compress"))
            ms = (form.get("max_size") or "").strip()
            if ms and not re.match(r"^\d+[kKmMgG]?$", ms):
                return _err("max size must be a number with an optional k/M/G suffix, e.g. 100M.")
            rec["max_size"] = ms or None
    except ValidationError as exc:
        return _err(str(exc))
    existing = storage.snip_get(kind, name)
    rec["created"] = (existing or {}).get("created", _now())
    rec["updated"] = _now()
    storage.snip_add(kind, rec)
    _audit(f"snippet.{kind}.save", target=name, detail=snippets.describe(kind, rec))
    if kind == "logrotate":
        return jsonify({"ok": True, "item": _snip_public(kind, rec), "steps": []})   # picked up on the next rotation run
    steps, failed = _reapply_mappings(storage.snip_usage(f"{kind}:{name}"))
    resp = {"ok": not failed, "item": _snip_public(kind, rec), "steps": steps}
    if failed:
        resp["error"] = ("Saved, but re-applying failed for: " + "; ".join(failed)
                         + ". Those mappings were rolled back to their previous config.")
    return jsonify(resp)


@app.delete("/api/snippets/<kind>/<name>")
@require_role("admin")
def snippets_kind_delete(kind, name):
    bad = _snip_kind_or_404(kind)
    if bad:
        return bad
    if not storage.snip_get(kind, name):
        return _err("No such snippet.", code=404)
    used = _mapping_labels(storage.snip_usage(f"{kind}:{name}"))
    if used:
        return _err(f"'{name}' is used by {', '.join(used)} — pick another snippet there first.", code=409)
    storage.snip_remove(kind, name)
    _audit(f"snippet.{kind}.delete", target=name)
    return jsonify({"ok": True})


# Custom error pages (admin only) — see error_pages.py. A key is either an
# exact HTTP status code ("404") or an inclusive range ("400-499").
# --------------------------------------------------------------------------
@app.get("/api/error-pages")
@require_role(*ANY_ROLE)
def error_pages_list():
    pages = []
    for e in error_pages.list_custom():
        used = error_pages.usage(e["key"])
        pages.append({**e, "in_use": _mapping_labels(used),
                      "nginx_codes": len(error_pages.nginx_codes(e["key"]))})
    return jsonify({"ok": True, "pages": pages, "builtin": error_pages.builtin_codes(),
                    "uri": config.ERROR_PAGES_URI})


@app.post("/api/error-pages")
@require_role("admin")
def error_pages_upload():
    """Upload (or replace) a custom page for a status code/range. Accepts
    either a file upload (multipart, field 'file') or raw HTML/Jinja2 source
    in the 'html' form field — same trust level as the mapping form's raw
    "Advanced config" passthrough (admin-only, rendered as Jinja2 verbatim)."""
    key = (request.form.get("key") or "").strip()
    upload = request.files.get("file")
    html = upload.read().decode("utf-8", "replace") if (upload and upload.filename) \
        else (request.form.get("html") or "")
    if not html.strip():
        return _err("Provide a file upload or non-empty HTML.")
    try:
        saved_key = error_pages.upload_custom(key, html)
    except ValidationError as exc:
        return _err(str(exc))
    _audit("error_page.upload", target=saved_key)
    return jsonify({"ok": True, "key": saved_key})


@app.delete("/api/error-pages/<key>")
@require_role("admin")
def error_pages_delete(key):
    try:
        key = clean_error_page_key(key)
    except ValidationError as exc:
        return _err(str(exc))
    used = _mapping_labels(error_pages.usage(key))
    if used:
        return _err(f"Error page {key} is selected on {', '.join(used)} — untick it there first.", code=409)
    removed = error_pages.delete_custom(key)
    if not removed:
        return _err("No custom page for that key.", code=404)
    _audit("error_page.delete", target=key)
    return jsonify({"ok": True})


@app.get("/api/error-pages/<key>/preview")
@require_role("admin")
def error_pages_preview(key):
    """Render a custom page with example context, without triggering a
    real error — what the "Preview" link on the Error Pages page opens."""
    try:
        html = error_pages.preview_custom(key)
    except ValidationError as exc:
        return _err(str(exc))
    if html is None:
        return _err("No custom page for that key.", code=404)
    return Response(html, mimetype="text/html")


# --------------------------------------------------------------------------
# Full-system backup & restore (admin) — see backup.py
# A backup zips every data store + SSL cert/key. Treat the file as a secret.
# --------------------------------------------------------------------------
@app.get("/api/backups")
@require_role("admin")
def backups_list():
    return jsonify({"ok": True, "backups": backup.list_backups(),
                    "schedule": backup.schedule_config(),
                    "dir": backup.BACKUPS_DIR})


@app.post("/api/backups")
@require_role("admin")
def backups_create():
    """Take a full-system snapshot now and store it on the server."""
    meta = backup.create(label=request.form.get("label"))
    _audit("backup.create", target=meta["name"],
           detail=f"{meta['counts'].get('mappings', 0)} mappings")
    return jsonify({"ok": True, "backup": meta})


@app.get("/api/backups/download")
@require_role("admin")
def backups_download_stored():
    """Download a stored backup by name, or a fresh one with ?now=1."""
    if _truthy(request.args.get("now")):
        raw = backup.snapshot_bytes()
        fname = f"splitter-backup-{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d-%H%M%S')}.zip"
        _audit("backup.download", detail="fresh full backup")
        return Response(raw, mimetype="application/zip",
                        headers={"Content-Disposition": f'attachment; filename="{fname}"'})
    name = request.args.get("name") or ""
    raw = backup.path_bytes(name)
    if raw is None:
        return _err("No such backup.", code=404)
    _audit("backup.download", target=name)
    return Response(raw, mimetype="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.post("/api/backups/restore")
@require_role("admin")
def backups_restore():
    """Restore the system from a stored backup (by name) or an uploaded file."""
    upload = request.files.get("file")
    try:
        if upload and upload.filename:
            raw = upload.read()
            if len(raw) > app.config["MAX_CONTENT_LENGTH"]:
                return _err("Backup file exceeds the size limit.")
            result = backup.restore_bytes(raw)        # validates the archive
            backup.store_bytes(raw, label="imported")  # keep a copy in the list
            source = upload.filename
        else:
            name = request.form.get("name") or ""
            result = backup.restore_name(name)
            source = name
    except ValueError as exc:
        return _err(str(exc))
    r = result["restored"]
    _audit("backup.restore", target=source,
           detail=f"{len(r['data'])} data file(s), {len(r['ssl'])} cert file(s)")
    out = {"ok": True, "restored": r, "manifest": result["manifest"]}
    if cluster.enabled():
        # A backup from a single host binds that host's addresses: move the mappings to
        # "all addresses" and serve them straight away.
        out["converted"] = _clusterise_mappings()
        applied = _reapply()
        out.update({k: applied[k] for k in ("applied", "failed", "results")})
    return jsonify(out)


def _clusterise_mappings():
    """Rewrite single-host bind addresses. When two mappings end up on the same port the
    first enabled one keeps it, the others are switched off. Returns what changed."""
    changed, taken = [], {}
    for m in sorted(storage.list_mappings(), key=lambda m: not m.get("enabled", True)):
        port = int(m.get("listen_port") or config.LISTEN_PORT)
        rec = {"domain": m["domain"], "port": port}
        if m.get("bind_ip") != config.ALL_ADDRS:
            rec["from"] = m.get("bind_ip")
            m.update(bind_ip=config.ALL_ADDRS, subiface=None, subiface_kind="direct", alloc_method="static",
                     vlan_id=None, vlan_iface=None, mac=None)
        m.setdefault("expose", expose.default_kind())
        key = (port, m.get("transport") or "tcp")
        why = None
        if port in expose.RESERVED:
            why = f"port {port} is used by {expose.RESERVED[port]}"
        elif key in taken and not (m.get("waf_bound") and taken[key].get("waf_bound") and taken[key]["domain"] != m["domain"]):
            why = f"port {port} is already used by {taken[key]['domain']}"
        if m.get("enabled", True) and not why:
            try:
                expose.assign(m)
            except ValueError as exc:
                why = str(exc)
        if m.get("enabled", True):
            if why:
                m["enabled"] = False
                rec["disabled"] = why
            else:
                taken[key] = m
        storage.upsert(m)
        if len(rec) > 2:
            changed.append(rec)
    return changed


@app.delete("/api/backups/<name>")
@require_role("admin")
def backups_delete(name):
    if not backup.delete(name):
        return _err("No such backup.", code=404)
    _audit("backup.delete", target=name)
    return jsonify({"ok": True})


@app.post("/api/backups/schedule")
@require_role("admin")
def backups_schedule():
    """Configure automatic backups: enable, interval (hours), retention count."""
    form = request.form
    patch = {}
    if "enabled" in form:
        patch["backup_enabled"] = _truthy(form.get("enabled"))
    if form.get("interval_hours"):
        try:
            patch["backup_interval_hours"] = max(1, int(form["interval_hours"]))
        except (TypeError, ValueError):
            return _err("Interval must be a whole number of hours.")
    if form.get("retention"):
        try:
            patch["backup_retention"] = max(1, int(form["retention"]))
        except (TypeError, ValueError):
            return _err("Retention must be a whole number.")
    storage.settings_update(patch)
    _audit("backup.schedule", detail=", ".join(f"{k}={v}" for k, v in patch.items()) or "(none)")
    return jsonify({"ok": True, "schedule": backup.schedule_config()})


# --------------------------------------------------------------------------
# Backup — export / import the mappings store as JSON (legacy, mappings-only)
# --------------------------------------------------------------------------
@app.get("/api/backup")
@require_role("admin", "creator")
def export_backup():
    """Download the whole mappings store as a self-describing JSON file.
    Creators may export (documented role); viewers may not — the dump carries
    every mapping's full config."""
    payload = {
        "splitter_backup": True,
        "version": 1,
        "exported": _now(),
        "mappings": storage.export_all(),
    }
    body = json.dumps(payload, indent=2, sort_keys=True)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    _audit("mappings.export", detail=f"{len(payload['mappings'])} mapping(s)")
    return Response(
        body,
        mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="splitter-backup-{stamp}.json"'},
    )


@app.post("/api/import")
@require_role("admin")
def import_backup():
    """
    Restore mappings from an uploaded backup file. Accepts either the wrapped
    export format ({"mappings": {...}}) or a raw {domain: mapping} object.
    Existing mappings with the same domain are overwritten; the rest are kept.

    This restores the data store only — it does not re-provision IPs or rewrite
    Nginx configs. Use Edit -> Save/Apply on a mapping to re-apply it on the host.
    """
    upload = request.files.get("file")
    raw = upload.read() if (upload and upload.filename) else request.get_data()
    if not raw:
        return _err("No backup file provided.")
    if len(raw) > app.config["MAX_CONTENT_LENGTH"]:
        return _err("Backup file exceeds the size limit.")
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return _err("File is not valid JSON.")

    if isinstance(data, dict) and isinstance(data.get("mappings"), dict):
        data = data["mappings"]
    if not isinstance(data, dict):
        return _err("Unrecognised backup format — expected a JSON object of mappings.")

    records = {}
    for key, m in data.items():
        if not isinstance(m, dict):
            return _err(f"Invalid mapping entry: {key!r}")
        # Legacy exports were keyed by bare domain; current ones by domain:port.
        # Either way the record's own fields are authoritative.
        try:
            dom = clean_domain(m.get("domain") or key.split(":", 1)[0])
            port = clean_port(m.get("listen_port"), config.LISTEN_PORT)
        except ValidationError as exc:
            return _err(f"{key}: {exc}")
        m["domain"] = dom
        m["listen_port"] = port
        # Identity is (domain, port) — keying by domain alone collapsed a
        # domain's several ports into one and never overwrote the existing
        # record (the store is keyed domain:port, so both keys survived).
        records[f"{dom}:{port}"] = m

    if not records:
        return _err("Backup contains no mappings.")
    storage.import_merge(records)
    _audit("mappings.import", detail=f"{len(records)} mapping(s) merged")
    return jsonify({"ok": True, "imported": len(records)})


@app.post("/api/reapply")
@require_role("admin")
def reapply_all():
    """
    Re-provision every stored mapping onto the host: re-create IPs / sub-interfaces,
    rewrite the Nginx stream configs and reload. Used after an import or a redeploy
    to make Nginx actually serve the restored mappings. Best-effort per mapping —
    one failure does not stop the rest.
    """
    if cluster.enabled():
        _clusterise_mappings()
    return jsonify(_reapply())


def _reapply():
    # Re-create managed sub-interfaces first so mappings that bind them find
    # their IP already on the host (handy after a reboot).
    sub_results = []
    for sub in [] if cluster.enabled() else storage.subiface_list():
        steps = []
        try:
            ok = nm.provision_ip(sub, steps)
            if ok:
                storage.subiface_add(sub)       # persist any DHCP-filled IP
            sub_results.append({"name": sub["name"], "ok": bool(ok), "steps": steps})
        except Exception as exc:
            sub_results.append({"name": sub["name"], "ok": False,
                                "error": str(exc), "steps": steps})

    results = []
    ok_count = 0
    for mapping in storage.list_mappings():
        # Disabled mappings stay offline — ensure no stale config is left behind.
        if not mapping.get("enabled", True):
            port = mapping.get("listen_port") or config.LISTEN_PORT
            nm.remove_conf(mapping["domain"], port)
            nm.remove_http_conf(mapping["domain"], port)   # a disabled WAF-bound app, too
            results.append({"domain": mapping["domain"], "ok": True,
                            "skipped": "disabled", "steps": []})
            continue
        try:
            steps = nm.apply_mapping(mapping)   # uses cert files already on disk
            storage.upsert(mapping)             # persist any fields apply filled in
            results.append({"domain": mapping["domain"], "ok": True, "steps": steps})
            ok_count += 1
        except nm.ProvisionError as exc:
            results.append({"domain": mapping["domain"], "ok": False,
                            "error": str(exc), "steps": exc.steps})
        except Exception as exc:  # never let one bad record 500 the whole run
            results.append({"domain": mapping["domain"], "ok": False,
                            "error": str(exc), "steps": []})
    failed = sum(1 for r in results if not r["ok"])
    _audit("mappings.reapply", detail=f"{ok_count} applied, {failed} failed")
    return {"ok": True, "applied": ok_count,
            "failed": failed, "results": results,
            "subinterfaces": sub_results}


# --------------------------------------------------------------------------
# Preview the generated conf without applying
# --------------------------------------------------------------------------
@app.post("/api/preview")
def preview_conf():
    form = request.form
    try:
        domain = clean_domain(form.get("domain"))
        lb = _parse_lb(form)
        rate = _parse_rate(form)
    except ValidationError as exc:
        return _err(str(exc))
    bind_ip = (form.get("bind_ip") or "").strip() or None
    if config.ALL_ADDRS in ((form.get("interface") or "").strip(), (form.get("subiface") or "").strip()):
        bind_ip = config.ALL_ADDRS
    try:
        listen_port = clean_port(form.get("listen_port"), config.LISTEN_PORT)
    except ValidationError as exc:
        return _err(str(exc))
    ssl_mode = (form.get("ssl_mode") or "none").lower()
    has_cert = ssl_mode in ("upload", "selfsigned", "existing")
    cert_domain = domain
    if ssl_mode == "existing":
        try:
            cert_domain = clean_domain(form.get("ssl_existing"))
        except ValidationError:
            cert_domain, has_cert = domain, False
    try:
        snippet_refs = snippets.validate_refs(form.getlist("snippets"))
    except ValidationError as exc:
        return _err(str(exc))
    mapping = {
        "domain": domain, "bind_ip": bind_ip, "has_cert": has_cert,
        "listen_port": listen_port,
        "transport": (form.get("transport") or "tcp").strip().lower(),
        "cert_domain": cert_domain, "proxy_ssl": _truthy(form.get("proxy_ssl")),
        "sni_guard": _truthy(form.get("sni_guard")),
        "access_list": (form.get("access_list") or "").strip(),
        "log_format": (form.get("log_format") or "").strip(),
        "snippets": snippet_refs,
        "upstream_name": nm.upstream_name(domain, listen_port),
    }
    mapping.update(lb)
    mapping.update(rate)
    if _truthy(form.get("l7")):
        # Reverse Proxy / WAF form: render the L7 server block (custom
        # locations with their path/method routing, error pages, …).
        try:
            mapping.update(_parse_http_opts(form))
        except ValidationError as exc:
            return _err(str(exc))
        mapping["waf_bound"] = True
        conf = nm.render_http_conf(mapping)
        return jsonify({"ok": True, "conf": conf, "path": nm.http_conf_path_for(domain, listen_port)})
    conf = nm.render_conf(mapping)
    return jsonify({"ok": True, "conf": conf, "path": nm.conf_path_for(domain, listen_port)})


# ==========================================================================
# Network diagnostic tools
# ==========================================================================
import socket as _socket
import ssl as _ssl
import subprocess as _subprocess
import tempfile as _tempfile
import time as _time


def _valid_host(h: str) -> bool:
    return bool(h) and len(h) < 256 and bool(re.match(r'^[a-zA-Z0-9.\-_]+$', h))


def _form_int(name, default, lo, hi):
    """Clamped integer form field. A non-numeric value raises ValidationError
    (=> 400) instead of the bare ValueError that used to 500 the request."""
    raw = (request.form.get(name) or "").strip()
    if not raw:
        return default
    try:
        n = int(raw)
    except ValueError:
        raise ValidationError(f"{name} must be a whole number, got {raw!r}")
    return max(lo, min(n, hi))


def _run_cmd(cmd: list, timeout: int = 30) -> dict:
    try:
        r = _subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = (r.stdout or "") + (r.stderr or "")
        return {"ok": True, "output": out.strip() or "(no output)"}
    except _subprocess.TimeoutExpired:
        return {"ok": False, "output": f"Timed out after {timeout}s."}
    except FileNotFoundError:
        return {"ok": False, "output": f"Command not found: {cmd[0]}"}
    except Exception as exc:
        return {"ok": False, "output": str(exc)}


@app.post("/api/tools/ping")
@require_role("admin", "creator")
def tools_ping():
    host  = (request.form.get("host") or "").strip()
    try:
        count = _form_int("count", 4, 1, 20)
    except ValidationError as exc:
        return _err(str(exc))
    if not _valid_host(host):
        return _err("Invalid host")
    if config.SIMULATE:
        lines = [f"PING {host}: 56 data bytes"]
        for i in range(count):
            lines.append(f"64 bytes from {host}: icmp_seq={i} ttl=64 time={1.1 + i * 0.3:.1f} ms")
        lines += ["", f"--- {host} ping statistics ---",
                  f"{count} packets transmitted, {count} received, 0% packet loss, time {count * 1000}ms"]
        return jsonify({"ok": True, "output": "\n".join(lines)})
    result = _run_cmd(["ping", "-c", str(count), "-W", "3", host], timeout=count * 5 + 5)
    return jsonify(result)


@app.post("/api/tools/port")
@require_role("admin", "creator")
def tools_port():
    host = (request.form.get("host") or "").strip()
    port_s = (request.form.get("port") or "").strip()
    try:
        tout = _form_int("timeout", 5, 1, 30)
    except ValidationError as exc:
        return _err(str(exc))
    if not _valid_host(host):
        return _err("Invalid host")
    try:
        port = int(port_s)
        if not (1 <= port <= 65535):
            raise ValueError
    except (ValueError, TypeError):
        return _err("Invalid port (1–65535)")
    if config.SIMULATE:
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        return jsonify({"ok": True, "output": f"[{ts}] Connecting to {host}:{port} ...\nPort {port} is OPEN  (simulated, 2 ms)"})
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    t0 = _time.time()
    try:
        with _socket.create_connection((host, port), timeout=tout):
            ms = (_time.time() - t0) * 1000
            return jsonify({"ok": True,  "output": f"[{ts}] {host}:{port}\nPort {port} is OPEN  ({ms:.0f} ms)"})
    except _socket.timeout:
        return jsonify({"ok": True,  "output": f"[{ts}] {host}:{port}\nPort {port} is CLOSED or filtered  (timeout after {tout}s)"})
    except ConnectionRefusedError:
        return jsonify({"ok": True,  "output": f"[{ts}] {host}:{port}\nPort {port} is CLOSED  (connection refused)"})
    except Exception as exc:
        return jsonify({"ok": False, "output": str(exc)})


# Port scanner (nmap). Targets accept whatever nmap does — a host, an IP, a
# CIDR block (192.168.1.0/24) or an octet range (192.168.1.1-50). Ports are a
# preset ("top100"/"top1000"/"all") or a custom nmap spec ("22,80,8000-8100").
_PORTSCAN_TARGET_RE = re.compile(r'^[a-zA-Z0-9.\-_/]+$')
_PORTSCAN_PORTS_RE  = re.compile(r'^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$')
_PORTSCAN_TYPES = {
    "connect": ["-sT"],   # full TCP handshake — works unprivileged
    "syn":     ["-sS"],   # half-open — needs root / NET_RAW
    "udp":     ["-sU"],   # slow; needs root
    "ping":    ["-sn"],   # host discovery only, no port scan
}


def _portscan_ports_arg(ports: str):
    """Translate the form's ports field into nmap args. Returns (args, error)."""
    ports = (ports or "top100").strip().lower()
    if ports == "top100":
        return ["--top-ports", "100"], None
    if ports == "top1000":
        return ["--top-ports", "1000"], None
    if ports == "all":
        return ["-p-"], None
    ports = ports.replace(" ", "")
    if not _PORTSCAN_PORTS_RE.match(ports):
        return None, "Ports must be a comma list of numbers / ranges, e.g. 22,80,443,8000-8100"
    for part in ports.split(","):
        for n in part.split("-"):
            if not (1 <= int(n) <= 65535):
                return None, "Ports must be within 1–65535"
    return ["-p", ports], None


def _expand_port_spec(spec: str, cap: int = 4096):
    """The custom / preset port field as a sorted int list (for the fallback
    scanner). Capped so a '-p-' style request can't spawn 65k connects."""
    top100 = [7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111,
              113, 119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465,
              513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995,
              1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900,
              2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899,
              5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800,
              5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443,
              8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156,
              49157]
    spec = (spec or "top100").strip().lower().replace(" ", "")
    if spec in ("top100", "top1000"):
        return top100
    if spec == "all":
        return list(range(1, cap + 1))
    out = set()
    for part in spec.split(","):
        if "-" in part:
            a, b = part.split("-", 1)
            out.update(range(int(a), int(b) + 1))
        else:
            out.add(int(part))
    return sorted(out)[:cap]


def _fallback_tcp_scan(host: str, ports, timeout: float = 1.0) -> dict:
    """nmap-less TCP connect scan of one host (threaded). Only reports open
    ports, like nmap's default view."""
    import concurrent.futures as _cf
    try:
        addr = _socket.gethostbyname(host)
    except Exception as exc:
        return {"ok": False, "output": f"Cannot resolve {host}: {exc}"}
    t0 = _time.time()

    def probe(port):
        try:
            with _socket.create_connection((addr, port), timeout=timeout):
                return port
        except Exception:
            return None

    with _cf.ThreadPoolExecutor(max_workers=64) as ex:
        open_ports = sorted(p for p in ex.map(probe, ports) if p)
    lines = [f"nmap not installed — built-in TCP connect scan of {host} ({addr})",
             f"Scanned {len(ports)} ports in {_time.time() - t0:.1f}s", ""]
    if open_ports:
        lines.append("PORT       STATE")
        for p in open_ports:
            try:
                svc = _socket.getservbyport(p, "tcp")
            except Exception:
                svc = "unknown"
            lines.append(f"{p}/tcp".ljust(11) + "open   " + svc)
    else:
        lines.append("No open TCP ports found in the scanned set.")
    lines += ["", "Install nmap for SYN/UDP scans, service detection and CIDR targets."]
    return {"ok": True, "output": "\n".join(lines)}


@app.post("/api/tools/portscan")
@require_role("admin", "creator")
def tools_portscan():
    target   = (request.form.get("target") or "").strip()
    ports    = (request.form.get("ports") or "top100").strip()
    stype    = (request.form.get("scan_type") or "connect").strip().lower()
    version  = (request.form.get("version") or "") in ("1", "true", "on")
    no_ping  = (request.form.get("no_ping") or "") in ("1", "true", "on")
    try:
        timing = _form_int("timing", 4, 0, 5)
    except ValidationError as exc:
        return _err(str(exc))
    if not target or len(target) > 256 or not _PORTSCAN_TARGET_RE.match(target):
        return _err("Invalid target — use a host, IP, CIDR (10.0.0.0/24) or range (10.0.0.1-50)")
    if "/" in target:
        try:
            ipaddress.ip_network(target, strict=False)
        except ValueError:
            return _err("Invalid CIDR target")
    if stype not in _PORTSCAN_TYPES:
        return _err("Invalid scan type")
    port_args, perr = _portscan_ports_arg(ports)
    if perr:
        return _err(perr)

    cmd = ["nmap", *_PORTSCAN_TYPES[stype], f"-T{timing}", "-n"]
    if stype != "ping":
        cmd += port_args
        if version:
            cmd.append("-sV")
    if no_ping and stype != "ping":
        cmd.append("-Pn")
    cmd += ["--host-timeout", "240s", target]

    if config.SIMULATE:
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M %Z").strip()
        lines = [f"# {' '.join(cmd)}",
                 f"Starting Nmap 7.93 (simulated) at {ts}",
                 f"Nmap scan report for {target}",
                 "Host is up (0.0012s latency)."]
        if stype != "ping":
            lines += ["Not shown: 97 closed tcp ports (conn-refused)",
                      "PORT     STATE SERVICE" + ("  VERSION" if version else ""),
                      "22/tcp   open  ssh" + ("      OpenSSH 9.2p1 Debian" if version else ""),
                      "80/tcp   open  http" + ("     nginx 1.22.1" if version else ""),
                      "443/tcp  open  https" + ("    nginx 1.22.1" if version else "")]
        lines += ["", "Nmap done: 1 IP address (1 host up) scanned in 1.42 seconds"]
        return jsonify({"ok": True, "output": "\n".join(lines)})

    result = _run_cmd(cmd, timeout=300)
    if not result["ok"] and result["output"].startswith("Command not found"):
        if stype != "connect" or "/" in target or re.search(r"\d-\d", target):
            return jsonify({"ok": False, "output": (
                "nmap is not installed on this host. Without it only a plain TCP "
                "connect scan of a single host is available — install nmap "
                "(apt install nmap) for SYN/UDP scans, CIDR targets and service detection.")})
        result = _fallback_tcp_scan(target, _expand_port_spec(ports))
    if result["ok"]:
        result["output"] = f"# {' '.join(cmd)}\n" + result["output"]
    return jsonify(result)


@app.post("/api/tools/dns")
@require_role("admin", "creator")
def tools_dns():
    host   = (request.form.get("host") or "").strip()
    rtype  = (request.form.get("type") or "A").strip().upper()
    server = (request.form.get("server") or "").strip()
    if not _valid_host(host):
        return _err("Invalid host")
    if rtype not in {"A", "AAAA", "MX", "NS", "TXT", "CNAME", "PTR", "SOA"}:
        rtype = "A"
    if config.SIMULATE:
        return jsonify({"ok": True, "output": (
            f"; <<>> DiG (simulated) <<>> {rtype} {host}\n"
            f";; QUESTION SECTION:\n;{host}.\t\tIN\t{rtype}\n\n"
            f";; ANSWER SECTION:\n{host}.\t300\tIN\t{rtype}\t93.184.216.34\n\n"
            f";; Query time: 12 msec\n;; SERVER: 8.8.8.8#53"
        )})
    cmd = ["dig", "+nocomments", "+nocmd"]
    if server and _valid_host(server):
        cmd.append(f"@{server}")
    cmd += [rtype, host]
    result = _run_cmd(cmd, timeout=15)
    if not result["ok"]:
        cmd2 = ["nslookup", f"-type={rtype}", host]
        if server and _valid_host(server):
            cmd2.append(server)
        result = _run_cmd(cmd2, timeout=15)
    return jsonify(result)


@app.post("/api/tools/traceroute")
@require_role("admin", "creator")
def tools_traceroute():
    host    = (request.form.get("host") or "").strip()
    try:
        maxhops = _form_int("maxhops", 30, 1, 64)
    except ValidationError as exc:
        return _err(str(exc))
    if not _valid_host(host):
        return _err("Invalid host")
    if config.SIMULATE:
        lines = [f"traceroute to {host} ({host}), {maxhops} hops max, 60 byte packets"]
        for i in range(1, 6):
            lines.append(f" {i:2}  gw-{i}.isp.net (10.0.{i}.1)  {i * 2.5:.1f} ms  {i * 2.4:.1f} ms  {i * 2.6:.1f} ms")
        lines.append(f"  6  {host}  22.1 ms  21.9 ms  22.3 ms")
        return jsonify({"ok": True, "output": "\n".join(lines)})
    result = _run_cmd(["traceroute", "-m", str(maxhops), "-n", host], timeout=120)
    if not result["ok"]:
        result = _run_cmd(["tracert", "-h", str(maxhops), host], timeout=120)
    return jsonify(result)


@app.post("/api/tools/tcpdump")
@require_role("admin")
def tools_tcpdump():
    iface = (request.form.get("interface") or "any").strip()
    try:
        count = _form_int("count", 50, 1, 500)
    except ValidationError as exc:
        return _err(str(exc))
    filt  = (request.form.get("filter") or "").strip()
    if not re.match(r'^[a-zA-Z0-9.\-_:]+$', iface):
        return _err("Invalid interface name")
    if filt and not re.match(r'^[a-zA-Z0-9 .:\-_/()\[\]!&|]+$', filt):
        return _err("Invalid filter expression")
    if config.SIMULATE:
        import random
        lines = [
            f"tcpdump: verbose output suppressed, use -v for full decode",
            f"listening on {iface}, link-type EN10MB (Ethernet), capture size 262144 bytes",
        ]
        for _ in range(min(count, 12)):
            s = f"10.0.0.{random.randint(1,254)}.{random.randint(1024,65000)}"
            d = f"10.0.0.{random.randint(1,254)}.{random.randint(80,443)}"
            lines.append(f"{_time.strftime('%H:%M:%S')}.{random.randint(100000,999999)} IP {s} > {d}: Flags [S], seq {random.randint(1000000,9999999)}, win 65535, length 0")
        lines.append(f"\n{min(count, 12)} packets captured")
        return jsonify({"ok": True, "output": "\n".join(lines)})
    cmd = ["tcpdump", "-i", iface, "-c", str(count), "-l", "-n", "--immediate-mode"]
    if filt:
        cmd.append(filt)
    return jsonify(_run_cmd(cmd, timeout=60))


@app.post("/api/tools/whois")
@require_role("admin", "creator")
def tools_whois():
    query = (request.form.get("query") or "").strip()
    if not _valid_host(query):
        return _err("Invalid domain or IP")
    if config.SIMULATE:
        return jsonify({"ok": True, "output": (
            f"% WHOIS lookup for {query} (simulated)\n\n"
            f"Domain Name: {query.upper()}\n"
            f"Registrar: Example Registrar, Inc.\n"
            f"Registered On: 2020-01-15\n"
            f"Expires On:    2030-01-15\n"
            f"Name Server: ns1.example.com\n"
            f"Name Server: ns2.example.com\n"
            f"Status: clientTransferProhibited\n"
        )})
    result = _run_cmd(["whois", query], timeout=30)
    if not result["ok"]:
        try:
            with _socket.create_connection(("whois.iana.org", 43), timeout=10) as s:
                s.sendall((query + "\r\n").encode())
                data, chunk = b"", b"x"
                while chunk:
                    chunk = s.recv(4096)
                    data += chunk
            result = {"ok": True, "output": data.decode(errors="replace").strip()}
        except Exception as exc:
            result = {"ok": False, "output": str(exc)}
    return jsonify(result)


@app.post("/api/tools/routes")
@require_role("admin", "creator")
def tools_routes():
    if config.SIMULATE:
        return jsonify({"ok": True, "output": (
            "Routing tables\n\n"
            "Internet:\n"
            "Destination        Gateway            Flags        Netif Expire\n"
            "default            10.0.0.1           UGScg          en0\n"
            "10.0.0/24          link#4             UCS            en0\n"
            "10.0.0.1           aa:bb:cc:dd:ee:ff  UHLWIir        en0\n"
            "127.0.0.1          127.0.0.1          UH             lo0\n"
        )})
    result = _run_cmd(["netstat", "-nr"], timeout=15)
    if not result["ok"]:
        result = _run_cmd(["ip", "route"], timeout=15)
    return jsonify(result)


def _parse_cert_pem(pem_text):
    """Subject/issuer/validity/serial/fingerprint/SAN out of a PEM cert, via
    openssl (already a hard dependency — see nginx_manager.generate_self_signed)."""
    fd, path = _tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(pem_text)

        def _run(*args):
            try:
                r = _subprocess.run(["openssl", "x509", "-in", path, "-noout", *args],
                                    capture_output=True, text=True, timeout=10)
                return (r.stdout or "").strip()
            except Exception:
                return ""

        dates = _run("-dates")
        not_before = not_after = None
        for line in dates.splitlines():
            if line.startswith("notBefore="):
                not_before = line.split("=", 1)[1].strip()
            elif line.startswith("notAfter="):
                not_after = line.split("=", 1)[1].strip()

        san = _run("-ext", "subjectAltName")
        san = san.replace("X509v3 Subject Alternative Name:", "").strip()

        return {
            "subject": _run("-subject").removeprefix("subject=").strip(),
            "issuer": _run("-issuer").removeprefix("issuer=").strip(),
            "not_before": not_before,
            "not_after": not_after,
            "serial": _run("-serial").removeprefix("serial=").strip(),
            "fingerprint_sha256": _run("-fingerprint", "-sha256")
                .removeprefix("SHA256 Fingerprint=").strip(),
            "san": san,
        }
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _days_until(openssl_date):
    """'MMM DD HH:MM:SS YYYY GMT' -> days remaining (negative once expired), or
    None if unparseable."""
    if not openssl_date:
        return None
    try:
        dt = datetime.datetime.strptime(openssl_date, "%b %d %H:%M:%S %Y %Z")
        dt = dt.replace(tzinfo=datetime.timezone.utc)
        return (dt - datetime.datetime.now(datetime.timezone.utc)).days
    except ValueError:
        return None


def _format_cert_report(info):
    lines = [
        f"Subject:            {info.get('subject') or '(unknown)'}",
        f"Issuer:             {info.get('issuer') or '(unknown)'}",
    ]
    days = _days_until(info.get("not_after"))
    expiry_note = ""
    if days is not None:
        expiry_note = f"   ({days} day(s) left)" if days >= 0 else f"   (EXPIRED {-days} day(s) ago)"
    lines.append(f"Valid from:         {info.get('not_before') or '(unknown)'}")
    lines.append(f"Valid until:        {info.get('not_after') or '(unknown)'}{expiry_note}")
    if info.get("serial"):
        lines.append(f"Serial:             {info['serial']}")
    if info.get("fingerprint_sha256"):
        lines.append(f"SHA-256 fingerprint: {info['fingerprint_sha256']}")
    if info.get("san"):
        lines.append(f"Subject Alt Names:  {info['san']}")
    return lines


@app.post("/api/tools/sslcheck")
@require_role("admin", "creator")
def tools_sslcheck():
    """Check a certificate either live (connect out over TLS and inspect what
    the server actually presents — the same way a browser would) or from one
    already managed on the SSL page (read straight off disk, no network)."""
    mode = (request.form.get("mode") or "external").strip().lower()

    if mode == "own":
        name = (request.form.get("cert_name") or "").strip()
        rec = storage.cert_get(name)
        if not rec:
            return _err("No such managed certificate.")
        if config.SIMULATE:
            return jsonify({"ok": True, "output": (
                f"SSL Checker — managed certificate {name!r} (simulated)\n\n"
                f"Source:             {rec.get('source', '?')}\n"
                f"Subject:            CN={name}\n"
                f"Issuer:             CN={name} (self-signed)\n"
                f"Valid from:         Jan  1 00:00:00 2026 GMT\n"
                f"Valid until:        Jan  1 00:00:00 2028 GMT   (~700 day(s) left)\n"
            )})
        cert_path = os.path.join(config.SSL_DIR, f"{name}.crt")
        if not os.path.exists(cert_path):
            return _err(f"Certificate file not found on disk: {cert_path}")
        with open(cert_path, "r", encoding="utf-8", errors="replace") as fh:
            pem = fh.read()
        info = _parse_cert_pem(pem)
        lines = [f"SSL Checker — managed certificate: {name}",
                 f"Source:             {rec.get('source', '?')}", ""]
        lines += _format_cert_report(info)
        return jsonify({"ok": True, "output": "\n".join(lines)})

    # --- external website mode: connect out and inspect the live cert -------
    host = (request.form.get("host") or "").strip()
    try:
        port = clean_port(request.form.get("port"), 443, field="Port")
    except ValidationError as exc:
        return _err(str(exc))
    if not _valid_host(host):
        return _err("Invalid host")

    if config.SIMULATE:
        return jsonify({"ok": True, "output": (
            f"SSL Checker — {host}:{port} (simulated)\n\n"
            f"Connection:         OK — TLSv1.3, TLS_AES_256_GCM_SHA384\n"
            f"Trust:              Trusted (verified against system CA store, hostname matches)\n\n"
            f"Subject:            CN={host}\n"
            f"Issuer:             C=US, O=Let's Encrypt, CN=R3\n"
            f"Valid from:         Jan  1 00:00:00 2026 GMT\n"
            f"Valid until:        Apr  1 00:00:00 2026 GMT   (46 day(s) left)\n"
            f"Subject Alt Names:  DNS:{host}\n"
        )})

    timeout = 8
    try:
        raw = _socket.create_connection((host, port), timeout=timeout)
    except Exception as exc:
        return jsonify({"ok": False, "output": f"Could not connect to {host}:{port} — {exc}"})

    # Try a fully-verified handshake first (real CA chain + hostname check —
    # exactly what a browser does). Only on failure do we fall back to an
    # unverified one, purely so we can still show what the server presented
    # and explain *why* it isn't trusted (self-signed, expired, wrong host…).
    trusted, verify_error = True, None
    ssock = None
    try:
        try:
            ctx = _ssl.create_default_context()
            ssock = ctx.wrap_socket(raw, server_hostname=host)
        except _ssl.SSLCertVerificationError as exc:
            trusted, verify_error = False, str(exc)
            try:
                raw.close()
            except OSError:
                pass
            raw = _socket.create_connection((host, port), timeout=timeout)
            ctx2 = _ssl.create_default_context()
            ctx2.check_hostname = False
            ctx2.verify_mode = _ssl.CERT_NONE
            ssock = ctx2.wrap_socket(raw, server_hostname=host)
        protocol = ssock.version()
        cipher_info = ssock.cipher()
        cipher = cipher_info[0] if cipher_info else "(unknown)"
        cert_bin = ssock.getpeercert(binary_form=True)
    except Exception as exc:
        return jsonify({"ok": False, "output": f"TLS handshake with {host}:{port} failed — {exc}"})
    finally:
        try:
            (ssock or raw).close()
        except OSError:
            pass

    if not cert_bin:
        return jsonify({"ok": False, "output": f"{host}:{port} completed a TLS handshake but presented no certificate."})

    pem = _ssl.DER_cert_to_PEM_cert(cert_bin)
    info = _parse_cert_pem(pem)

    lines = [f"SSL Checker — {host}:{port}", "",
             f"Connection:         OK — {protocol}, {cipher}"]
    lines.append("Trust:              Trusted (verified against system CA store, hostname matches)"
                 if trusted else f"Trust:              NOT trusted — {verify_error}")
    lines.append("")
    lines += _format_cert_report(info)
    return jsonify({"ok": True, "output": "\n".join(lines)})


if __name__ == "__main__":
    os.makedirs(config.DATA_DIR, exist_ok=True)
    if ingress.INGRESS_ONLY:
        # Stateless data-plane replica: only the ingress sync loop runs (no backups,
        # access-list fetches, failover, Let's Encrypt, firewall, Docker reconcile…).
        ingress.start_scheduler()
        print(f" * Splitter INGRESS-ONLY replica — config: {ingress.CONFIG_FILE}")
        app.run(host=config.HOST, port=config.PORT, debug=False)
        raise SystemExit(0)
    cluster.start(app)         # leader election + state replication (cluster mode only)
    expose.start_scheduler()   # NodePort / LoadBalancer / published ports for mappings (cluster mode only)
    backup.start_scheduler()   # automatic backups when enabled in settings
    if cluster.is_leader():        # followers get these with the shared state
        access.ensure_builtin()    # built-in tas-ix ("tasx") access list
        access.sync_all()          # materialise acl.d snippets (self-healing on boot)
    access.start_scheduler()   # background re-fetch of auto-refreshing lists
    failover.start_scheduler() # active-passive priority failover orchestration
    logrotate.start_scheduler() # per-mapping nginx log rotation (hourly check, daily rotate)
    docker_reconcile.start_scheduler()  # keep docker-backed backends' IPs current (poll)
    docker_events.start_watcher()       # + react instantly to Docker events (Traefik-style)
    ingress.start_scheduler()           # Swarm / Kubernetes ingress discovery + :80 routing
    if not cluster.enabled():
        firewall.sync_all()    # re-apply per-interface iptables rules (self-healing on boot)
    le.start_scheduler()       # auto-renew Let's Encrypt certs nearing expiry
    mode = "SIMULATION (no system commands executed)" if config.SIMULATE else "LIVE"
    print(f" * Splitter starting in {mode} mode")
    print(f" * stream.d : {config.STREAM_CONF_DIR}")
    print(f" * ssl dir  : {config.SSL_DIR}")
    print(f" * default NIC: {config.NIC}/{config.BIND_PREFIX}")
    app.run(host=config.HOST, port=config.PORT, debug=False)
