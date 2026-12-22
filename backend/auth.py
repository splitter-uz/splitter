"""
User accounts & authentication for Splitter.

Portainer-style bootstrap: on first run there are no users, so the UI shows a
one-time "create the initial admin" screen. After that, login is required.

Users are stored as JSON next to the mappings (in config.DATA_DIR) so they
survive a redeploy. Passwords are stored only as salted Werkzeug hashes.

Roles:
    admin   — full control, including managing users and destructive/bulk
              actions (delete mapping, import, re-apply all).
    creator — may add and edit mappings and export; may NOT delete mappings,
              import, re-apply, or manage users.
    viewer  — read-only: sees the dashboard (mappings, health, monitoring,
              certs, forward proxies, docker) but can change nothing except
              their own password. No tools, no export.
"""
import calendar
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import threading
import time

from werkzeug.security import check_password_hash, generate_password_hash

import config

ROLES = ("admin", "creator", "viewer")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
MIN_PASSWORD_LEN = 8
# pbkdf2 is available everywhere; Werkzeug's newer scrypt default needs an
# OpenSSL build that some Python installs lack.
_HASH_METHOD = "pbkdf2:sha256"

_lock = threading.RLock()
USERS_FILE = os.path.join(config.DATA_DIR, "users.json")


class AuthError(Exception):
    """Raised for invalid user-management input (bad username/role/password)."""


def _read():
    try:
        with open(USERS_FILE, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _write(data):
    os.makedirs(config.DATA_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=config.DATA_DIR, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
        os.replace(tmp, USERS_FILE)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def _public(username, rec):
    return {"username": username, "role": rec["role"]}


def any_users():
    """True once at least one account exists (i.e. setup is done)."""
    with _lock:
        return bool(_read())


def list_users():
    with _lock:
        return [_public(u, r) for u, r in sorted(_read().items())]


def get_user(username):
    with _lock:
        rec = _read().get(username)
        return _public(username, rec) if rec else None


def _validate(username, password, role):
    if not _USERNAME_RE.match(username or ""):
        raise AuthError("Username must be 3–32 characters: letters, digits, _ . -")
    if role not in ROLES:
        raise AuthError("Role must be 'admin', 'creator' or 'viewer'.")
    if not password or len(password) < MIN_PASSWORD_LEN:
        raise AuthError(f"Password must be at least {MIN_PASSWORD_LEN} characters.")


def create_user(username, password, role):
    username = (username or "").strip()
    _validate(username, password, role)
    with _lock:
        data = _read()
        if username in data:
            raise AuthError(f"User {username!r} already exists.")
        data[username] = {"role": role, "password": generate_password_hash(password, method=_HASH_METHOD)}
        _write(data)
    return _public(username, data[username])


def verify(username, password):
    """Return the public user dict on a correct username+password, else None."""
    with _lock:
        rec = _read().get((username or "").strip())
    if rec and check_password_hash(rec["password"], password or ""):
        return _public(username.strip(), rec)
    return None


def set_password(username, password):
    if not password or len(password) < MIN_PASSWORD_LEN:
        raise AuthError(f"Password must be at least {MIN_PASSWORD_LEN} characters.")
    with _lock:
        data = _read()
        if username not in data:
            return False
        data[username]["password"] = generate_password_hash(password, method=_HASH_METHOD)
        _write(data)
        return True


def set_role(username, role):
    if role not in ROLES:
        raise AuthError("Role must be 'admin', 'creator' or 'viewer'.")
    with _lock:
        data = _read()
        if username not in data:
            return False
        # Don't allow demoting the only remaining admin — it would lock
        # everyone out of user management.
        if data[username]["role"] == "admin" and role != "admin":
            admins = [u for u, r in data.items() if r["role"] == "admin"]
            if len(admins) <= 1:
                raise AuthError("Cannot demote the last admin account.")
        data[username]["role"] = role
        _write(data)
        return True


def delete_user(username):
    with _lock:
        data = _read()
        if username not in data:
            return False
        if data[username]["role"] == "admin":
            admins = [u for u, r in data.items() if r["role"] == "admin"]
            if len(admins) <= 1:
                raise AuthError("Cannot delete the last admin account.")
        del data[username]
        _write(data)
    # A removed account must not keep working through its API keys.
    revoke_keys_for(username)
    return True


# --------------------------------------------------------------------------
# API keys
#
# A key authenticates as its owner (same role, evaluated on every request) via
# the `X-API-Key` header or `Authorization: Bearer <key>`. Only a SHA-256 of
# the key is stored — the plaintext is shown once at creation. Keys are long
# random tokens, so a plain hash is enough (no need for a slow KDF).
# --------------------------------------------------------------------------
KEY_PREFIX = "spl_"
_KEYS_FILE = os.path.join(config.DATA_DIR, "api_keys.json")
_NAME_RE = re.compile(r"^[A-Za-z0-9 _.\-]{1,40}$")
_LAST_USED_GRANULARITY = 60   # seconds; avoids a disk write on every request


def _read_keys():
    try:
        with open(_KEYS_FILE, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _write_keys(data):
    os.makedirs(config.DATA_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=config.DATA_DIR, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
        os.chmod(tmp, 0o600)
        os.replace(tmp, _KEYS_FILE)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def _hash_key(key):
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _public_key(kid, rec):
    return {"id": kid, "name": rec["name"], "owner": rec["owner"], "prefix": rec["prefix"],
            "created": rec["created"], "last_used": rec.get("last_used")}


def _stamp(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def create_api_key(owner, name):
    """Create a key for `owner`. Returns (public_record, plaintext_key)."""
    name = (name or "").strip()
    if not _NAME_RE.match(name):
        raise AuthError("Key name must be 1–40 characters: letters, digits, spaces, _ . -")
    with _lock:
        if owner not in _read():
            raise AuthError("No such user.")
        keys = _read_keys()
        if len(keys) >= 100:
            raise AuthError("Too many API keys; revoke some first.")
        key = KEY_PREFIX + secrets.token_urlsafe(32)
        kid = secrets.token_hex(4)
        rec = {"name": name, "owner": owner, "hash": _hash_key(key),
               "prefix": key[:len(KEY_PREFIX) + 4], "created": _stamp(time.time())}
        keys[kid] = rec
        _write_keys(keys)
    return _public_key(kid, rec), key


def list_api_keys():
    with _lock:
        return [_public_key(k, r) for k, r in sorted(_read_keys().items(), key=lambda kv: kv[1]["created"])]


def revoke_api_key(kid):
    with _lock:
        keys = _read_keys()
        if kid not in keys:
            return False
        del keys[kid]
        _write_keys(keys)
        return True


def revoke_keys_for(username):
    with _lock:
        keys = _read_keys()
        drop = [k for k, r in keys.items() if r["owner"] == username]
        for k in drop:
            del keys[k]
        if drop:
            _write_keys(keys)


def verify_api_key(key):
    """Return the owner's public user dict for a valid key, else None."""
    if not key or not key.startswith(KEY_PREFIX):
        return None
    digest = _hash_key(key)
    with _lock:
        keys = _read_keys()
        for kid, rec in keys.items():
            if hmac.compare_digest(rec["hash"], digest):
                user = _read().get(rec["owner"])
                if not user:
                    return None
                now = time.time()
                last = rec.get("last_used")
                if not last or now - calendar.timegm(time.strptime(last, "%Y-%m-%dT%H:%M:%SZ")) > _LAST_USED_GRANULARITY:
                    rec["last_used"] = _stamp(now)
                    _write_keys(keys)
                return _public(rec["owner"], user)
    return None
