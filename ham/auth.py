# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Alex Van de Putte
"""Sessions for people, an API key for peers and scripts.

Two kinds of people sign in here. The node's own administrator -- one login
per node, kept on the node, the way in that needs nothing else to be working
-- and the people on the shared user list (access.py) whom an administrator
has let in, each with their own password and second factor, the same on every
node. Of those, administrators get everything; anyone else gets their own
account and nothing more.
"""

from datetime import datetime
from datetime import timezone
from flask import jsonify
from flask import request
from urllib.parse import urlsplit
import base64
import hashlib
import hmac
import os
import re
import socket
import time

from .base import PORT, STATIC_DIR, VERSION, _lock, app, log
from flask import has_request_context
import threading

from .config import config_hash, load_config, save_config, set_author
from .util import run
from . import access, sync, twofactor, vrrp

# --------------------------------------------------------------------------
# authentication: interactive login for people, API key for the peer/scripts
# --------------------------------------------------------------------------

# The cost of the password digest, PBKDF2-HMAC-SHA256: what OWASP asks of it
# (600,000 since 2023). Each record names the cost it was made with, so a
# password set before this still verifies and is brought up to it when it is
# next changed; a record that names none dates from when there was one cost.
PBKDF2_ITERATIONS = 600000
PBKDF2_ITERATIONS_UNNAMED = 240000
SESSION_COOKIE = "ham_session_" + hashlib.sha256(
    ("%s:%s" % (socket.gethostname(), PORT)).encode()).hexdigest()[:8]
# "ip:<address>" or "user:<name>" -> [failure count, locked-until timestamp].
# Both are counted: the address, so one guesser cannot try forever, and the
# name, so a guesser moving between addresses cannot either.
_login_fails = {}
LOGIN_MAX_FAILS = 5
LOGIN_LOCK_SECONDS = 60
WRITE_METHODS = ("POST", "PUT", "DELETE", "PATCH")


def _loopback(addr):
    addr = addr or ""
    return addr.startswith("127.") or addr in ("::1", "::ffff:127.0.0.1")


def client_addr():
    """The address of whoever is asking, for the log and the sign-in throttle.

    Published through its own HAProxy, the UI sees every request arrive from
    127.0.0.1 -- the pool talks to this process over loopback -- and the
    visitor's address is in X-Forwarded-For, which that listener sets. The
    header is believed only on a loopback connection: anyone else could write
    one, and would then choose the address they are throttled and logged as.
    """
    addr = request.remote_addr or "?"
    if _loopback(addr):
        first = (request.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
        if first:
            return first
    return addr


def https_request():
    """Did the visitor's request arrive over TLS?

    Behind the UI's own listener Flask sees plain HTTP from loopback and would
    say no, leaving the session cookie without the Secure flag the browser is
    then free to send in the clear. HAProxy marks what came in over TLS with
    X-Forwarded-Proto, which -- like X-Forwarded-For -- counts only from
    loopback.
    """
    if request.is_secure:
        return True
    return _loopback(request.remote_addr) and \
        (request.headers.get("X-Forwarded-Proto") or "").strip().lower() == "https"


def _set_session_cookie(resp, cfg, username, unlocked=False, person=None):
    resp.set_cookie(
        SESSION_COOKIE, make_session(cfg, username, unlocked=unlocked, person=person),
        max_age=max(1, int(cfg["local"].get("session_hours") or 12)) * 3600,
        httponly=True, samesite="Strict", secure=https_request(), path="/",
    )
    return resp


def hash_password(password, salt=None, iterations=PBKDF2_ITERATIONS):
    salt = salt or os.urandom(16).hex()
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), iterations)
    return {"salt": salt, "hash": dk.hex(), "iterations": iterations}


def verify_password(password, admin):
    if not (admin.get("hash") and admin.get("salt")):
        return False
    got = hash_password(password, admin["salt"],
                        admin.get("iterations") or PBKDF2_ITERATIONS_UNNAMED)
    return hmac.compare_digest(got["hash"], admin["hash"])


def bad_username(username):
    """A complaint if this cannot be an administrator name, else "".

    The name is written into the session payload as `username|exp|unlocked`
    and split back on "|", so a "|" in it would shift the expiry out of
    position -- a login that succeeds but can never be read back, a permanent
    401 loop repairable only through the API key. Control characters have no
    business in a login name either.
    """
    username = (username or "").strip()
    if not username:
        return "a username is required"
    if len(username) > 64:
        return "the username is too long"
    if "|" in username or any(ord(c) < 0x20 for c in username):
        return "the username cannot contain '|' or control characters"
    return ""


def set_admin(cfg, username, password):
    # The credential is replaced; everything else about the person -- email,
    # appearance, language and the second factor -- is kept. A password change
    # that silently dropped the second factor would then push that weaker
    # record to every other node when asked to copy the login.
    old = cfg["local"].get("admin") or {}
    rec = {k: v for k, v in old.items() if k not in ("salt", "hash", "iterations", "updated")}
    rec.update(hash_password(password))
    rec["username"] = (username or "admin").strip() or "admin"
    rec["updated"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    cfg["local"]["admin"] = rec
    # The password just changed, so every cookie signed with the old secret
    # must stop verifying: rotate the signing secret here, where the password
    # is set, so no caller can change the login and leave a stolen session
    # alive behind it. A cookie that outlived a password change could be
    # traded for the API key and session secret at /api/local -- permanent
    # credentials from a transient theft.
    cfg["local"]["session_secret"] = os.urandom(32).hex()
    return cfg


def key_fingerprint(key):
    """A short, stable tag for a key, so two nodes can be compared by eye."""
    key = (key or "").strip()
    return hashlib.sha256(key.encode()).hexdigest()[:8] if key else ""


def key_matches(stored, presented):
    """Compare API keys, ignoring whitespace a copy-and-paste picked up.

    A key pasted with a trailing newline looks identical on screen but fails a
    byte comparison, which surfaces only as an unexplained 401.
    """
    stored = (stored or "").strip()
    presented = (presented or "").strip()
    if not stored or not presented:
        return False
    try:
        return hmac.compare_digest(stored.encode(), presented.encode())
    except (UnicodeEncodeError, TypeError):
        return False


def needs_setup(cfg):
    """True while no administrator exists -- the UI then offers to create one.

    A configuration that would not parse is never first-run: treating a
    corrupt file as "no admin yet" would open setup to anyone. It reads as
    already-set-up, so setup refuses and the broken file can be repaired
    rather than silently replaced.
    """
    if (cfg.get("_meta") or {}).get("unreadable"):
        return False
    return not (cfg["local"].get("admin") or {}).get("hash")


def session_secret(cfg):
    secret = cfg["local"].get("session_secret") or ""
    if not secret:
        secret = os.urandom(32).hex()
        cfg["local"]["session_secret"] = secret
        save_config(cfg)
    return secret


def _session_key(cfg, named):
    """What signs a session. A different key for the people on the user list
    than for the node's own administrator, though both come from the one
    secret: a release from before there were such people reads any session it
    can verify as the administrator's, and after a downgrade must not be able
    to verify one of theirs."""
    secret = session_secret(cfg)
    return (secret + "|person").encode() if named else secret.encode()


def make_session(cfg, username, unlocked=False, person=None):
    """A session for the node's own administrator, or -- given their record
    -- for somebody on the user list. Theirs names them by id and carries a
    tag of what they signed in with, so it can be held against the list on
    every request."""
    exp = int(time.time()) + max(1, int(cfg["local"].get("session_hours") or 12)) * 3600
    payload = "%s|%d|%d" % (username, exp, 1 if unlocked else 0)
    if person is not None:
        payload = "%s|%d|%d|%s|%s" % (person.get("username"), exp, 1 if unlocked else 0,
                                      person.get("id"), access.credential_stamp(person))
    sig = hmac.new(_session_key(cfg, person is not None), payload.encode(),
                   hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(("%s|%s" % (payload, sig)).encode()).decode()


def read_session(cfg, token):
    """Who a valid, unexpired token belongs to, else None.

    {"user", "unlocked", "kind", "uid", "admin"}: kind is "local" for the
    node's own administrator and "user" for somebody on the list, uid is
    their id there, and admin says whether everything is open to them.

    A session of somebody on the list is only as good as the list says right
    now. Removed, disabled, no longer let in here, renamed, a new password, a
    second factor added or taken away: any of them and the session is over at
    the next request, on
    every node the change has reached -- which is what makes taking somebody
    off the list mean something.
    """
    try:
        raw = base64.urlsafe_b64decode(token.encode()).decode()
        body, sig = raw.rsplit("|", 1)
        parts = body.split("|")
        username, exp = parts[0], parts[1]
        unlocked = len(parts) > 2 and parts[2] == "1"
    except Exception:
        return None
    if len(parts) > 5 or len(parts) == 4:
        return None
    named = len(parts) == 5
    want = hmac.new(_session_key(cfg, named), body.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(want, sig):
        return None
    try:
        if int(exp) < time.time():
            return None
    except ValueError:
        return None
    if not named:
        return {"user": username, "unlocked": unlocked, "kind": "local", "uid": "", "admin": True}
    person = access.user_by_id(cfg, parts[3])
    if not person or not access.signs_in_here(person) or person.get("username") != username:
        return None
    if not hmac.compare_digest(access.credential_stamp(person), parts[4]):
        return None
    return {"user": username, "unlocked": unlocked, "kind": "user", "uid": person["id"],
            "admin": access.administers(person)}


def current_session(cfg=None):
    cfg = cfg or load_config()
    token = request.cookies.get(SESSION_COOKIE, "")
    return (read_session(cfg, token) if token else None) or {}


def current_user(cfg=None):
    return current_session(cfg).get("user")


def current_person(cfg):
    """The signed-in person's record on the user list, or None: for the
    node's own administrator, and for nobody."""
    sess = current_session(cfg)
    return access.user_by_id(cfg, sess.get("uid")) if sess.get("kind") == "user" else None


def _actor():
    """Who is behind the change being saved, for History to say."""
    if not has_request_context():
        return ""
    if request.environ.get("ham.mcp"):
        return "MCP: %s" % request.environ.get("ham.mcp")
    who = (request.environ.get("ham.session") or {}).get("user")
    if who:
        return who
    if request.path == "/api/sync/receive":
        return "another node"
    return "API key" if request.headers.get("X-API-Key") else ""


set_author(_actor)


def account_readonly(cfg):
    """Why somebody on the user list cannot change their account on this node
    right now, or "".

    Their account is part of what the nodes share, and that is changed on the
    node that holds the virtual IP (readonly_state) -- the rule for an
    administrator, and no different for a password.
    """
    ro, _why = readonly_state(cfg)
    return _ACCOUNT_ELSEWHERE["error"] if ro else ""


# Said by several routes and shown on the account page; written as the answer
# it is, so the translation check finds it and every dictionary carries it.
_ACCOUNT_ELSEWHERE = {
    "error": "This node is passive. Your account is the same on every node and is changed "
             "on the one that holds the virtual IP -- sign in there to change it."}


def session_unlocked(cfg=None):
    """Has this session lifted the passive-node lock? It cannot outlive it."""
    try:
        return bool(current_session(cfg).get("unlocked"))
    except RuntimeError:            # no request context: background threads
        return False


# /api/setup creates the first admin. /api/logout is open so that signing out
# always deletes the cookie: an expired one would otherwise be refused at the
# door and stay in the browser.
PUBLIC_PATHS = {"/api/login", "/api/whoami", "/api/setup", "/api/logout"}

# All that is open to somebody on the user list who is not an administrator:
# their own password, email and appearance, and their own second factor.
# Everything else answers 403, whatever is added later -- the list is of what
# is allowed, so a new route is closed to them until someone decides otherwise.
OWN_ACCOUNT_PATHS = {"/api/password", "/api/2fa/setup", "/api/2fa/enable", "/api/2fa/disable"}

# Shared configuration is edited on the node that holds the virtual IP and
# pushed out from there. Everything a passive node needs to fix ITSELF -- its
# interface, priority, login, API key, peer list, updates -- stays editable,
# otherwise a node that cannot take the VIP could never be repaired.
LOCAL_WRITE_PREFIXES = (
    "/api/local", "/api/password", "/api/logout", "/api/peers",
    "/api/2fa",            # whose second factor it is decides: the node's own login
                           # is this node's, somebody on the list is held to
                           # account_readonly by the handler
    "/api/update", "/api/version", "/api/apply", "/api/sync/receive", "/api/setup",
    "/api/admin",          # the administrator record, pushed from another node
    "/api/webui",          # this node's own UI address, not shared
    "/api/unlock",         # lifting the lock cannot itself be blocked by it
    "/api/crowdsec/install",   # this node's own bouncer package
    "/api/cloudflare/install", # this node's own cloudflared
    "/api/mcp",            # this node's MCP server and its token
    "/api/probes/run",     # probing from this node, which says itself why a passive one does not
    "/api/acme/adcs/install",  # this node's own acme2certifier, retried where it failed
)


def node_role(cfg):
    vips = vrrp.cluster_vips(cfg)
    if not vips:
        return "standalone", []
    rc, out = run(["ip", "-o", "addr"])
    held = [v for v in vips if rc == 0 and re.search(r"\binet6? %s/" % re.escape(v), out)]
    return ("active" if held else "passive"), held


def readonly_state(cfg):
    """(read_only, reason). Only a passive node is read-only, and only if asked."""
    if session_unlocked(cfg):
        return False, ""
    role, _ = node_role(cfg)
    if role != "passive":
        return False, ""
    if not sync.enabled_peers(cfg):
        # Nothing to defer to. A lone node that has not won the virtual IP --
        # during bring-up, or because VRRP is broken -- must stay usable.
        return False, ""
    return True, ("This node is passive: another node holds the virtual IP and serves traffic. "
                  "Change the shared configuration there and push it here, so the two cannot "
                  "diverge. This node's own settings stay editable.")


@app.after_request
def _audit(resp):
    """One line per change, so the log says who did what from where."""
    if request.path.startswith("/api/") and request.method in ("POST", "PUT", "DELETE", "PATCH"):
        if request.path not in ("/api/login", "/api/whoami"):
            try:
                who = request.environ.get("ham.mcp") or current_user() or \
                    ("api-key" if request.headers.get("X-API-Key") else "anonymous")
            except Exception:
                who = "?"
            what = ""
            if request.is_json:
                # the name only -- request bodies carry passwords and API keys
                try:
                    name = (request.get_json(silent=True) or {}).get("name")
                    what = " '%s'" % str(name)[:80] if name else ""
                except Exception:
                    what = ""
            level = log.info if resp.status_code < 400 else log.warning
            level("%s %s %s%s -> %s (%s)", who, request.method, request.path,
                  what, resp.status_code, client_addr())
    return resp


def _cross_site():
    """Why a change asked for on a session cookie is refused as another site's,
    else "".

    The cookie is SameSite=Strict, which keeps other sites from sending it --
    but a sibling under the same registered domain is the same site to a
    browser, and a plain form there can post to this API with the cookie
    attached. A browser names the page a request came from in Origin (or
    Referer), so a page elsewhere is turned away. A request naming neither is
    held to the one thing the UI sends on every call and a form cannot: a JSON
    body. Peers and the MCP server use the API key, which a form cannot set
    either, and are not asked.
    """
    hosts = {(request.host or "").lower()}
    if _loopback(request.remote_addr):
        # The UI's own listener records the host the browser asked for.
        forwarded = (request.headers.get("X-Forwarded-Host") or "").split(",")[0].strip().lower()
        if forwarded:
            hosts.add(forwarded)
    hosts.discard("")
    for header in ("Origin", "Referer"):
        value = (request.headers.get(header) or "").strip()
        if not value:
            continue
        if urlsplit(value).netloc.lower() in hosts:
            return ""
        return ("refused: this request was sent from %s, not from this node's own page"
                % (urlsplit(value).netloc or value[:80]))
    if request.mimetype != "application/json":
        return "refused: a change on a browser session must be sent as JSON"
    return ""


@app.before_request
def _auth():
    if not request.path.startswith("/api/"):
        return

    # Flask's MAX_CONTENT_LENGTH is only applied by the form parser on the
    # Werkzeug that ships with Debian, so a JSON body of any size is read into
    # memory. Check it here, before anything reads the stream.
    limit = app.config.get("MAX_CONTENT_LENGTH") or 0
    if limit and (request.content_length or 0) > limit:
        return jsonify({"ok": False, "error":
                        "the request body is too large (%d bytes, limit %d)"
                        % (request.content_length, limit)}), 413
    if request.path in PUBLIC_PATHS:
        return
    if request.path == "/api/sync/receive":
        return  # enforced inside the handler (always requires the API key)

    cfg = load_config()
    if needs_setup(cfg) and not cfg["local"].get("api_key"):
        # First run. Only the calls that create the administrator are open;
        # everything else stays shut, so a node waiting to be set up does not
        # hand its configuration to whoever reaches it first.
        if request.path == "/api/setup/state":
            return
        return jsonify({"ok": False, "needs_setup": True, "error":
                        "This node has no administrator yet. Open it in a browser and create "
                        "one; until then only setup is available."}), 401

    # A tool call from the MCP server, made in-process after it checked its
    # own token: the mark is in the WSGI environ, where no client can put it.
    via_mcp = bool(request.environ.get("ham.mcp"))
    via_key = not via_mcp and key_matches(cfg["local"].get("api_key"),
                                          request.headers.get("X-API-Key"))
    sess = {} if (via_mcp or via_key) else current_session(cfg)
    via_session = bool(sess.get("user"))
    # Left where the handlers can read it without knowing what a session is,
    # and always set here: nothing a client sends can put it there.
    request.environ["ham.session"] = sess if via_session else {}
    if not (via_mcp or via_key or via_session):
        presented = request.headers.get("X-API-Key")
        # header_seen is always reported: a request that arrives with no key at
        # all is the signature of something stripping it in transit. The
        # version is not: whoever can merely reach the port learns it after
        # signing in, not before.
        body = {"ok": False, "hostname": socket.gethostname(),
                "header_seen": presented is not None,
                "error": "not authorised: sign in, or present this node's API key as X-API-Key"}
        if presented is not None:          # a machine tried a key: help it compare
            body.update({"presented_fp": key_fingerprint(presented),
                         "expected_fp": key_fingerprint(cfg["local"].get("api_key"))})
        return jsonify(body), 401

    if via_session and not sess.get("admin") and request.path not in OWN_ACCOUNT_PATHS:
        return jsonify({"ok": False, "own_account_only": True, "error":
                        "this account does not administer this cluster: it can change its "
                        "own password, email and second factor, and nothing else"}), 403

    if via_session and request.method in WRITE_METHODS:
        why = _cross_site()
        if why:
            log.warning("%s %s from %s: %s", request.method, request.path, client_addr(), why)
            return jsonify({"ok": False, "error": why}), 403

    if request.method in WRITE_METHODS and \
            not request.path.startswith(LOCAL_WRITE_PREFIXES):
        ro, why = readonly_state(cfg)
        if ro:
            return jsonify({"ok": False, "error": why, "read_only": True}), 409


@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(413)
@app.errorhandler(500)
def _json_errors(e):
    """API callers get JSON, not Werkzeug's HTML page."""
    if not request.path.startswith("/api/"):
        return e
    code = getattr(e, "code", 500)
    limit = app.config.get("MAX_CONTENT_LENGTH") or 0
    if code == 400 and limit and (request.content_length or 0) > limit:
        code = 413                       # Werkzeug reports the parse failure, not the size
    text = {400: "the request body was not valid JSON",
            404: "no such endpoint or object",
            405: "that method is not allowed here",
            413: "the request body is too large",
            500: "the node hit an unexpected error"}.get(code, str(e))
    return jsonify({"ok": False, "error": text}), code


@app.get("/api/whoami")
def api_whoami():
    cfg = load_config()
    user = current_user(cfg)
    if not user:
        # Unauthenticated: only what the sign-in screen has to know. The
        # administrator's name, the hostname and the version are not for
        # anyone who can merely reach the port.
        return jsonify({"authenticated": False, "needs_setup": needs_setup(cfg)})
    person = current_person(cfg)
    if person is not None:
        admin = access.administers(person)
        out = {
            "authenticated": True, "needs_setup": False,
            "kind": "user", "admin": admin,
            "username": user,
            # What the sign-in form offers next time: their own name, not the
            # node's administrator's.
            "admin_username": user,
            "email": person.get("email", ""),
            "theme": person.get("theme", "system"),
            "language": person.get("language", ""),
            "totp_enabled": access.has_totp(person),
            "service": access.is_service(person),
            # An administrator in name whose password also opens services,
            # and who has no second factor yet: the page says what to do.
            "needs_2fa": access.needs_second_factor(person),
            "account_readonly": account_readonly(cfg),
            "peers": 0,
        }
        if admin:
            # The node's name and version are for whoever runs it.
            out.update(version=VERSION, hostname=socket.gethostname())
        return jsonify(out)
    return jsonify({
        "authenticated": True,
        "kind": "local", "admin": True,
        "username": user,
        "email": (cfg["local"].get("admin") or {}).get("email", ""),
        "theme": (cfg["local"].get("admin") or {}).get("theme", "system"),
        "language": (cfg["local"].get("admin") or {}).get("language", ""),
        "totp_enabled": twofactor.enabled(cfg["local"].get("admin") or {}),
        "version": VERSION,
        "hostname": socket.gethostname(),
        "needs_setup": False,
        "admin_username": (cfg["local"].get("admin") or {}).get("username", "admin"),
        # How many other nodes there are, so the account dialog knows whether
        # offering to copy the login anywhere makes sense.
        "peers": len(sync.enabled_peers(cfg)),
    })


def _prune_login_fails():
    """Drop finished entries: one per source address would otherwise accumulate."""
    now = time.time()
    for addr in [a for a, (fails, until) in _login_fails.items() if until and until < now]:
        _login_fails.pop(addr, None)
    if len(_login_fails) > 5000:            # a flood from many addresses
        _login_fails.clear()


def _throttle_keys(ip, username):
    keys = ["ip:" + ip]
    if username:
        keys.append("user:" + username.lower())
    return keys


def _login_ok(cfg, username, resp_body, person=None):
    return _set_session_cookie(jsonify(resp_body), cfg, username, person=person)


@app.post("/api/setup")
def api_setup():
    """Create the first administrator. Only possible while none exists."""
    cfg = load_config()
    if not needs_setup(cfg):
        return jsonify({"ok": False, "error": "an administrator already exists"}), 409
    body = request.get_json(force=True) or {}
    username = (body.get("username") or "").strip()
    password = body.get("password") or ""
    bad = bad_username(username)
    if bad:
        return jsonify({"ok": False, "error": bad}), 400
    if len(password) < 8:
        return jsonify({"ok": False, "error": "the password must be at least 8 characters"}), 400
    with _lock:
        cfg = load_config()
        if not needs_setup(cfg):        # someone else got there first
            return jsonify({"ok": False, "error": "an administrator already exists"}), 409
        set_admin(cfg, username, password)
        save_config(cfg)
    return _login_ok(cfg, username, {"ok": True, "username": username})


@app.post("/api/login")
def api_login():
    cfg = load_config()
    ip = client_addr()
    body = request.get_json(force=True) or {}
    username = (body.get("username") or "").strip()
    keys = _throttle_keys(ip, username)
    until = max(_login_fails.get(k, [0, 0])[1] for k in keys)
    if until > time.time():
        return jsonify({"ok": False, "error": "too many failed attempts -- try again in %d seconds"
                                              % int(until - time.time())}), 429

    admin = cfg["local"].get("admin") or {}
    password = body.get("password") if isinstance(body.get("password"), str) else ""
    # The node's own administrator first, then the people on the list. One
    # name can only be one of them (access refuses the other), and where a
    # list made elsewhere carries this node's name anyway, each password
    # still opens only its own account.
    ok = (hmac.compare_digest(username.encode(), admin.get("username", "").encode()) and
          verify_password(password, admin))
    person = None
    if not ok:
        found = access.find_user(cfg, username)
        if found is None or not access.signs_in_here(found):
            # Nobody by that name, or somebody who is on the list for the
            # services and has not been let in here: the same answer, after
            # the same work.
            access.waste_a_check(password)
        elif access.check_password(found, password):
            person = found

    def failed(message, status=401):
        fails = 0
        for k in keys:
            n = _login_fails.get(k, [0, 0])[0] + 1
            if n >= LOGIN_MAX_FAILS:
                _login_fails[k] = [0, time.time() + LOGIN_LOCK_SECONDS]   # locked; counter restarts
            else:
                _login_fails[k] = [n, 0]
            fails = max(fails, n)
        _prune_login_fails()
        log.warning("failed sign-in for %r from %s (%d in a row)", username, ip, fails)
        time.sleep(0.5)  # blunt the rate of online guessing
        return jsonify({"ok": False, "error": message}), status

    if not (ok or person):
        return failed("invalid username or password")

    # The second factor, for accounts that carry one. The password was right,
    # so asking for the code is not a failure -- and does not count as one.
    if twofactor.enabled(person if person is not None else admin):
        code = (body.get("code") or "").strip() if isinstance(body.get("code"), str) else ""
        if not code:
            return jsonify({"ok": False, "totp_required": True,
                            "error": "enter the six-digit code from your "
                                     "authenticator app"}), 401
        # Verify the code and consume it in one held lock, against the counter
        # and recovery list read inside that lock. Checking a lock-free copy
        # and storing the result later left a window where two logins racing
        # with the same shoulder-surfed code both read the old counter, both
        # passed the replay check, and both got in -- and two concurrent
        # recovery-code uses could burn the same code twice.
        accepted = False
        recovery_left = None
        elsewhere = False
        with _lock:
            cur = load_config()
            if person is None:
                cur_admin = cur["local"].setdefault("admin", {})
                counter = twofactor.verify_totp(cur_admin.get("totp_secret"), code,
                                                last_counter=int(cur_admin.get("totp_last") or 0))
                if counter is not None:
                    cur_admin["totp_last"] = counter
                    save_config(cur)
                    accepted = True
                elif twofactor.use_recovery(cur_admin, code):
                    save_config(cur)
                    accepted = True
                    recovery_left = len(cur_admin.get("totp_recovery") or [])
            else:
                # The secret is the same on every node; which codes have been
                # used is remembered here, by this node, for itself. A code
                # is good for ninety seconds at most, so the worst another
                # node can be talked into is accepting inside that window a
                # code this one has already seen.
                them = access.user_by_id(cur, person["id"])
                if them is not None and twofactor.enabled(them):
                    seen = cur["local"].setdefault("totp_last", {})
                    counter = twofactor.verify_totp(them.get("totp_secret"), code,
                                                    last_counter=int(seen.get(them["id"]) or 0))
                    if counter is not None:
                        known = {u.get("id") for u in access.section(cur)["users"]}
                        for gone in [k for k in seen if k not in known]:
                            seen.pop(gone, None)
                        seen[them["id"]] = counter
                        save_config(cur)
                        accepted = True
                    elif twofactor.holds_recovery(them, code):
                        # Burning it is a change to what the nodes share, and
                        # a passive node does not make those: a code crossed
                        # off here alone would still work on the others.
                        if readonly_state(cur)[0]:
                            elsewhere = True
                        else:
                            twofactor.use_recovery(them, code)
                            save_config(cur)
                            accepted = True
                            recovery_left = len(them.get("totp_recovery") or [])
                    person = them
        if elsewhere:
            return jsonify({"ok": False, "totp_required": True, "error":
                            "a recovery code is crossed off for every node at once, which a "
                            "passive node cannot do -- use it on the node that holds the "
                            "virtual IP, or enter the code from your authenticator app"}), 401
        if recovery_left is not None:
            log.warning("a recovery code was used to sign in as %s; %d remain%s",
                        username, recovery_left, "" if recovery_left != 1 else "s")
        if not accepted:
            return failed("that code is not right, or was already used")

    for k in keys:
        _login_fails.pop(k, None)
    log.info("signed in: %s from %s%s", username, ip,
             "" if person is None else
             " (administrator)" if access.administers(person) else " (own account only)")
    out = {"ok": True, "username": username}
    return _login_ok(cfg, username, out, person=person)


@app.post("/api/unlock")
def api_unlock():
    """Lift or restore the passive-node lock for this session only.

    Kept in the session rather than the configuration so it cannot outlive the
    person who set it: signing out or back in restores the lock.
    """
    cfg = load_config()
    user = current_user(cfg)
    if not user:
        return jsonify({"ok": False, "error": "sign in first"}), 401
    on = bool((request.get_json(silent=True) or {}).get("on"))
    return _set_session_cookie(jsonify({"ok": True, "unlocked": on}), cfg, user, unlocked=on,
                               person=current_person(cfg))


@app.post("/api/logout")
def api_logout():
    """Delete the cookie -- whether or not it still verified. Nothing else is
    read or changed here, which is why no sign-in is needed to call it."""
    resp = jsonify({"ok": True})
    resp.delete_cookie(SESSION_COOKIE, path="/", httponly=True, samesite="Strict",
                       secure=https_request())
    return resp


@app.post("/api/admin/receive")
def api_admin_receive():
    """Take the administrator record from another node.

    Node-local settings are never synced as a rule, and this is the deliberate
    exception: it only runs because someone ticked the box on another node.
    The API key is required -- a session on this node is not enough -- so it
    cannot be reached from a browser.

    What arrives is the salt and digest, not a password: this node can verify
    the same password afterwards, and still cannot tell you what it is.
    """
    cfg = load_config()
    if not key_matches(cfg["local"].get("api_key"), request.headers.get("X-API-Key")):
        return jsonify({"ok": False, "hostname": socket.gethostname(),
                        "error": "the administrator can only be set by a node presenting "
                                 "this node's API key",
                        "presented_fp": key_fingerprint(request.headers.get("X-API-Key")),
                        "expected_fp": key_fingerprint(cfg["local"].get("api_key"))}), 401
    rec = (request.get_json(force=True) or {}).get("admin") or {}
    if not (rec.get("hash") and rec.get("salt") and rec.get("username")):
        return jsonify({"ok": False, "error": "that is not an administrator record"}), 400
    # The same rule as at the keyboard: a name an older node still allowed
    # could arrive here, and one with a "|" in it would sign in and never be
    # read back from the cookie.
    bad = bad_username(str(rec["username"]))
    if bad:
        return jsonify({"ok": False, "error": bad}), 400
    with _lock:
        cfg = load_config()
        old = cfg["local"].get("admin") or {}
        cfg["local"]["admin"] = {
            "username": str(rec["username"]).strip() or "admin",
            "salt": str(rec["salt"]), "hash": str(rec["hash"]),
            "iterations": int(rec.get("iterations") or PBKDF2_ITERATIONS_UNNAMED),
            "email": str(rec.get("email") or ""),
            "updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        # The same login everywhere means the same second factor everywhere:
        # a failover node that suddenly stopped asking for the code would be
        # the door left open exactly when nobody is watching.
        if rec.get("totp_secret") and rec.get("totp_enabled"):
            cfg["local"]["admin"].update({
                "totp_secret": str(rec["totp_secret"]),
                "totp_enabled": True,
                "totp_recovery": [str(h) for h in rec.get("totp_recovery") or []],
                "totp_last": int(rec.get("totp_last") or 0),
            })
        # The person's preferences travel with the login: whoever signs in is
        # the same person on every node. One this node cannot use -- a
        # language an older node has no dictionary for -- is left out, and
        # one the sender does not carry (an older node again) keeps what is
        # here rather than being wiped.
        for key, usable in (("theme", lambda v: v in ("system", "light", "dark")),
                            ("language", _language_known)):
            if key in rec and usable(rec[key]):
                cfg["local"]["admin"][key] = rec[key]
            elif key in old:
                cfg["local"]["admin"][key] = old[key]
        # Rotate the session secret, which is what signs the cookies, when the
        # credential changed: everyone signed in here was signed in with the
        # old one, and a stolen cookie must not outlive the password change
        # that was meant to shut it out. A record that only carries a new
        # email, theme or language changes nothing anyone signs in with, and
        # signing every other node out for it would be a punishment.
        if _credential(old) != _credential(cfg["local"]["admin"]):
            cfg["local"]["session_secret"] = os.urandom(32).hex()
        save_config(cfg)
    log.info("administrator record accepted from %s", client_addr())
    return jsonify({"ok": True, "hostname": socket.gethostname(),
                    "username": cfg["local"]["admin"]["username"]})


def _credential(admin):
    """What signing in to a node checks; a change to any of it ends sessions."""
    return tuple(str(admin.get(k) or "") for k in
                 ("username", "salt", "hash", "iterations", "totp_enabled", "totp_secret"))


def _language_known(code):
    """"" (the browser's), English, or a code with a dictionary."""
    if code in ("", "en"):
        return True
    return (isinstance(code, str) and re.fullmatch(r"[a-z]{2,3}", code) is not None
            and (STATIC_DIR / "js" / "i18n" / (code + ".js")).is_file())


def _own_account(cfg, sess, body):
    """Somebody on the user list changing what is theirs: the password, the
    email address, the appearance and the language.

    Not the name, which is how the services and the log know them and is an
    administrator's to change; and not on a passive node, because the account
    is part of what the nodes share (account_readonly).
    """
    person = access.user_by_id(cfg, sess.get("uid"))
    if person is None:
        return jsonify({"ok": False, "error": "log in first"}), 401
    if not isinstance(body, dict):
        return jsonify({"ok": False, "error": "the request body was not valid JSON"}), 400
    name = body.get("username")
    if isinstance(name, str) and name.strip() and name.strip() != person.get("username"):
        return jsonify({"ok": False, "error":
                        "your user name is changed by an administrator, under Access > Users"}), 400
    new = body.get("new") or ""
    if not isinstance(new, str):
        return jsonify({"ok": False, "error": "the new password must be at least 8 characters"}), 400
    if new:
        if not access.check_password(person, body.get("current")):
            time.sleep(0.5)
            return jsonify({"ok": False, "error":
                            "the current password is not correct"}), 401
        if len(new) < access.MIN_PASSWORD:
            return jsonify({"ok": False, "error":
                            "the new password must be at least 8 characters"}), 400
    theme = body.get("theme")
    if theme is not None and theme not in ("system", "light", "dark"):
        return jsonify({"ok": False, "error": "unknown appearance %r" % theme}), 400
    language = body.get("language")
    if language is not None and not _language_known(language):
        return jsonify({"ok": False, "error": "unknown language %r" % language}), 400
    email = body.get("email")
    if email is not None:
        email = str(email).strip()
        if email and not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            return jsonify({"ok": False, "error": "that does not look like an email address"}), 400
    why = account_readonly(cfg)
    if why:
        return jsonify({"ok": False, "error": why, "read_only": True}), 409
    with _lock:
        cur = load_config()
        person = access.user_by_id(cur, sess.get("uid"))
        if person is None:
            return jsonify({"ok": False, "error": "log in first"}), 401
        # Was anything waiting for an Apply before this? It decides below
        # whether the new password can be put in front of the services now.
        clean = cur["_meta"].get("applied_hash") == config_hash(cur)
        served = person.get("hash") or ""
        if new:
            access.set_password(person, new)
        if email is not None:
            person["email"] = email
        if theme is not None:
            person["theme"] = theme
        if language is not None:
            person["language"] = language
        save_config(cur)
        served = bool(new) and (person.get("hash") or "") != served
    out = {"ok": True, "username": person.get("username"),
           "email": person.get("email", ""), "theme": person.get("theme", "system"),
           "language": person.get("language", "")}
    if new:
        log.info("%s changed their password", person.get("username"))
    if served:
        # The services ask HAProxy, and HAProxy reads the password from its
        # configuration: until that is written again it still knows the old
        # one. An administrator presses Apply for that; this person cannot.
        # So it is done for them -- but only when nothing else was waiting,
        # because an Apply serves everything that is, and somebody changing
        # their password must not be what puts an administrator's half-made
        # change into service.
        if clean:
            threading.Thread(target=_apply_password, args=(person.get("username"),),
                             daemon=True).start()
            out.update({"services": "applying",
                        "note": "Saved. The services you sign in to take the new password "
                                "within a few seconds."})
        else:
            out.update({"services": "waiting",
                        "note": "Saved. Signing in here takes the new password from now "
                                "on. The services you sign in to keep the old one until an "
                                "administrator next applies the configuration, which has "
                                "other changes waiting."})
    if new:
        return _set_session_cookie(jsonify(out), cur, person.get("username"),
                                   unlocked=bool(sess.get("unlocked")), person=person)
    return jsonify(out)


def _apply_password(username):
    from . import apply   # here, not at the top: apply imports this module
    try:
        res = apply.do_apply()
        if res.get("ok"):
            log.info("applied the configuration for %s's new password", username)
        else:
            log.warning("the configuration could not be applied for %s's new password: %s",
                        username, res.get("error"))
    except Exception:
        log.exception("applying the configuration for %s's new password failed", username)


@app.post("/api/password")
def api_password():
    """Change the signed-in account: the node's own administrator's username
    and password, or what is theirs for somebody on the user list."""
    cfg = load_config()
    user = current_user(cfg)
    if not user:
        return jsonify({"ok": False, "error": "log in first"}), 401
    body = request.get_json(force=True) or {}
    sess = current_session(cfg)
    if sess.get("kind") == "user":
        return _own_account(cfg, sess, body)
    admin = cfg["local"].get("admin") or {}
    new = body.get("new") or ""
    wants_name = (body.get("username") or admin.get("username") or "admin").strip() \
        != (admin.get("username") or "admin")
    # The current password is what proves it is still you at the keyboard, so
    # anything that changes how you sign in requires it. The email is not a
    # credential and there is no reset-by-email here, so a session is enough.
    if new or wants_name:
        if not verify_password(body.get("current") or "", admin):
            time.sleep(0.5)
            return jsonify({"ok": False, "error":
                            "the current password is not correct"}), 401
    # Appearance is a preference, not a credential: it needs a session and
    # nothing more, and it travels with the account so it follows the person to
    # another browser.
    theme = body.get("theme")
    if theme is not None and theme not in ("system", "light", "dark"):
        return jsonify({"ok": False, "error": "unknown appearance %r" % theme}), 400
    # The language likewise: empty for the browser's, or one the UI has a
    # dictionary for -- which is the file being there, so a language added to
    # static/js/i18n is accepted without anyone remembering to list it here.
    language = body.get("language")
    if language is not None and not _language_known(language):
        return jsonify({"ok": False, "error": "unknown language %r" % language}), 400
    # The email can be changed on its own; a password only when one is given.
    email = body.get("email")
    if email is not None:
        email = str(email).strip()
        if email and not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            return jsonify({"ok": False, "error": "that does not look like an email address"}), 400
    if new and len(new) < 8:
        return jsonify({"ok": False, "error": "the new password must be at least 8 characters"}), 400
    username = (body.get("username") or admin.get("username") or "admin").strip()
    bad = bad_username(username)
    if bad:
        return jsonify({"ok": False, "error": bad}), 400
    with _lock:
        cfg = load_config()
        if new:
            set_admin(cfg, username, new)
        else:
            cfg["local"]["admin"]["username"] = username
        if email is not None:
            cfg["local"]["admin"]["email"] = email
        if theme is not None:
            cfg["local"]["admin"]["theme"] = theme
        if language is not None:
            cfg["local"]["admin"]["language"] = language
        save_config(cfg)
    # Offered rather than automatic: the login is node-local, and wanting a
    # different administrator on one node is legitimate.
    pushed = sync.push_admin(cfg) if body.get("propagate") else None
    for r in (pushed or []):
        (log.info if r.get("ok") else log.warning)(
            "administrator %s on %s%s", "updated" if r.get("ok") else "NOT updated",
            r.get("name"), "" if r.get("ok") else ": " + r.get("error", ""))
    out = {"ok": True, "username": username,
           "email": cfg["local"]["admin"].get("email", ""),
           "theme": cfg["local"]["admin"].get("theme", "system"),
           "language": cfg["local"]["admin"].get("language", "")}
    if pushed is not None:
        out["nodes"] = pushed
    if new or wants_name:
        return _login_ok(cfg, username, out)
    return jsonify(out)


# --------------------------------------------------------------------------
# settings validation
