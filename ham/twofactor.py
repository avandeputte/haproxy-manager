# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Alex Van de Putte
"""A second factor for the sign-in, for whoever wants one.

Time-based one-time passwords, RFC 6238: the standard six digits every
thirty seconds that any authenticator app produces. Per account, enabled from
the account dialog: the node's own administrator has one, and so does each
person on the user list -- theirs kept with them in what the nodes share, so
every node asks the same question. The escape hatch for a lost phone is
deliberate: for somebody on the list, an administrator (Access > Users); for
the node's own administrator it is physical, `app.py disable-2fa` on the
node's own shell, because whoever can run that already owns the machine.

hashlib and hmac are the whole implementation, like the password hashing:
a dependency would be larger than the code.
"""

from flask import jsonify, request
from urllib.parse import quote, urlsplit
import base64
import hashlib
import hmac
import os
import socket
import time

from .base import _lock, app, log
from .config import load_config, save_config
from . import access, auth, qr

DIGITS = 6
STEP = 30
# Codes one step either side still verify: phones drift, people type slowly.
DRIFT = 1
RECOVERY_CODES = 8


def new_secret():
    """A 160-bit secret, base32 without padding -- what the apps expect."""
    return base64.b32encode(os.urandom(20)).decode().rstrip("=")


def hotp(secret_b32, counter):
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
    mac = hmac.new(key, counter.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = int.from_bytes(mac[offset:offset + 4], "big") & 0x7FFFFFFF
    return "%0*d" % (DIGITS, code % (10 ** DIGITS))


def verify_totp(secret_b32, code, now=None, last_counter=-1):
    """The matching counter when the code is good, else None.

    The counter is handed back so the caller can remember it: a TOTP is a
    one-time password, and accepting the same code twice inside its window
    would let anyone who watched it typed use it right behind you.
    """
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != DIGITS:
        return None
    counter = int((now if now is not None else time.time()) // STEP)
    for c in range(counter - DRIFT, counter + DRIFT + 1):
        if c > last_counter and hmac.compare_digest(hotp(secret_b32, c), code):
            return c
    return None


def _hash_recovery(code):
    return hashlib.sha256(code.strip().replace("-", "").lower().encode()).hexdigest()


def make_recovery_codes():
    """Eight codes, shown once; only their hashes are stored."""
    plain = []
    for _ in range(RECOVERY_CODES):
        raw = base64.b32encode(os.urandom(5)).decode().lower().rstrip("=")
        plain.append(raw[:4] + "-" + raw[4:8])
    return plain, [_hash_recovery(p) for p in plain]


def use_recovery(admin, code):
    """Burn a recovery code. True if it matched (the caller saves)."""
    want = _hash_recovery(code or "")
    hashes = admin.get("totp_recovery") or []
    if want in hashes:
        admin["totp_recovery"] = [h for h in hashes if h != want]
        return True
    return False


def holds_recovery(admin, code):
    """Is this one of the account's unused recovery codes? Nothing is burnt."""
    return bool(code) and _hash_recovery(code) in (admin.get("totp_recovery") or [])


def enabled(admin):
    return bool(admin.get("totp_secret")) and bool(admin.get("totp_enabled"))


ISSUER = "haproxy-manager"


def otpauth_uri(cfg, secret, host=None, user=None):
    """The URI the authenticator app scans: issuer, account, secret.

    The account is `user@host`, so a phone with several nodes enrolled can
    tell them apart. Both halves are percent-encoded: a name with a space, a
    "/" or a "?" in it would otherwise be read as part of the path or the
    query, and the app would show a mangled label or refuse the code outright.
    """
    user = user or (cfg["local"].get("admin") or {}).get("username") or "admin"
    if host is None:
        host = socket.gethostname()
    account = user + ("@" + host if host else "")
    return "otpauth://totp/%s:%s?secret=%s&issuer=%s&digits=%d&period=%d" % (
        quote(ISSUER, safe=""), quote(account, safe=""), quote(secret, safe=""),
        quote(ISSUER, safe=""), DIGITS, STEP)


def enrolment(cfg, secret, user=None):
    """(uri, matrix) for the QR code, or (None, reason) when none fits.

    The encoder stops at version 10, which holds any sane URI. A long user
    name on a node with a long fully-qualified name can exceed it; rather than
    refuse enrolment, the label is shortened in steps -- the host without its
    domain, then no host at all -- until the code fits. The account name is
    a label on the phone, not part of what is verified.
    """
    fqdn = socket.gethostname()
    if user:
        # Somebody on the user list signs in to every node with this one
        # secret, so the label names the address they share if there is one,
        # and no single node otherwise.
        fqdn = urlsplit((cfg.get("cluster") or {}).get("ui_url") or "").hostname or ""
    for host in (fqdn, fqdn.split(".")[0], ""):
        uri = otpauth_uri(cfg, secret, host=host, user=user)
        try:
            return uri, qr.encode(uri)
        except ValueError:
            continue
    return None, ("the account name is too long for a QR code; shorten the "
                  "username, or enter the secret in the app by hand")


# --------------------------------------------------------------------------

def _whose(cfg):
    """(the session, the account record it signs in with) -- the record of
    the node's own administrator, or of somebody on the user list; (None,
    None) when nobody is signed in."""
    sess = auth.current_session(cfg)
    if not sess.get("user"):
        return None, None
    if sess.get("kind") == "user":
        return sess, access.user_by_id(cfg, sess.get("uid"))
    return sess, cfg["local"].get("admin") or {}


def _password_ok(sess, record, password):
    if sess.get("kind") == "user":
        return access.check_password(record, password)
    return auth.verify_password(password if isinstance(password, str) else "", record)


def _answer(body, sess, cfg, record):
    """The answer, with a fresh session for somebody on the user list: theirs
    is tied to what they sign in with, which has just changed."""
    resp = jsonify(body)
    if sess.get("kind") == "user":
        auth._set_session_cookie(resp, cfg, record.get("username"),
                                 unlocked=bool(sess.get("unlocked")), person=record)
    return resp


@app.post("/api/2fa/setup")
def api_2fa_setup():
    """Start enrolment: a fresh secret and its QR code. Nothing is stored yet.

    The secret only takes effect when /api/2fa/enable proves the authenticator
    produces the right codes -- enabling 2FA against a secret that was never
    scanned locks the account, which is the one outcome worse than no 2FA.
    """
    cfg = load_config()
    sess, record = _whose(cfg)
    if record is None:
        return jsonify({"ok": False, "error": "sign in first"}), 401
    named = sess.get("kind") == "user"
    if named and auth.account_readonly(cfg):
        return jsonify({"ok": False, "error": auth.account_readonly(cfg), "read_only": True}), 409
    secret = new_secret()
    uri, matrix = enrolment(cfg, secret, user=record.get("username") if named else None)
    if uri is None:
        return jsonify({"ok": False, "error": matrix}), 400
    return jsonify({"ok": True, "secret": secret, "uri": uri, "matrix": matrix})


@app.post("/api/2fa/enable")
def api_2fa_enable():
    """Turn it on, once the phone has proven it holds the secret.

    The password is asked for as well, as it is for turning it off: a session
    left open on a shared screen must not be enough to enrol someone else's
    phone. An enrolment already in force is not replaced here either -- the
    phone that holds it is turned off first, with the password, so the swap
    is a deliberate two-step rather than one request.
    """
    cfg = load_config()
    sess, record = _whose(cfg)
    if record is None:
        return jsonify({"ok": False, "error": "sign in first"}), 401
    named = sess.get("kind") == "user"
    body = request.get_json(force=True, silent=True) or {}
    if not _password_ok(sess, record, body.get("password")):
        time.sleep(0.5)
        return jsonify({"ok": False, "error": "the password is not correct"}), 401
    if enabled(record):
        return jsonify({"ok": False, "error": "two-factor authentication is already on; "
                                              "turn it off first to enrol another phone"}), 409
    secret = (body.get("secret") or "").strip() if isinstance(body.get("secret"), str) else ""
    if not secret:
        return jsonify({"ok": False, "error": "run setup first"}), 400
    try:
        proven = verify_totp(secret, body.get("code") if isinstance(body.get("code"), str) else "")
    except (ValueError, TypeError):
        proven = None                    # not a secret an authenticator could hold
    if proven is None:
        return jsonify({"ok": False, "error":
                        "that code does not match -- scan the QR code again and "
                        "enter the current six digits"}), 400
    if named and auth.account_readonly(cfg):
        return jsonify({"ok": False, "error": auth.account_readonly(cfg), "read_only": True}), 409
    plain, hashes = make_recovery_codes()
    with _lock:
        cfg = load_config()
        if named:
            admin = access.user_by_id(cfg, sess.get("uid"))
            if admin is None:
                return jsonify({"ok": False, "error": "sign in first"}), 401
        else:
            admin = cfg["local"].setdefault("admin", {})
        if enabled(admin):               # two enrolments racing: the first one stands
            return jsonify({"ok": False, "error": "two-factor authentication is already on; "
                                                  "turn it off first to enrol another phone"}), 409
        admin["totp_secret"] = secret
        admin["totp_enabled"] = True
        admin["totp_recovery"] = hashes
        if named:
            # The code just typed proved the phone, and is spent on this node.
            cfg["local"].setdefault("totp_last", {})[admin["id"]] = proven
        else:
            admin["totp_last"] = 0
        save_config(cfg)
    log.info("two-factor authentication enabled for %s", admin.get("username"))
    return _answer({"ok": True, "recovery": plain,
                    "note": "Keep these somewhere that is not the phone: each works "
                            "once, in place of a code, if the phone is gone."}, sess, cfg, admin)


@app.post("/api/2fa/disable")
def api_2fa_disable():
    """Turn it off. The password proves it is still you at the keyboard."""
    cfg = load_config()
    sess, record = _whose(cfg)
    if record is None:
        return jsonify({"ok": False, "error": "sign in first"}), 401
    named = sess.get("kind") == "user"
    body = request.get_json(force=True, silent=True) or {}
    if not _password_ok(sess, record, body.get("password")):
        time.sleep(0.5)
        return jsonify({"ok": False, "error": "the password is not correct"}), 401
    if named and auth.account_readonly(cfg):
        return jsonify({"ok": False, "error": auth.account_readonly(cfg), "read_only": True}), 409
    with _lock:
        cfg = load_config()
        if named:
            admin = access.user_by_id(cfg, sess.get("uid"))
            if admin is None:
                return jsonify({"ok": False, "error": "sign in first"}), 401
            (cfg["local"].get("totp_last") or {}).pop(admin["id"], None)
        else:
            admin = cfg["local"].setdefault("admin", {})
        for key in ("totp_secret", "totp_enabled", "totp_recovery", "totp_last"):
            admin.pop(key, None)
        save_config(cfg)
    log.info("two-factor authentication disabled for %s", admin.get("username"))
    return _answer({"ok": True}, sess, cfg, admin)
