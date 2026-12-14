# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Alex Van de Putte
"""The people this cluster knows: who may sign in to a service, and who may
sign in here.

One list, shared by every node, and three things a person on it can be let
into. *Service sign-in* is the password a published service asks its visitors
for: HAProxy checks it itself from a userlist in the generated configuration,
and the request never reaches this application. *Administrator* opens this
management UI, all of it. *Own account* opens it as far as their own account:
password, email, second factor. None is an ordinary group -- those are named,
renamed and deleted at will, and who runs the cluster must not change because
a group was tidied away -- so each is a switch on the person.

Until 2.7 the list was for services alone, and nobody on it could reach this
UI. Whoever was on it then still cannot, until an administrator says so: a
record that says nothing about this UI means no. That is not caution for its
own sake -- a login several people share for one service is a common thing to
find on the list, and letting each of them change its password is not what
upgrading should do.

The password is kept twice, for the two readers it has. HAProxy wants SHA-512
crypt, the format of /etc/shadow, cheap enough to check on every request; it
is kept only for someone a service can ask, because it is also written into
haproxy.cfg. This application checks its own, slower digest (PBKDF2), which
goes nowhere. Nothing here can recover a password from either.
"""

from flask import jsonify, request
import hashlib
import hmac
import ipaddress
import json
import os
import re
import uuid

from .base import _lock, app
from .config import USER_OWN_KEYS, USER_SECRET_KEYS, load_config, save_config
from .util import _sec

# The userlist every user and group is rendered into. One list is enough:
# membership is what a service tests, and a second list would only be a second
# place to look.
USERLIST = "ham_users"

# What HAProxy will accept as a user or group name in its configuration, and
# what a browser will send back: no spaces, nothing that would end the field.
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$")

MIN_PASSWORD = 8

# The one group HAProxy is told about that nobody made: the administrators
# among the people it checks. It exists so their password can be taken off a
# request once HAProxy has checked it (see render in haproxy.py) -- the
# password that opens this UI is not for the application behind a service to
# read. Nobody may name a group of their own this.
ADMIN_GROUP = "ham-panel-administrators"

# The digest this application checks a sign-in against: PBKDF2-HMAC-SHA256 at
# the cost OWASP asks of it, the same as the node's own administrator login
# (auth.PBKDF2_ITERATIONS). In hashlib on every system this runs on, FIPS
# hosts included, which is why it is not scrypt: the list is shared, and a
# digest one node can make and another cannot check is a person locked out of
# half a cluster.
PANEL_ITERATIONS = 600000

_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# --------------------------------------------------------------------------
# SHA-512 crypt
#
# Written out here rather than taken from the standard library because the
# crypt module is gone from Python 3.13, and rather than shelled out to
# openssl because a password that cannot be hashed is a user who cannot be
# created -- on a machine that happens not to have it. hashlib is enough.
#
# The algorithm is Ulrich Drepper's, the one behind $6$ hashes; the tests
# compare it against openssl passwd -6.

B64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
ROUNDS = 5000
SALT_CHARS = B64


def _b64_from_24bit(b2, b1, b0, n):
    w = (b2 << 16) | (b1 << 8) | b0
    return "".join(B64[(w >> (6 * i)) & 0x3F] for i in range(n))


def sha512_crypt(password, salt=None):
    """The $6$ hash of a password, as crypt(3) would produce it."""
    if salt is None:
        salt = "".join(SALT_CHARS[b % 64] for b in os.urandom(16))
    salt = str(salt)[:16]
    pw = password.encode("utf-8") if isinstance(password, str) else password
    sa = salt.encode("ascii")

    b = hashlib.sha512(pw + sa + pw).digest()
    a_ctx = hashlib.sha512(pw + sa)
    a_ctx.update(b * (len(pw) // 64))
    a_ctx.update(b[:len(pw) % 64])
    # The length of the password, one bit at a time from the bottom: a set bit
    # takes the digest, a clear one takes the password.
    n = len(pw)
    while n:
        a_ctx.update(b if n & 1 else pw)
        n >>= 1
    a = a_ctx.digest()

    dp = hashlib.sha512(pw * len(pw)).digest()
    p = (dp * (len(pw) // 64 + 1))[:len(pw)]
    ds = hashlib.sha512(sa * (16 + a[0])).digest()
    s = (ds * (len(sa) // 64 + 1))[:len(sa)]

    c = a
    for i in range(ROUNDS):
        ctx = hashlib.sha512()
        ctx.update(p if i & 1 else c)
        if i % 3:
            ctx.update(s)
        if i % 7:
            ctx.update(p)
        ctx.update(c if i & 1 else p)
        c = ctx.digest()

    # The output bytes are interleaved rather than taken in order: every third
    # byte, wrapping around the first 63, then the last one on its own.
    out = "".join(_b64_from_24bit(c[i * 22 % 63], c[(i * 22 + 21) % 63],
                                  c[(i * 22 + 42) % 63], 4) for i in range(21))
    out += _b64_from_24bit(0, 0, c[63], 2)
    return "$6$%s$%s" % (salt, out)


def verify(password, stored):
    """Does this password produce that hash? HAProxy does its own checking;
    this is for a sign-in here by someone who only has this hash, and for the
    tests."""
    parts = str(stored or "").split("$")
    if len(parts) < 4 or parts[1] != "6":
        return False
    return hmac.compare_digest(sha512_crypt(password, parts[2]), str(stored))


# --------------------------------------------------------------------------
# who somebody is, and how they prove it

def is_service(user):
    """May a service ask this person for their password? Everybody could
    before there was a choice, so a record that does not say is a yes."""
    return user.get("service", True) is not False


def is_admin(user):
    return bool(user.get("admin"))


def has_totp(user):
    return bool(user.get("totp_secret")) and bool(user.get("totp_enabled"))


def signs_in_here(user):
    """May this person sign in to this UI at all: an administrator, or
    somebody let in as far as their own account."""
    return bool(user.get("enabled", True)) and \
        (is_admin(user) or user.get("self_service") is True)


def needs_second_factor(user):
    """An administrator whose password is also typed into services.

    That password travels in every request to every service that asks for
    one, and browsers remember it. It is not enough, alone, to open the UI
    that runs the cluster: until a second factor is on, such an account signs
    in to its own page and nothing else.
    """
    return is_admin(user) and is_service(user) and not has_totp(user)


def administers(user):
    return bool(user.get("enabled", True)) and is_admin(user) and not needs_second_factor(user)


def _pbkdf2(password, salt, iterations):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt),
                               int(iterations)).hex()


def _panel_current(user):
    """Does the stored digest belong to the password the user has now?

    It names the HAProxy hash it was made beside. A node on an older release
    (during a rolling upgrade) sets a password by replacing that hash and
    nothing else, and the digest left behind is then of the old password --
    which must stop working here the moment it stops working at the services.
    """
    panel = user.get("panel") or {}
    try:
        bytes.fromhex(panel.get("salt") or "zz")
    except (ValueError, TypeError):
        return False
    return bool(panel.get("hash")) and (panel.get("for_hash") or "") == (user.get("hash") or "")


def has_password(user):
    return bool(user.get("hash")) or _panel_current(user)


def set_password(user, password):
    """Both copies, made together so they can never be of different passwords."""
    crypt = sha512_crypt(password) if is_service(user) else ""
    salt = os.urandom(16).hex()
    user["hash"] = crypt
    user["panel"] = {"salt": salt, "hash": _pbkdf2(password, salt, PANEL_ITERATIONS),
                     "iterations": PANEL_ITERATIONS, "for_hash": crypt}


def check_password(user, password):
    """Is this the person's password? For a sign-in here."""
    if not isinstance(password, str) or not password:
        return False
    if _panel_current(user):
        panel = user["panel"]
        try:
            got = _pbkdf2(password, panel["salt"], panel.get("iterations") or PANEL_ITERATIONS)
        except (ValueError, TypeError, OverflowError):
            return False
        return hmac.compare_digest(got, str(panel["hash"]))
    return verify(password, user.get("hash"))


def waste_a_check(password):
    """The work of a check, for a name nobody has: an answer that comes back
    sooner for a name that does not exist tells a guesser which names do."""
    _pbkdf2(password if isinstance(password, str) else "", "00" * 16, PANEL_ITERATIONS)


def credential_stamp(user):
    """A tag for everything this person signs in with. A session carries it,
    and stops being one when it no longer matches: a password changed, a
    second factor added or taken away."""
    panel = user.get("panel") or {}
    return hashlib.sha256(json.dumps(
        [user.get("hash") or "", panel.get("hash") or "", panel.get("for_hash") or "",
         user.get("totp_secret") or "", bool(user.get("totp_enabled"))]).encode()).hexdigest()[:16]


def find_user(cfg, username):
    """By the name exactly as typed -- the same rule HAProxy applies."""
    for u in section(cfg)["users"]:
        if isinstance(u, dict) and u.get("username") == username:
            return u
    return None


def user_by_id(cfg, uid):
    for u in section(cfg)["users"]:
        if isinstance(u, dict) and uid and u.get("id") == uid:
            return u
    return None


def keep_accounts(current, incoming):
    """Users taken from a snapshot or a backup, as they may be taken.

    Who signs in, with what, and who administers is never read out of a file
    from the past: somebody who is here now keeps exactly the password,
    second factor and standing they have now, and somebody who is not comes
    back as a name with no password and no standing, to be given both again
    by whoever is restoring. Putting an old configuration back must not put
    an old password back with it, nor an administrator who was removed.
    """
    now = {u.get("id"): u for u in current or [] if isinstance(u, dict) and u.get("id")}
    out = []
    for u in incoming or []:
        if not isinstance(u, dict):
            continue
        u = {k: v for k, v in u.items()
             if k not in USER_SECRET_KEYS and k not in ("totp_enabled", "has_password", "needs_2fa")}
        u.setdefault("id", str(uuid.uuid4()))
        have = now.get(u["id"])
        if have:
            for k in USER_OWN_KEYS + ("admin", "service", "self_service", "enabled"):
                if k in have:
                    u[k] = have[k]
                else:
                    u.pop(k, None)
        else:
            u["hash"] = ""
            u["admin"] = False
            u["self_service"] = False
        out.append(u)
    return out


# --------------------------------------------------------------------------

def section(cfg):
    """The users and groups, whatever an older configuration was missing."""
    sec = cfg.setdefault("access", {})
    sec.setdefault("users", [])
    sec.setdefault("groups", [])
    return sec


def group_names(cfg, ids):
    """The names of the groups these ids refer to, in the order they are given.

    Ids that name nothing are dropped: a group that was deleted must not turn
    into an ACL nothing can ever satisfy.
    """
    by_id = {g.get("id"): g for g in section(cfg)["groups"]}
    return [by_id[i]["name"] for i in (ids or []) if i in by_id and by_id[i].get("name")]


def users_with_passwords(cfg):
    """The users HAProxy can actually check: enabled, with a hash, and let
    into services at all."""
    return [u for u in section(cfg)["users"]
            if u.get("enabled", True) and u.get("hash") and is_service(u)]


def admins_at_services(cfg):
    """Is anybody HAProxy checks also an administrator here?"""
    return any(is_admin(u) for u in users_with_passwords(cfg))


def render_userlist(cfg):
    """The userlist block, or nothing when there is nobody in it."""
    users = users_with_passwords(cfg)
    if not users:
        return []
    groups = section(cfg)["groups"]
    by_id = {g.get("id"): g for g in groups}
    lines = ["userlist %s" % USERLIST]
    for g in groups:
        if g.get("name"):
            lines.append("    group %s" % _sec(g["name"]))
    if admins_at_services(cfg):
        lines.append("    group %s" % ADMIN_GROUP)
    for u in users:
        mine = [_sec(by_id[i]["name"]) for i in (u.get("groups") or [])
                if i in by_id and by_id[i].get("name")]
        if is_admin(u):
            mine.append(ADMIN_GROUP)
        line = "    user %s password %s" % (_sec(u["username"]), u["hash"])
        if mine:
            line += " groups %s" % ",".join(mine)
        lines.append(line)
    lines.append("")
    return lines


def public(user):
    """A user as the UI sees it: everything except what they sign in with."""
    out = {k: v for k, v in user.items() if k not in USER_SECRET_KEYS}
    out["has_password"] = has_password(user)
    out["admin"] = is_admin(user)
    out["service"] = is_service(user)
    out["self_service"] = user.get("self_service") is True
    out["totp_enabled"] = has_totp(user)
    out["needs_2fa"] = needs_second_factor(user)
    out.setdefault("email", "")
    return out


def _actor():
    """(the signed-in user's id or "", whether this is the MCP server asking).

    Read from where the sign-in check left it, so this module need not know
    how sessions work."""
    env = request.environ
    return ((env.get("ham.session") or {}).get("uid") or ""), bool(env.get("ham.mcp"))


MCP_NO_ADMINS = ("administrators are managed in the UI, by an administrator: "
                 "the MCP server cannot create or change one")


def _account_fields(cfg, body, user, creating):
    """Check and set what the form says about one person. Returns an error
    message, or "" with `user` updated. The password is the caller's."""
    if "email" in body or creating:
        email = str(body.get("email") or "").strip()
        if email and not _EMAIL.match(email):
            return "that does not look like an email address"
        user["email"] = email
    if "admin" in body or creating:
        user["admin"] = bool(body.get("admin"))
    # Said, or it is no: something that adds people to the list for a service
    # (a script, the MCP server) has not thereby let them in here.
    if "self_service" in body or creating:
        user["self_service"] = body.get("self_service") is True
    return ""


def _check_name(name, what):
    name = (name or "").strip()
    if not name:
        return None, "%s is required" % what
    if not NAME_RE.match(name):
        return None, ("%s must start with a letter or digit and hold only letters, "
                      "digits, dots, dashes, underscores or @ -- HAProxy reads it "
                      "from a configuration line, and a browser sends it back" % what)
    return name, None


def used_by(cfg, group_id):
    """The pools that let this group in, by name."""
    return [b.get("name") or "?" for b in cfg["haproxy"]["backends"]
            if group_id in (b.get("auth_groups") or [])]


# --------------------------------------------------------------------------
# source addresses

def networks(text):
    """The valid networks in a one-per-line list, and the entries that are not.

    An address without a prefix is one host. What is malformed is returned
    separately rather than silently dropped, so the caller can choose: the
    wizard refuses the input, and the renderer leaves the bad entry out --
    which only ever narrows who gets in, never widens it.
    """
    good, bad = [], []
    for token in re.split(r"[\s,]+", text or ""):
        if not token:
            continue
        try:
            good.append(str(ipaddress.ip_network(token, strict=False)))
        except ValueError:
            bad.append(token)
    return good, bad


# --------------------------------------------------------------------------
# address lists
#
# A named set of networks, kept once and named from wherever it is wanted: a
# pool's allow-list, the networks that skip its sign-in, a condition. The
# point is the people whose address changes -- a user behind a home
# connection that gets a new address every few weeks is edited in one list,
# not in every service that lets them in.

def address_lists(cfg):
    return (cfg.get("haproxy") or {}).get("addresslists") or []


def check_list(item):
    """Refuse a list an entry of which is not a network, before it is stored.

    Raises ValueError with the entries. A list is where the typo would hide
    best: nothing on the service that names it shows the addresses.
    """
    _good, bad = networks(item.get("networks") or "")
    if bad:
        raise ValueError("not a network: %s -- one address or CIDR per line, "
                         "e.g. 192.168.0.0/16" % ", ".join(bad[:3]))


def list_networks(cfg, ids):
    """The networks of these lists, flattened, in the order they are given.

    A list that no longer exists contributes nothing, which can only narrow
    who gets in. Duplicates across lists are dropped: HAProxy would accept
    them, but the line gets long enough as it is.
    """
    by_id = {a.get("id"): a for a in address_lists(cfg)}
    good, bad = [], []
    for i in ids or []:
        g, b = networks((by_id.get(i) or {}).get("networks") or "")
        good.extend(n for n in g if n not in good)
        bad.extend(b)
    return good, bad


def list_names(cfg, ids):
    """The names of these lists, in the order given; ids that name nothing are dropped."""
    by_id = {a.get("id"): a for a in address_lists(cfg)}
    return [by_id[i]["name"] for i in (ids or []) if i in by_id and by_id[i].get("name")]


def known_lists(cfg, ids):
    """These ids, less any that name no list -- what a form is allowed to store."""
    known = {a.get("id") for a in address_lists(cfg)}
    return [i for i in (ids or []) if i in known]


# --------------------------------------------------------------------------
# users

@app.route("/api/access/users", methods=["GET", "POST"])
def api_access_users():
    with _lock:
        cfg = load_config()
        if request.method == "GET":
            return jsonify([public(u) for u in section(cfg)["users"]])
        body = request.get_json(force=True, silent=True) or {}
        name, err = _check_name(body.get("username") or body.get("name"), "The user name")
        if err:
            return jsonify({"error": err}), 400
        if any((u.get("username") or "").lower() == name.lower() for u in section(cfg)["users"]):
            return jsonify({"error": "there is already a user called \"%s\"" % name}), 400
        err = _own_login(cfg, name)
        if err:
            return jsonify({"error": err}), 400
        _uid, via_mcp = _actor()
        if via_mcp and body.get("admin"):
            return jsonify({"error": MCP_NO_ADMINS}), 403
        password = body.get("password") or ""
        if not isinstance(password, str) or len(password) < MIN_PASSWORD:
            return jsonify({"error": "the password must be at least %d characters"
                                     % MIN_PASSWORD}), 400
        user = {"id": str(uuid.uuid4()), "username": name, "name": name,
                "enabled": bool(body.get("enabled", True)),
                "groups": [g for g in (body.get("groups") or []) if isinstance(g, str)],
                "description": (body.get("description") or "").strip(),
                "service": bool(body.get("service", True))}
        err = _account_fields(cfg, body, user, True)
        if err:
            return jsonify({"error": err}), 400
        set_password(user, password)
        section(cfg)["users"].append(user)
        save_config(cfg)
        return jsonify(public(user))


def _own_login(cfg, name):
    """This node's own administrator login is tried first at the sign-in, so
    somebody else given the same name would be a second person behind one
    name -- in the log, and at the door."""
    own = (cfg["local"].get("admin") or {})
    if own.get("hash") and own.get("username") == name:
        return ("\"%s\" is this node's own administrator login -- choose another "
                "name for this person" % name)
    return ""


@app.route("/api/access/users/<uid>", methods=["PUT", "DELETE"])
def api_access_user(uid):
    with _lock:
        cfg = load_config()
        users = section(cfg)["users"]
        for i, u in enumerate(users):
            if u.get("id") != uid:
                continue
            me, via_mcp = _actor()
            body = {} if request.method == "DELETE" else \
                (request.get_json(force=True, silent=True) or {})
            if via_mcp and (is_admin(u) or body.get("admin") or body.get("reset_totp")):
                return jsonify({"error": MCP_NO_ADMINS}), 403
            if request.method == "DELETE":
                if me and me == uid:
                    return jsonify({"error": "that is the account you are signed in with -- "
                                             "another administrator has to remove it"}), 409
                users.pop(i)
                save_config(cfg)
                return jsonify({"ok": True})
            name, err = _check_name(body.get("username") or body.get("name") or u.get("username"),
                                    "The user name")
            if err:
                return jsonify({"error": err}), 400
            if any((o.get("username") or "").lower() == name.lower() and o.get("id") != uid
                   for o in users):
                return jsonify({"error": "there is already a user called \"%s\"" % name}), 400
            if name != u.get("username"):
                err = _own_login(cfg, name)
                if err:
                    return jsonify({"error": err}), 400
            password = body.get("password") or ""
            if password and (not isinstance(password, str) or len(password) < MIN_PASSWORD):
                return jsonify({"error": "the password must be at least %d characters"
                                         % MIN_PASSWORD}), 400
            enabled = bool(body.get("enabled", True))
            admin = bool(body["admin"]) if "admin" in body else is_admin(u)
            service = bool(body["service"]) if "service" in body else is_service(u)
            if me and me == uid and not (enabled and admin):
                # Nobody locks themselves out by accident this way round: the
                # node's own login would still open the door, but the person
                # at the keyboard may not have it.
                return jsonify({"error": "that is the account you are signed in with -- "
                                         "another administrator has to disable it or take "
                                         "its administrator standing away"}), 409
            if service and not is_service(u) and not password and not u.get("hash"):
                # HAProxy checks its own copy of the password, in its own
                # format, and there is no making one from the other.
                return jsonify({"error": "give a password to let this person sign in to "
                                         "services: the copy HAProxy checks is made when a "
                                         "password is set, and this account has none"}), 400
            if not service and is_service(u) and not password and u.get("hash") \
                    and not _panel_current(u):
                # All this person has is the copy HAProxy checks. Keeping it
                # would keep them signing in to services on a node that has
                # not been upgraded yet, which writes every hash it is given;
                # dropping it would leave them with no password at all.
                return jsonify({"error": "set a password as well: the only one this person "
                                         "has is the copy the services check, which goes when "
                                         "service sign-in is turned off"}), 400
            was = dict(u)
            err = _account_fields(cfg, body, u, False)
            if err:
                u.clear()
                u.update(was)
                return jsonify({"error": err}), 400
            u["username"] = u["name"] = name
            u["enabled"] = enabled
            u["groups"] = [g for g in (body.get("groups") or []) if isinstance(g, str)]
            u["description"] = (body.get("description") or "").strip()
            if not service and is_service(u) and _panel_current(u):
                # No service asks for it any more, so the copy for HAProxy
                # goes: it is the weaker of the two and the one written into
                # haproxy.cfg.
                u["hash"] = ""
                u["panel"]["for_hash"] = ""
            u["service"] = service
            # An empty password field leaves the password alone: it is the only
            # thing on this form nobody can read back, so it cannot be resent.
            if password:
                set_password(u, password)
            if body.get("reset_totp") is True:
                # A lost phone, put right by an administrator: the person
                # signs in with the password alone and enrols the new one.
                for key in ("totp_secret", "totp_enabled", "totp_recovery"):
                    u.pop(key, None)
            save_config(cfg)
            return jsonify(public(u))
        return jsonify({"error": "no such user"}), 404


# --------------------------------------------------------------------------
# groups

_RESERVED_GROUP = {
    "error": "that name is taken: it is how HAProxy is told which of the people it "
             "checks are administrators here"}


@app.route("/api/access/groups", methods=["GET", "POST"])
def api_access_groups():
    with _lock:
        cfg = load_config()
        if request.method == "GET":
            return jsonify(section(cfg)["groups"])
        body = request.get_json(force=True, silent=True) or {}
        name, err = _check_name(body.get("name"), "The group name")
        if err:
            return jsonify({"error": err}), 400
        if any((g.get("name") or "").lower() == name.lower() for g in section(cfg)["groups"]):
            return jsonify({"error": "there is already a group called \"%s\"" % name}), 400
        if name.lower() == ADMIN_GROUP:
            return jsonify(_RESERVED_GROUP), 400
        group = {"id": str(uuid.uuid4()), "name": name,
                 "description": (body.get("description") or "").strip()}
        section(cfg)["groups"].append(group)
        save_config(cfg)
        return jsonify(group)


@app.route("/api/access/groups/<gid>", methods=["PUT", "DELETE"])
def api_access_group(gid):
    with _lock:
        cfg = load_config()
        groups = section(cfg)["groups"]
        for i, g in enumerate(groups):
            if g.get("id") != gid:
                continue
            if request.method == "DELETE":
                # Deleting a group a service depends on would quietly widen or
                # close that service, depending on which way HAProxy read what
                # was left. Say what is in the way instead.
                where = used_by(cfg, gid)
                if where:
                    return jsonify({"error":
                                    "\"%s\" is what lets people into %s. Change %s first."
                                    % (g.get("name"), ", ".join(where),
                                       "that service" if len(where) == 1 else "those services")}), 409
                groups.pop(i)
                for u in section(cfg)["users"]:
                    u["groups"] = [x for x in (u.get("groups") or []) if x != gid]
                save_config(cfg)
                return jsonify({"ok": True})
            body = request.get_json(force=True, silent=True) or {}
            name, err = _check_name(body.get("name"), "The group name")
            if err:
                return jsonify({"error": err}), 400
            if any((o.get("name") or "").lower() == name.lower() and o.get("id") != gid
                   for o in groups):
                return jsonify({"error": "there is already a group called \"%s\"" % name}), 400
            if name.lower() == ADMIN_GROUP:
                return jsonify(_RESERVED_GROUP), 400
            g["name"] = name
            g["description"] = (body.get("description") or "").strip()
            save_config(cfg)
            return jsonify(g)
        return jsonify({"error": "no such group"}), 404
