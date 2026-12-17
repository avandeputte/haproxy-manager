#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Alex Van de Putte
"""The people on the user list signing in to this UI.

Until 2.7 the list held who a service may ask for a password, and the UI had
one login per node. Since then the list is also who may sign in here: an
administrator finds everything, anybody else their own account.

What is pinned, in the order it would hurt:

  * an installation carried over from before changes in nothing -- the node's
    own login, the sessions already open, the userlist HAProxy is given, and
    no "unapplied changes" lit by the upgrade itself;
  * nobody who was on the list before is let into this UI by the upgrade:
    that takes an administrator saying so, person by person;
  * somebody who is not an administrator reaches their own account and not
    one route more, swept over every route the application has;
  * a session is only as good as the list says now: removed, disabled, a new
    password, a second factor added or taken away, and it is over;
  * an administrator whose password also opens services needs a second
    factor, and their password is taken off the request before a server
    behind a service sees it;
  * the second factor follows the person to every node, without a sign-in
    becoming a change to what the nodes share;
  * nothing anybody signs in with is shown, exported, kept in History, or
    brought back from it.

    HAM_DATA_DIR=/tmp/x python3 tools/test-accounts.py
"""
import base64
import hashlib
import hmac
import json
import os
import pathlib
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
os.environ.setdefault("HAM_DATA_DIR", tempfile.mkdtemp(prefix="ham-accounts-"))
os.environ["HAM_DRY_RUN"] = "1"

import ham   # noqa: E402
from ham import access, auth, haproxy, twofactor   # noqa: E402
from ham.base import CONF_PATH, DATA_DIR   # noqa: E402
from ham.config import (HASH_FORMULA, HISTORY_DIR, config_hash, load_config,   # noqa: E402
                        save_config, shared_fingerprint, shared_view)

fails = []


def ok(cond, msg):
    print(("  PASS  " if cond else "  FAIL  ") + msg)
    if not cond:
        fails.append(msg)


ham.app.config["TESTING"] = True


def browser():
    return ham.app.test_client()


def sign_in(name, password, code=None):
    """A fresh browser, signed in (or not): (client, response)."""
    auth._login_fails.clear()
    c = browser()
    body = {"username": name, "password": password}
    if code is not None:
        body["code"] = code
    return c, c.post("/api/login", json=body)


def totp(secret, shift=0):
    return twofactor.hotp(secret, int(time.time() // 30) + shift)


def person(name):
    return access.find_user(load_config(), name)


def snaps():
    return sorted(p for p in HISTORY_DIR.glob("*.json"))


def put(who, uid, **changes):
    """Save a user's form as the page does: what was read, with the change."""
    rec = dict(next(u for u in who.get("/api/access/users").get_json() if u["id"] == uid), **changes)
    return who.put("/api/access/users/%s" % uid, json=rec)


def rev():
    return int(load_config()["_meta"].get("shared_rev") or 0)


def waiting_now():
    cur = load_config()
    return cur["_meta"]["applied_hash"] != config_hash(cur)


# ============================================================================
# An installation from before: written the way 2.6 wrote it, read by this.
# ============================================================================
ADMIN_PW, ALICE_PW, BOB_PW = "the-node-own-login", "alice-at-the-shop", "bob-at-the-shop"

old = load_config()
old["local"]["admin"] = dict(auth.hash_password(ADMIN_PW, iterations=240000),
                             username="root-admin", email="", updated="2026-11-01T00:00:00+00:00")
old["local"]["session_secret"] = "s" * 64
old["local"]["api_key"] = "the-peer-key"
old["local"].pop("totp_last", None)                  # 2.6 had no such thing
old["access"]["groups"] = [{"id": "g1", "name": "staff", "description": ""}]
old["access"]["users"] = [
    {"id": "u-alice", "username": "alice", "name": "alice", "enabled": True, "groups": ["g1"],
     "description": "", "hash": access.sha512_crypt(ALICE_PW)},
    {"id": "u-bob", "username": "bob", "name": "bob", "enabled": True, "groups": [],
     "description": "", "hash": access.sha512_crypt(BOB_PW)},
]
old["haproxy"]["backends"] = [{"id": "b1", "name": "shop", "enabled": True, "mode": "http",
                               "servers": [], "auth_enabled": True, "auth_groups": ["g1"],
                               "auth_realm": "The Shop"}]
old["_meta"]["applied_hash"] = config_hash(old, 2)   # applied, by the formula 2.6 used
old["_meta"]["applied_hash_formula"] = 2
old["_meta"]["setup_complete"] = True
DATA_DIR.mkdir(parents=True, exist_ok=True)
CONF_PATH.write_text(json.dumps(old, indent=2))

cfg = load_config()
ok(HASH_FORMULA == 3 and cfg["_meta"]["applied_hash"] == config_hash(cfg),
   "an installation that had nothing waiting has nothing waiting after the upgrade")
ok(cfg["local"].get("totp_last") == {}, "what 2.6 did not store is filled in")

text = haproxy.render_haproxy(cfg)
ok("user alice password $6$" in text and "user bob password $6$" in text,
   "the people HAProxy checked before are the people it checks now")
ok(access.ADMIN_GROUP not in text and "del-header Authorization" not in text,
   "and with no administrator among them, not a line is written that was not before")

c, r = sign_in("root-admin", ADMIN_PW)
ok(r.status_code == 200, "the node's own administrator signs in as before, "
                         "with a password stored at the cost it was stored at")
who = c.get("/api/whoami").get_json()
ok(who["authenticated"] and who["admin"] is True and who["kind"] == "local"
   and who["username"] == "root-admin" and who.get("version"),
   "and is who they were: the administrator, with everything")
raw = c.get_cookie(auth.SESSION_COOKIE).value
ok(len(base64.urlsafe_b64decode(raw).decode().split("|")) == 4,
   "their session is written the way it always was (name, expiry, lock, signature)")

# a session opened on 2.6, still in the browser when the node comes back on 2.7
exp = int(time.time()) + 3600
payload = "root-admin|%d|0" % exp
sig = hmac.new(("s" * 64).encode(), payload.encode(), hashlib.sha256).hexdigest()
carried = browser()
carried.set_cookie(auth.SESSION_COOKIE,
                   base64.urlsafe_b64encode(("%s|%s" % (payload, sig)).encode()).decode())
ok(carried.get("/api/status?brief=1").status_code == 200,
   "a session opened before the upgrade is still a session after it")

admin = c                      # the node's own administrator, from here on

# The node's first save on this release: the configuration is written back,
# and History gets the state it starts from.
save_config(load_config())
cur = load_config()
ok(cur["_meta"]["applied_hash"] == config_hash(cur) and cur["_meta"]["applied_hash_formula"] == 3,
   "the first save on the new release still leaves nothing waiting")
ok(len(snaps()) == 1 and "$6$" not in snaps()[0].read_text(),
   "and the snapshot it leaves holds nobody's hash")

r = admin.get("/api/access/users").get_json()
ok({u["username"]: (u["admin"], u["service"], u["self_service"], u["has_password"], u["totp_enabled"])
    for u in r}
   == {"alice": (False, True, False, True, False), "bob": (False, True, False, True, False)},
   "the people already on the list are what they were: let into services, and into nothing here")
_c, r = sign_in("alice", ALICE_PW)
ok(r.status_code == 401 and not _c.get("/api/whoami").get_json()["authenticated"],
   "so the upgrade lets none of them into this UI: a login several people share for a service "
   "is not suddenly one any of them can change")
_c, r = sign_in("alice", "not-her-password")
ok(r.status_code == 401 and r.get_json()["error"] == "invalid username or password",
   "and the answer does not say whether it was the password or the standing")
ok(text == haproxy.render_haproxy(load_config()).replace(
    haproxy.render_haproxy(load_config()).splitlines()[0], text.splitlines()[0]),
   "nor has anything changed in what HAProxy is given")
for name in ("u-alice", "u-bob"):
    put(admin, name, self_service=True)
ok(person("alice")["self_service"] is True and not waiting_now(),
   "an administrator lets them in, as far as their own account; nothing HAProxy serves changes")

# ============================================================================
# Somebody on the list signs in: their own account, and not one route more.
# ============================================================================
alice, r = sign_in("alice", ALICE_PW)
ok(r.status_code == 200, "somebody on the list signs in with the password the services ask for")
who = alice.get("/api/whoami").get_json()
ok(who["authenticated"] and who["admin"] is False and who["kind"] == "user"
   and who["username"] == "alice" and who["service"] is True,
   "whoami says who they are, and that they do not administer")
ok("version" not in who and "hostname" not in who and who["admin_username"] == "alice",
   "and tells them nothing about the node: not its name, its version or its administrator's")
parts = base64.urlsafe_b64decode(alice.get_cookie(auth.SESSION_COOKIE).value).decode().split("|")
ok(len(parts) == 6 and parts[3] == "u-alice",
   "their session names them by id and carries a tag of what they signed in with")

# what a release from before would make of that session after a downgrade
body = "|".join(parts[:-1])
as_2_6 = hmac.new(load_config()["local"]["session_secret"].encode(), body.encode(),
                  hashlib.sha256).hexdigest()
ok(not hmac.compare_digest(as_2_6, parts[-1]),
   "a release from before cannot verify it, so a downgrade cannot turn it into the administrator's")


def forged(body, named_key):
    cur = load_config()
    key = auth._session_key(cur, named_key)
    s = hmac.new(key, body.encode(), hashlib.sha256).hexdigest()
    b = browser()
    b.set_cookie(auth.SESSION_COOKIE, base64.urlsafe_b64encode(("%s|%s" % (body, s)).encode()).decode())
    return b.get("/api/status?brief=1").status_code


ok(forged("alice|%d|0" % exp, True) == 401,
   "the key that signs people's sessions does not sign one for the node's administrator")
ok(forged("alice|%d|0|u-alice|%s" % (exp, access.credential_stamp(person("alice"))), False) == 401,
   "nor the other way round")
ok(forged("alice|%d|0|u-alice" % exp, True) == 401 and
   forged("alice|%d|0|u-alice|x|y" % exp, True) == 401,
   "a session of any other shape is no session")

# Every route the application has, asked for by somebody who is not an
# administrator. The list of what is open to them is short and written down;
# everything else must refuse, including whatever is added after today.
swept = refused = 0
leaks = []
for rule in ham.app.url_map.iter_rules():
    if not rule.rule.startswith("/api/"):
        continue
    path = rule.rule
    for arg in rule.arguments:
        path = path.replace("<path:%s>" % arg, "x").replace("<%s>" % arg, "x")
    if "<" in path:
        path = path.split("<")[0] + "x"
    if path in auth.PUBLIC_PATHS or path in auth.OWN_ACCOUNT_PATHS:
        continue
    for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
        swept += 1
        resp = alice.open(path, method=method, json={})
        if resp.status_code == 403 and (resp.get_json(silent=True) or {}).get("own_account_only"):
            refused += 1
        elif path == "/api/sync/receive" and resp.status_code in (401, 403):
            refused += 1               # the API key or nothing, for anybody
        else:
            leaks.append("%s %s -> %s" % (method, path, resp.status_code))
ok(swept >= 100 and not leaks,
   "every other route refuses them (%d swept%s)" % (swept, "" if not leaks else
                                                    "; OPEN: " + ", ".join(leaks[:6])))
ok(alice.get("/api/whoami").get_json()["authenticated"], "and the sweep changed nothing for them")
ok(load_config()["access"]["users"][0]["username"] == "alice" and len(load_config()["access"]["users"]) == 2,
   "nor for anybody else")

nobody = browser()
ok(nobody.get("/api/access/users").status_code == 401 and
   nobody.post("/api/password", json={"email": "x@y.zz"}).status_code == 401,
   "and nobody at all is still nobody")

# ============================================================================
# Their own account
# ============================================================================
shared_rev = rev()
history = len(snaps())
r = alice.post("/api/password", json={"email": "alice@example.org", "theme": "dark", "language": ""})
ok(r.status_code == 200 and r.get_json()["email"] == "alice@example.org"
   and person("alice")["email"] == "alice@example.org" and person("alice")["theme"] == "dark",
   "they set their own email address and appearance")
cur = load_config()
ok(rev() == shared_rev + 1,
   "which is a change to what the nodes share, so it reaches the others")
ok(cur["_meta"]["applied_hash"] == config_hash(cur),
   "but not one HAProxy serves: nothing is left waiting for an Apply")
ok(len(snaps()) == history, "and not one History keeps: it is theirs, not the configuration's")

ok(alice.post("/api/password", json={"email": "not-an-address"}).status_code == 400,
   "an email address has to look like one")
ok(alice.post("/api/password", json={"username": "root"}).status_code == 400
   and person("alice")["username"] == "alice",
   "their name is not theirs to change")

applied = []
real_apply = auth._apply_password
auth._apply_password = lambda name: applied.append(name)

r = alice.post("/api/password", json={"current": "wrong-guess", "new": "alice-new-password"})
ok(r.status_code == 401 and access.check_password(person("alice"), ALICE_PW),
   "a new password takes the current one")
ok(alice.post("/api/password", json={"current": ALICE_PW, "new": "short"}).status_code == 400,
   "and has to be eight characters")
before = person("alice")["hash"]
r = alice.post("/api/password", json={"current": ALICE_PW, "new": "alice-new-password"})
ok(r.status_code == 200 and r.get_json()["services"] == "applying" and applied == ["alice"],
   "with nothing else waiting, the new password is put in front of the services at once")
time.sleep(0.05)
them = person("alice")
ok(them["hash"] != before and access.verify("alice-new-password", them["hash"]),
   "the copy HAProxy checks is the new password's")
ok(them["panel"]["iterations"] == 600000 and them["panel"]["for_hash"] == them["hash"]
   and access.check_password(them, "alice-new-password") and not access.check_password(them, ALICE_PW),
   "and so is this application's own digest, at the cost OWASP asks for")
ok(alice.get("/api/whoami").get_json()["authenticated"],
   "the browser that changed it stays signed in")
_c, r = sign_in("alice", ALICE_PW)
ok(r.status_code == 401, "the old password no longer signs in")
_c, r = sign_in("alice", "alice-new-password")
ok(r.status_code == 200, "the new one does")
ALICE_PW = "alice-new-password"

# something an administrator has not applied yet is waiting
cur = load_config()
cur["haproxy"]["backends"].append({"id": "b2", "name": "half-made", "enabled": True,
                                   "mode": "http", "servers": []})
save_config(cur)
applied.clear()
r = alice.post("/api/password", json={"current": ALICE_PW, "new": "alice-third-password"})
ok(r.status_code == 200 and r.get_json()["services"] == "waiting" and not applied,
   "with an administrator's change waiting, theirs waits too: a password change must not be "
   "what puts somebody's half-made service into service")
ok("administrator" in r.get_json()["note"], "and they are told so")
ALICE_PW = "alice-third-password"
cur = load_config()
cur["haproxy"]["backends"] = cur["haproxy"]["backends"][:1]
cur["_meta"]["applied_hash"] = config_hash(cur)
save_config(cur)
auth._apply_password = real_apply

# on a passive node
real_ro = auth.readonly_state
auth.readonly_state = lambda cfg: (True, "This node is passive.")
r = alice.post("/api/password", json={"email": "elsewhere@example.org"})
ok(r.status_code == 409 and r.get_json().get("read_only")
   and person("alice")["email"] == "alice@example.org",
   "on a passive node their account is not changed: it is part of what the nodes share")
ok(alice.post("/api/2fa/setup", json={}).status_code == 409,
   "and neither is their second factor")
ok(alice.get("/api/whoami").get_json()["account_readonly"],
   "which their page is told up front")
auth.readonly_state = real_ro

# ============================================================================
# Administrators
# ============================================================================
r = admin.post("/api/access/users", json={"username": "carol", "password": "carol-runs-things",
                                          "admin": True, "service": False,
                                          "email": "carol@example.org"})
carol_rec = r.get_json()
ok(r.status_code == 200 and carol_rec["admin"] is True and carol_rec["service"] is False
   and carol_rec["needs_2fa"] is False,
   "an administrator who signs in to no service is added")
stored = person("carol")
ok(stored["hash"] == "" and stored["panel"]["hash"] and stored["panel"]["for_hash"] == "",
   "no copy of her password is made for HAProxy")
text = haproxy.render_haproxy(load_config())
ok("user carol" not in text and access.ADMIN_GROUP not in text,
   "and she is not in the list HAProxy is given")

carol, r = sign_in("carol", "carol-runs-things")
who = carol.get("/api/whoami").get_json()
ok(r.status_code == 200 and who["admin"] is True and who["kind"] == "user" and who.get("version"),
   "she signs in and is an administrator")
ok(carol.get("/api/status?brief=1").status_code == 200
   and carol.get("/api/access/users").status_code == 200,
   "with everything open to her")

# Every route an administrator can read, and what is in the answers. The
# generated haproxy.cfg is left out: it is the file itself, and holds the
# hashes HAProxy checks by design.
stored = person("carol")
needles = [stored["panel"]["hash"], stored["panel"]["salt"], person("alice")["hash"],
           person("alice")["panel"]["hash"]]
found = []
for rule in ham.app.url_map.iter_rules():
    if "GET" not in rule.methods or not rule.rule.startswith("/api/"):
        continue
    path = rule.rule
    for arg in rule.arguments:
        path = path.replace("<path:%s>" % arg, "x").replace("<%s>" % arg, "x")
    if path in ("/api/export/haproxy.cfg", "/api/preview"):
        continue
    body = carol.get(path).get_data().decode("utf-8", "replace")
    if any(n in body for n in needles):
        found.append(path)
ok(not found, "nothing an administrator can read holds what anybody signs in with%s"
   % ("" if not found else ": " + ", ".join(found)))
ok(carol.get("/api/sync/pull").status_code == 403
   and browser().get("/api/sync/pull", headers={"X-API-Key": "the-peer-key"}).status_code == 200,
   "the whole shared configuration is handed to a node with the API key, and to no session")

listing = json.dumps(carol.get("/api/access/users").get_json())
secrets = [stored["panel"]["hash"], stored["panel"]["salt"], person("alice")["hash"]]
ok(not any(s in listing for s in secrets) and '"panel"' not in listing and '"hash"' not in listing
   and "totp_secret" not in listing and "totp_recovery" not in listing,
   "the list an administrator reads carries nothing anybody signs in with")

# an administrator whose password is also typed into services
r = carol.post("/api/access/users", json={"username": "dave", "password": "dave-does-both-jobs",
                                          "admin": True, "groups": ["g1"]})
ok(r.status_code == 200 and r.get_json()["needs_2fa"] is True,
   "an administrator who also signs in to services is marked as needing a second factor")
text = haproxy.render_haproxy(load_config())
ok("    group %s" % access.ADMIN_GROUP in text
   and "user dave password $6$" in text
   and [ln for ln in text.splitlines() if ln.strip().startswith("user dave ")][0]
   .endswith("groups staff,%s" % access.ADMIN_GROUP),
   "HAProxy is told he is one of the administrators it checks")
want = "    http-request del-header Authorization if { http_auth_group(%s) %s }" % (
    access.USERLIST, access.ADMIN_GROUP)
lines = text.splitlines()
at = [i for i, ln in enumerate(lines) if ln.startswith("    http-request auth realm")]
ok(len(at) == 1 and lines[at[0] + 1] == want,
   "and takes his password off the request once it has checked it, so the servers behind a "
   "service are never handed the password that opens this UI")
ok(not [ln for ln in lines if ln.strip().startswith("user alice ") and access.ADMIN_GROUP in ln],
   "only an administrator's: anybody else's header goes on as it always has")

dave, r = sign_in("dave", "dave-does-both-jobs")
who = dave.get("/api/whoami").get_json()
ok(r.status_code == 200 and who["admin"] is False and who["needs_2fa"] is True,
   "until he has one he signs in to his own account")
ok(dave.get("/api/status?brief=1").status_code == 403, "and to nothing else")

r = dave.post("/api/2fa/setup", json={})
secret = r.get_json()["secret"]
ok(r.status_code == 200 and "dave" in r.get_json()["uri"],
   "he starts enrolling a phone; the label names him")
ok(dave.post("/api/2fa/enable", json={"secret": secret, "code": totp(secret),
                                       "password": "not-his-password"}).status_code == 401,
   "turning it on takes his password")
shared_rev = rev()
r = dave.post("/api/2fa/enable", json={"secret": secret, "code": totp(secret),
                                       "password": "dave-does-both-jobs"})
recovery = r.get_json().get("recovery") or []
ok(r.status_code == 200 and len(recovery) == 8, "the phone proves itself and he is given recovery codes")
them = person("dave")
ok(them["totp_enabled"] and them["totp_secret"] == secret and len(them["totp_recovery"]) == 8
   and "totp_last" not in them,
   "the second factor is kept with him, in what the nodes share: every node will ask")
who = dave.get("/api/whoami").get_json()
ok(who["admin"] is True and who["needs_2fa"] is False and dave.get("/api/status?brief=1").status_code == 200,
   "and the same browser is now an administrator's, without signing in again")

_c, r = sign_in("dave", "dave-does-both-jobs")
ok(r.status_code == 401 and r.get_json().get("totp_required"),
   "his next sign-in asks for the code")
# the code he enrolled with is spent on this node; the next step's is not
code = totp(secret, 1)
shared_rev = rev()
fp = shared_fingerprint(load_config())
d2, r = sign_in("dave", "dave-does-both-jobs", code)
ok(r.status_code == 200, "with it, he is in")
cur = load_config()
ok(rev() == shared_rev and shared_fingerprint(cur) == fp
   and cur["local"]["totp_last"].get(them["id"]),
   "and signing in changed nothing the nodes share: which code was used is this node's to remember")
_c, r = sign_in("dave", "dave-does-both-jobs", code)
ok(r.status_code == 401 and not r.get_json().get("ok"), "the same code does not work twice")

# a recovery code, on a passive node and then where it can be crossed off
auth.readonly_state = lambda cfg: (True, "This node is passive.")
_c, r = sign_in("dave", "dave-does-both-jobs", recovery[0])
ok(r.status_code == 401 and r.get_json().get("totp_required") and len(person("dave")["totp_recovery"]) == 8,
   "a recovery code is not accepted on a passive node, which could cross it off for itself alone")
auth.readonly_state = real_ro
_c, r = sign_in("dave", "dave-does-both-jobs", recovery[0])
ok(r.status_code == 200 and len(person("dave")["totp_recovery"]) == 7,
   "on the node that holds the virtual IP it works, once")
_c, r = sign_in("dave", "dave-does-both-jobs", recovery[0])
ok(r.status_code == 401, "and only once")
ok(d2.get("/api/status?brief=1").status_code == 200,
   "a recovery code being used up does not sign his other browser out")

# ============================================================================
# A session is only as good as the list says now
# ============================================================================
erin_pw = "erin-also-runs-things"
r = carol.post("/api/access/users", json={"username": "erin", "password": erin_pw,
                                          "admin": True, "service": False, "self_service": True})
erin_id = r.get_json()["id"]
erin, r = sign_in("erin", erin_pw)
ok(erin.get("/api/status?brief=1").status_code == 200, "another administrator signs in")


ok(put(carol, erin_id, admin=False).status_code == 200
   and erin.get("/api/status?brief=1").status_code == 403
   and erin.get("/api/whoami").get_json()["admin"] is False,
   "her standing is taken away, and the browser she has open stops being an administrator's "
   "at its next request")
ok(put(carol, erin_id, admin=True).status_code == 200
   and erin.get("/api/status?brief=1").status_code == 200, "given back, it is one again")
ok(put(carol, erin_id, admin=False, self_service=False).status_code == 200
   and erin.get("/api/whoami").get_json()["authenticated"] is False,
   "an administrator who is let in as nothing else is signed out when the standing goes")
put(carol, erin_id, admin=True, self_service=True)
erin, r = sign_in("erin", erin_pw)
ok(put(carol, erin_id, enabled=False).status_code == 200
   and erin.get("/api/status?brief=1").status_code == 401, "disabled, she is signed out")
a3, _r = sign_in("alice", ALICE_PW)
ok(put(carol, "u-alice", self_service=False).status_code == 200
   and not a3.get("/api/whoami").get_json()["authenticated"]
   and sign_in("alice", ALICE_PW)[1].status_code == 401,
   "somebody no longer let in here is signed out, and cannot sign in")
ok(put(carol, "u-alice", self_service=True).status_code == 200
   and sign_in("alice", ALICE_PW)[1].status_code == 200, "let in again, they can")
_c, r = sign_in("erin", erin_pw)
ok(r.status_code == 401, "and cannot sign in")
put(carol, erin_id, enabled=True)
erin, r = sign_in("erin", erin_pw)
ok(put(carol, erin_id, password="erin-new-password").status_code == 200
   and erin.get("/api/status?brief=1").status_code == 401,
   "a password set for her by somebody else ends the session opened with the old one")
erin, r = sign_in("erin", "erin-new-password")
ok(put(carol, erin_id, username="erin2").status_code == 200
   and erin.get("/api/status?brief=1").status_code == 401, "so does being renamed")
put(carol, erin_id, username="erin")
erin, r = sign_in("erin", "erin-new-password")
ok(erin.delete("/api/access/users/%s" % erin_id, json={}).status_code == 409
   and put(erin, erin_id, enabled=False).status_code == 409
   and put(erin, erin_id, admin=False).status_code == 409 and person("erin")["admin"],
   "nobody removes, disables or demotes the account they are signed in with")
ok(carol.delete("/api/access/users/%s" % erin_id, json={}).status_code == 200
   and erin.get("/api/status?brief=1").status_code == 401,
   "removed by another administrator, she is out at the next request")

# an administrator takes a lost phone off
dave_id = person("dave")["id"]
ok(put(carol, dave_id, reset_totp=True).status_code == 200 and not access.has_totp(person("dave")),
   "an administrator removes somebody's second factor: the lost phone")
ok(d2.get("/api/status?brief=1").status_code == 401,
   "which ends the sessions opened with it")
dave, r = sign_in("dave", "dave-does-both-jobs")
ok(r.status_code == 200 and dave.get("/api/whoami").get_json()["needs_2fa"] is True
   and dave.get("/api/status?brief=1").status_code == 403,
   "he signs in with the password alone -- to his own account, until a new phone is enrolled")

# ============================================================================
# The rules of the list
# ============================================================================
r = carol.post("/api/access/users", json={"username": "root-admin", "password": "some-password-1"})
ok(r.status_code == 400 and "own administrator" in r.get_json()["error"],
   "nobody is given the name of the node's own administrator")
ok(carol.post("/api/access/groups", json={"name": access.ADMIN_GROUP}).status_code == 400,
   "and no group the name HAProxy knows the administrators by")
ok(put(carol, carol_rec["id"], service=True).status_code == 400 and person("carol")["hash"] == "",
   "letting somebody into services takes a password: the copy HAProxy checks cannot be made "
   "from the other")
bob_id = person("bob")["id"]
ok(put(carol, bob_id, service=False).status_code == 400 and person("bob")["hash"],
   "taking somebody out of services who only has that copy takes one too, or they would be "
   "left with none")
ok(put(carol, bob_id, service=False, password="bob-new-password-1").status_code == 200
   and person("bob")["hash"] == "" and "user bob" not in haproxy.render_haproxy(load_config()),
   "with one, the copy for HAProxy goes and he is out of the list it is given")
_c, r = sign_in("bob", "bob-new-password-1")
ok(r.status_code == 200, "he still signs in here")
ok(put(carol, bob_id, service=True, password="bob-new-password-2").status_code == 200
   and access.verify("bob-new-password-2", person("bob")["hash"]),
   "and is let back into services with a password")
ok(put(carol, bob_id, email="nope").status_code == 400, "an administrator's typo in an email is caught")

# a node still on 2.6 sets a password: it replaces the hash and knows of no digest
cur = load_config()
b = access.user_by_id(cur, bob_id)
b["hash"] = access.sha512_crypt("set-by-an-older-node")
save_config(cur)
_c, r = sign_in("bob", "bob-new-password-2")
ok(r.status_code == 401,
   "a password replaced by a node on an older release stops working here as well")
_c, r = sign_in("bob", "set-by-an-older-node")
ok(r.status_code == 200, "and the one it set works, though that node made no digest for it")

# MCP
mcp = browser()
mcp.environ_base["ham.mcp"] = "test-client"
ok(mcp.post("/api/access/users", json={"username": "mallory", "password": "mallory-password",
                                       "admin": True}).status_code == 403
   and person("mallory") is None, "the MCP server cannot make an administrator")
ok(mcp.put("/api/access/users/%s" % carol_rec["id"],
           json={"username": "carol", "password": "taken-over-by-mcp"}).status_code == 403
   and access.check_password(person("carol"), "carol-runs-things"),
   "nor change one -- a password set for an administrator is a way in")
ok(mcp.delete("/api/access/users/%s" % carol_rec["id"]).status_code == 403,
   "nor remove one")
ok(mcp.put("/api/access/users/%s" % bob_id, json={"username": "bob", "admin": True}).status_code == 403
   and not person("bob").get("admin"), "nor promote anybody")
ok(mcp.post("/api/access/users", json={"username": "visitor", "password": "visitor-password"}).status_code == 200
   and person("visitor")["admin"] is False,
   "somebody for the services, it still adds")
ok(person("visitor")["self_service"] is False and sign_in("visitor", "visitor-password")[1].status_code == 401,
   "and adding somebody for the services has not let them in here: that has to be said")

# unknown and disabled names
_c, r = sign_in("nobody-by-this-name", "whatever-password")
ok(r.status_code == 401, "a name nobody has does not sign in")
ok(carol.get("/api/status?brief=1").status_code == 200, "carol is still signed in through all of that")

# ============================================================================
# What HAProxy serves, and what waits for an Apply
# ============================================================================
cur = load_config()
cur["_meta"]["applied_hash"] = config_hash(cur)
save_config(cur)


def waiting():
    cur = load_config()
    return cur["_meta"]["applied_hash"] != config_hash(cur)


put(carol, carol_rec["id"], email="carol@elsewhere.example")
ok(not waiting(), "an email address changed by an administrator leaves nothing to apply")
dave.post("/api/2fa/setup", json={})
ok(not waiting(), "neither does anything about a second factor")
put(carol, bob_id, groups=["g1"])
ok(waiting(), "a group does: it decides which services let him in")
cur = load_config()
cur["_meta"]["applied_hash"] = config_hash(cur)
save_config(cur)
put(carol, dave_id, admin=False)
ok(waiting(), "and so does who is an administrator, among the people HAProxy checks")
put(carol, dave_id, admin=True)

# ============================================================================
# History and backups: nothing anybody signs in with, in or out
# ============================================================================
before = len(snaps())
put(carol, bob_id, description="in the warehouse")
ok(len(snaps()) == before + 1, "what an administrator changes about somebody is in History")
newest = json.loads(snaps()[-1].read_text())
ok(newest.get("by") == "carol", "with who changed it")
kept = json.dumps(newest["view"])
ok("$6$" not in kept and '"panel"' not in kept and "totp_secret" not in kept
   and "totp_recovery" not in kept and "@" not in json.dumps(newest["view"]["access"]["users"]),
   "and without what is theirs: no hash, no digest, no second factor, no email address")
r = carol.get("/api/history").get_json()
ok(r["snapshots"][0]["by"] == "carol" and r["snapshots"][0]["current"] is True,
   "the list says who, and knows the newest is the current state")
bob2, _r = sign_in("bob", "set-by-an-older-node")
bob2.post("/api/password", json={"email": "bob@example.org"})
r = carol.get("/api/history").get_json()
ok(len(snaps()) == before + 1 and r["snapshots"][0]["current"] is True,
   "what somebody changes about themselves is not, and does not make the current state look stale")

# a snapshot from 2.6: the whole view, hashes and all
old_view = json.loads(json.dumps(shared_view(load_config())))
legacy = HISTORY_DIR / "20261101-000000-000000-r1.json"
legacy.write_text(json.dumps({"at": "2026-11-01T00:00:00+00:00", "rev": 1,
                              "fp": shared_fingerprint(load_config()), "view": old_view}))
d = carol.get("/api/history/%s/diff" % legacy.name).get_json()
ok(d["ok"] and d["parts"] == [],
   "a snapshot kept by an older release, hashes and all, compares as what it is: no difference")

# now things move on: frank is added, alice's password changes, dave gets a phone,
# visitor is removed -- and then the old state is put back
snapshot_users = {u["username"] for u in old_view["access"]["users"]}
carol.post("/api/access/users", json={"username": "frank", "password": "frank-password-1"})
alice2, _r = sign_in("alice", ALICE_PW)
auth._apply_password = lambda name: None
alice2.post("/api/password", json={"current": ALICE_PW, "new": "alice-after-the-snapshot"})
auth._apply_password = real_apply
visitor_id = person("visitor")["id"]
carol.delete("/api/access/users/%s" % visitor_id, json={})
put(carol, bob_id, admin=True, service=False, password="bob-promoted-since")
# the legacy snapshot says: alice has her older password, bob is no administrator,
# visitor exists with a password, frank does not exist
r = carol.post("/api/history/%s/restore" % legacy.name, json={})
ok(r.status_code == 200 and r.get_json().get("changed"), "an older state is put back")
ok(carol.get("/api/status?brief=1").status_code == 200,
   "the administrator who did it is still signed in")
ok(access.check_password(person("alice"), "alice-after-the-snapshot")
   and not access.check_password(person("alice"), ALICE_PW),
   "nobody's password goes back with it")
ok(person("bob")["admin"] is True and access.check_password(person("bob"), "bob-promoted-since"),
   "nor who is an administrator, nor how they sign in")
ok(person("frank") is None, "somebody added since is gone again, as the state says")
v = person("visitor")
ok(v is not None and not access.has_password(v) and not v.get("admin") and not v.get("panel")
   and not v.get("self_service"),
   "and somebody removed since comes back as a name: no password until one is set")
_c, r = sign_in("visitor", "visitor-password")
ok(r.status_code == 401, "so the password they had does not come back to life")
ALICE_PW = "alice-after-the-snapshot"

# backups
r = carol.get("/api/export/config")
backup = json.loads(r.get_data(as_text=True))
dumped = json.dumps(backup)
ok("$6$" not in dumped and '"panel"' not in dumped and "totp_secret" not in dumped
   and "totp_recovery" not in dumped,
   "a backup carries nothing anybody signs in with")
tampered = json.loads(dumped)
for u in tampered["config"]["access"]["users"]:
    u["admin"] = True
    u["enabled"] = True
    u["self_service"] = True
tampered["config"]["access"]["users"].append(
    {"id": "u-new", "username": "newcomer", "name": "newcomer", "admin": True, "enabled": True,
     "self_service": True,
     "groups": [], "hash": access.sha512_crypt("smuggled-in"),
     "panel": dict(person("carol")["panel"])})
r = carol.post("/api/import/config", json=tampered)
ok(r.status_code == 200, "a backup is restored")
ok(person("alice").get("admin") is not True and access.check_password(person("alice"), ALICE_PW),
   "the people already here keep their password and their standing, whatever the file says")
n = person("newcomer")
ok(n is not None and n["admin"] is False and n["self_service"] is False and not access.has_password(n),
   "and somebody the file brings is no administrator, is not let in here and has no password, "
   "whatever the file says")
ok(person("visitor").get("self_service") is not True,
   "nor is anybody already here let in by it")
ok(carol.get("/api/status?brief=1").status_code == 200, "carol is still signed in")

# ============================================================================
# From another node
# ============================================================================
# A node on 2.6 that holds the virtual IP pushes: the same people, changed by it
# (it keeps the fields it does not know), plus one it created -- hash only.
view = json.loads(json.dumps(shared_view(load_config())))
view["access"]["users"].append({"id": "u-old", "username": "made-on-2-6", "name": "made-on-2-6",
                                "enabled": True, "groups": [], "description": "",
                                "hash": access.sha512_crypt("made-on-the-old-node")})
rev = rev() + 5
peer = browser()
r = peer.post("/api/sync/receive", headers={"X-API-Key": "the-peer-key"},
              json={"config": view, "rev": rev, "source": "old-node", "version": "2.6.2",
                    "fp": "x", "ts": time.time()})
ok(r.status_code == 200 and (r.get_json() or {}).get("node"),
   "a configuration pushed by a node on the older release is taken")
_c, r = sign_in("made-on-2-6", "made-on-the-old-node")
ok(r.status_code == 401, "somebody that node created is on the list for the services, and not let in here")
put(carol, "u-old", self_service=True)
_c, r = sign_in("made-on-2-6", "made-on-the-old-node")
ok(r.status_code == 200 and _c.get("/api/whoami").get_json()["admin"] is False,
   "let in, they sign in with the password that node gave them, to their own account")
ok(carol.get("/api/status?brief=1").status_code == 200
   and access.check_password(person("alice"), ALICE_PW),
   "and everybody else is who they were")
ok("user made-on-2-6 password $6$" in haproxy.render_haproxy(load_config()),
   "the newcomer is in the list HAProxy is given, as on the node that made them")

# ============================================================================
# The node's own administrator is untouched by all of it
# ============================================================================
ok(admin.get("/api/status?brief=1").status_code == 200,
   "the node's own administrator is still signed in")
_c, r = sign_in("root-admin", ADMIN_PW)
ok(r.status_code == 200, "and still signs in")
r = admin.post("/api/password", json={"username": "root-admin", "current": ADMIN_PW,
                                      "new": "the-node-own-login-2"})
rec = load_config()["local"]["admin"]
ok(r.status_code == 200 and rec["iterations"] == 600000 and auth.verify_password("the-node-own-login-2", rec),
   "changing that password works as before, and stores it at today's cost")
ok(carol.get("/api/status?brief=1").status_code == 401,
   "which, as before, signs everybody on this node out")
_c, r = sign_in("carol", "carol-runs-things")
ok(r.status_code == 200, "and they sign in again")

print()
if fails:
    print("%d FAILED" % len(fails))
    for f in fails:
        print("  - " + f)
    sys.exit(1)
print("all passed")
