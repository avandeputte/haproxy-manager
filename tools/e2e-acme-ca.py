#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Alex Van de Putte
"""The inside half of tools/e2e-acme-ca.sh: run in the node's container, it
drives the node through its own API and reads what acme.sh left on disk.

    python3 /e2e-acme-ca.py issue     certificates of every key type, new
    python3 /e2e-acme-ca.py renew     the same ones, not due and then due;
                                      then key types and names changed, a
                                      name the CA refuses, and a change of
                                      key type that fails half-way

The two phases may run on two images: `issue` on a released one and `renew`
on the one under test, over the same volumes -- an upgrade as a node gets it.
"""
import hashlib
import http.cookiejar
import json
import os
import pathlib
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

API = "http://127.0.0.1:%s/api" % os.environ.get("HAM_PORT", "8080")
ACME_HOME = pathlib.Path(os.environ.get("HAM_ACME_HOME", "/var/lib/acme.sh"))
CERT_DIR = pathlib.Path(os.environ.get("HAM_CERT_DIR", "/etc/haproxy/certs"))
STATE = pathlib.Path("/state")
ZONE = ".ham-e2e.example"

jar = http.cookiejar.MozillaCookieJar(str(STATE / "session.txt"))
try:
    jar.load(ignore_discard=True, ignore_expires=True)
except OSError:
    pass
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
fails = []


def ok(cond, msg):
    print(("  PASS  " if cond else "  FAIL  ") + msg, flush=True)
    if not cond:
        fails.append(msg)


def call(method, path, body=None):
    req = urllib.request.Request(API + path, method=method, headers={"Content-Type": "application/json"},
                                 data=None if body is None else json.dumps(body).encode())
    try:
        with opener.open(req, timeout=600) as r:
            text, code = r.read().decode(), r.status
    except urllib.error.HTTPError as e:
        text, code = e.read().decode(), e.code
    jar.save(ignore_discard=True, ignore_expires=True)
    try:
        return code, json.loads(text)
    except ValueError:
        return code, {"raw": text[:300]}


def why(res):
    """The end of what acme.sh said, for a check that failed."""
    said = [l for l in (res.get("log") or "").splitlines() if l.strip()]
    return "%s | %s" % (res.get("error") or "", " | ".join(said[-3:])[:300])


def deployed(name):
    """What HAProxy is given for a certificate: key size, serial, key, names."""
    pem = CERT_DIR / (name + ".pem")
    if not pem.exists():
        return {}
    def x509(*args):
        return subprocess.run(["openssl", "x509", "-in", str(pem), "-noout"] + list(args),
                              capture_output=True, text=True).stdout
    text = x509("-text")
    of_key = subprocess.run(["openssl", "pkey", "-in", str(pem), "-pubout"], capture_output=True, text=True).stdout
    return {"bits": int(re.search(r"Public-Key: \((\d+) bit\)", text)[1]),
            "serial": x509("-serial").strip(),
            "key": hashlib.sha256(x509("-pubkey").encode()).hexdigest()[:16],
            "names": sorted(re.findall(r"DNS:([^,\s]+)", text)),
            "pair": bool(of_key) and of_key == x509("-pubkey")}


def held_pair(name, key_type):
    """Whether the key in acme.sh's own folder is the certificate's there."""
    folder = conf_of(name, key_type).parent
    cer = subprocess.run(["openssl", "x509", "-in", str(folder / (name + ZONE + ".cer")), "-noout", "-pubkey"],
                         capture_output=True, text=True).stdout
    key = subprocess.run(["openssl", "pkey", "-in", str(folder / (name + ZONE + ".key")), "-pubout"],
                         capture_output=True, text=True).stdout
    return bool(cer) and cer == key


def change(name, **fields):
    """Save a certificate again with some of its fields changed."""
    body = {"name": name, "domains": name + ZONE, "account": state["account"], "challenge": state["challenge"],
            "key_type": state["certs"][name]["key_type"], "auto_renew": True}
    body.update(fields)
    code, c = call("PUT", "/acme/certificates/" + state["certs"][name]["id"], body)
    assert code == 200, (code, c)
    state["certs"][name]["key_type"] = body["key_type"]


def conf_of(name, key_type):
    main = name + ZONE
    return ACME_HOME / (main + ("_ecc" if key_type.startswith("ec") else "")) / (main + ".conf")


def make_due(name, key_type):
    p = conf_of(name, key_type)
    text, n = re.subn(r"^Le_NextRenewTime='?\d+'?$", "Le_NextRenewTime='%d'" % (time.time() - 60),
                      p.read_text(), flags=re.M)
    assert n == 1, "no renewal time in %s" % p
    p.write_text(text)


def create(name, key_type=None, domains=None):
    body = {"name": name, "domains": domains or name + ZONE, "account": state["account"],
            "challenge": state["challenge"], "auto_renew": True}
    if key_type:
        body["key_type"] = key_type
    code, c = call("POST", "/acme/certificates", body)
    assert code == 200 and c.get("id"), (code, c)
    state["certs"][name] = {"id": c["id"], "key_type": c.get("key_type") or "ec-256"}
    return c


def issue(name, force=False):
    code, res = call("POST", "/acme/issue/" + state["certs"][name]["id"], {"force": force})
    return res


def round_():
    """What the renewal timer does once a day: every certificate, no force."""
    code, r = call("POST", "/acme/renew", {})
    return r.get("results") or {}


def rule():
    """Whether this acme.sh refuses some key lengths without --force (3.1.8 on)."""
    return "_keylength_replacement" in (ACME_HOME / "acme.sh").read_text(errors="replace")


def version():
    return re.search(r"^VER=(\S+)", (ACME_HOME / "acme.sh").read_text(errors="replace"), re.M)[1]


phase = sys.argv[1]
try:
    state = json.loads((STATE / "state.json").read_text())
except OSError:
    state = {"certs": {}, "deployed": {}}
print("%s, on acme.sh %s%s" % (phase, version(), " (refuses some key lengths without --force)" if rule() else ""))

if phase == "issue":
    call("POST", "/setup", {"username": "admin", "password": "e2e-admin-password"})
    call("POST", "/setup/skip", {})
    code, acc = call("POST", "/acme/accounts", {
        "name": "test-ca", "ca": "custom", "server": "https://pebble:14000/dir",
        "ca_bundle": (STATE / "pebble.minica.pem").read_text(), "email": "ops@ham-e2e.example"})
    assert code == 200 and acc.get("id"), (code, acc)
    code, ch = call("POST", "/acme/challenges", {"name": "http", "method": "http01"})
    assert code == 200 and ch.get("id"), (code, ch)
    state.update(account=acc["id"], challenge=ch["id"])
    for name, kt, bits in (("p256", "ec-256", 256), ("p384", "ec-384", 384), ("rsa", "rsa-2048", 2048),
                           ("plain", None, None)):
        create(name, kt)
        res = issue(name)
        got = deployed(name)
        want = bits or (384 if state["certs"][name]["key_type"] == "ec-384" else 256)
        ok(res.get("ok") and got.get("bits") == want,
           "%s is issued, a %s-bit key: %s" % (name, want, got.get("bits") or why(res)))
        state["deployed"][name] = got
    res = round_()
    ok(all(r.get("ok") for r in res.values()) and len(res) == 4
       and all(deployed(n) == state["deployed"][n] for n in state["certs"]),
       "a round right after: every certificate is fine and none is fetched again")

elif phase == "renew":
    first = list(state["certs"])
    res = round_()
    ok(all(r.get("ok") for r in res.values()) and len(res) == len(first),
       "a round: every certificate is fine%s" % "".join(
           "\n          %s: %s" % (n, why(r)) for n, r in res.items() if not r.get("ok")))
    ok(all(deployed(n) == state["deployed"][n] for n in first), "none was fetched again: they are not due")

    for n in first:
        make_due(n, state["certs"][n]["key_type"])
    res = round_()
    ok(all(r.get("ok") for r in res.values()),
       "all of them due, a round renews them%s" % "".join(
           "\n          %s: %s" % (n, why(r)) for n, r in res.items() if not r.get("ok")))
    for n in first:
        was, now = state["deployed"][n], deployed(n)
        ok(now.get("serial") != was["serial"] and now.get("bits") == was["bits"] and now.get("key") == was["key"],
           "%s has a new certificate for the key it had, %s bits" % (n, now.get("bits")))
        state["deployed"][n] = now
    if rule():
        ok("only with --force. Added, because this certificate is due" in res["p256"].get("log", ""),
           "p256's log says --force was added, and why")
    res = round_()
    ok(all(r.get("ok") for r in res.values()) and all(deployed(n) == state["deployed"][n] for n in first),
       "the round after that fetches nothing")

    c = create("fresh")
    res = issue("fresh")
    ok(c.get("key_type") == "ec-384" and res.get("ok") and deployed("fresh").get("bits") == 384,
       "a new certificate with no key type chosen is ec-384: %s" % (deployed("fresh").get("bits") or why(res)))
    create("fresh256", "ec-256")
    res = issue("fresh256")
    ok(res.get("ok") and deployed("fresh256").get("bits") == 256,
       "a new one that asks for ec-256 gets it: %s" % (deployed("fresh256").get("bits") or why(res)))

    cid = state["certs"]["p256"]["id"]
    names = "p256%s www.p256%s" % (ZONE, ZONE)
    code, _ = call("PUT", "/acme/certificates/" + cid, {
        "name": "p256", "domains": names, "account": state["account"], "challenge": state["challenge"],
        "key_type": "ec-256", "auto_renew": True})
    res = issue("p256")
    got = deployed("p256")
    ok(code == 200 and res.get("ok") and got.get("names") == sorted(names.split()) and got.get("bits") == 256,
       "p256 given a second name is issued for both, without Force: %s" % (got.get("names") or why(res)))
    state["deployed"]["p256"] = got
    res = issue("p256")
    ok(res.get("ok") and deployed("p256") == got, "and not again when asked once more")

    # A key type changed after issue: the next plain issue fetches a
    # certificate for a key of the new type, in both directions.
    for name, first, then, bits in (("up", "ec-256", "ec-384", 384), ("down", "ec-384", "ec-256", 256)):
        create(name, first)
        issue(name)
        was = deployed(name)
        change(name, key_type=then)
        res = issue(name)
        got = deployed(name)
        ok(res.get("ok") and got.get("bits") == bits and got.get("pair") and got.get("key") != was.get("key"),
           "%s, changed from %s to %s, is issued with a new %s-bit key by a plain Issue: %s"
           % (name, first, then, bits, got.get("bits") if res.get("ok") else why(res)))
        res = issue(name)
        ok(res.get("ok") and deployed(name) == got, "and is left alone by the next")

    # A name the CA refuses (Pebble refuses blocked-domain.example). acme.sh
    # has written the names down by then, and would answer "not due" next time.
    create("nt", "ec-384")
    issue("nt")
    was = deployed("nt")
    change("nt", domains="nt%s nt.blocked-domain.example" % ZONE)
    res = issue("nt")
    ok(not res.get("ok") and deployed("nt") == was, "a second name the CA refuses: the issue fails, the deployed one stays")
    res = issue("nt")
    ok(not res.get("ok") and deployed("nt") == was,
       "asked again, it fails again: no success is reported for a certificate without the name")
    change("nt")
    res = issue("nt")
    got = deployed("nt")
    ok(res.get("ok") and got.get("names") == ["nt" + ZONE] and got.get("pair"),
       "the name taken off again, it is issued: %s" % (got.get("names") if res.get("ok") else why(res)))

    # A change of key type whose issue fails after acme.sh has made the new
    # key (a DNS hook that does not exist): the old pair stays deployed, and
    # the next issue fetches a certificate for the new key.
    code, broken = call("POST", "/acme/challenges", {"name": "broken-dns", "method": "dns01",
                                                     "dns_provider": "dns_nosuchhook"})
    assert code == 200 and broken.get("id"), (code, broken)
    create("kt", "ec-256")
    issue("kt")
    was = deployed("kt")
    change("kt", key_type="ec-384", challenge=broken["id"])
    res = issue("kt")
    ok(not res.get("ok") and held_pair("kt", "ec-384") is False,
       "a change of key type that fails half-way leaves acme.sh a new key and the old certificate")
    ok(deployed("kt") == was and was.get("pair"), "what is deployed is still the old key with its certificate")
    change("kt", key_type="ec-384")
    res = issue("kt")
    got = deployed("kt")
    ok(res.get("ok") and got.get("bits") == 384 and got.get("pair") and held_pair("kt", "ec-384"),
       "the challenge put right, a plain Issue deploys a 384-bit key with its own certificate: %s"
       % (got.get("bits") if res.get("ok") else why(res)))
    res = round_()
    ok(all(r.get("ok") for r in res.values()) and all(deployed(n).get("pair") for n in state["certs"]),
       "a last round: every certificate is fine, and every deployed key is its certificate's%s" % "".join(
           "\n          %s: %s" % (n, why(r)) for n, r in res.items() if not r.get("ok")))

    log = ACME_HOME / "acme.sh.log"
    refused = log.read_text(errors="replace").count("is no longer recommended") if log.exists() else 0
    ok(refused == 0, "acme.sh's own log has no refusal of a key length in it: %d" % refused)

(STATE / "state.json").write_text(json.dumps(state))
print("FAILED: %d" % len(fails) if fails else "all passed")
sys.exit(1 if fails else 0)
