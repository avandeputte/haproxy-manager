#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Alex Van de Putte
"""What acme.sh has to be told with --force, and what must never be deployed.

    python3 tools/test-acme-force.py

acme.sh --issue answers "not due" for a certificate it holds, whatever state
that certificate is in, and 3.1.8 refuses ec-256 -- what every certificate
made here before then was stored as -- unless forced. Pinned here:

- with an acme.sh that has no such rule, a certificate that is in step is run
  exactly as before, not one argument more;
- with one that has it, a certificate that is not due is not put to acme.sh
  at all, and one that is due, new or renamed is run once, with --force;
- a key type changed after issue is issued anew by the next plain run, and a
  name the CA refused is asked for again rather than reported as fine;
- an issue that fails after the new key was made leaves the deployed
  certificate alone, and the next run fetches one for that key;
- a key that is not the certificate's is never deployed, however it came to
  be there;
- a run is not forced twice for the same names and key type;
- the rule is found in the script, and where it is not, learned from the
  refusal;
- a new certificate is ec-384 unless it says otherwise, while a stored one
  without a key type stays the ec-256 it was issued as.

The stand-in acme.sh does what the real one does in the order it does it:
the "not due" test, the names written down, the key made, and only then the
CA -- with real keys and certificates, so that "belongs" is openssl's word.
tools/e2e-acme-ca.sh runs the real acme.sh against a real ACME server.
"""
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
os.environ["HAM_DATA_DIR"] = tempfile.mkdtemp(prefix="ham-force-")
D = os.environ["HAM_DATA_DIR"]
os.environ["HAM_CERT_DIR"] = os.path.join(D, "certs")
os.environ["HAM_ERROR_DIR"] = os.path.join(D, "error-pages")
os.environ["HAM_ACME_HOME"] = os.path.join(D, "acme")
os.environ["HAM_ACME_SH"] = os.path.join(D, "acme.sh")
os.environ["HAM_DRY_RUN"] = "1"
HOME = pathlib.Path(os.environ["HAM_ACME_HOME"])
HOME.mkdir(parents=True, exist_ok=True)
RUNS = os.path.join(D, "runs.txt")
CA_DOWN = os.path.join(D, "ca-is-down")       # fails before anything is written down
CA_SAYS_NO = os.path.join(D, "ca-says-no")    # fails after the names and the key

STAND_IN = r'''#!/usr/bin/env python3
import os, pathlib, re, subprocess, sys, time
args = sys.argv[1:]
open(%(runs)r, "a").write(" ".join(args) + "\n")
REFUSES = %(refuses)r
CURVES = {"ec-256": "prime256v1", "ec-384": "secp384r1"}
def val(flag):
    return args[args.index(flag) + 1] if flag in args else ""
def openssl(*a):
    subprocess.run(["openssl"] + list(a), check=True, capture_output=True)
home = pathlib.Path(val("--home"))
if "--issue" in args:
    length, force = val("--keylength"), "--force" in args
    if length in REFUSES and not force:
        print("--keylength %%s is no longer recommended, please use ec-384 instead." %% length)
        print("Add '--force' if you really want to use %%s." %% length)
        sys.exit(1)
    doms = [args[i + 1] for i, a in enumerate(args) if a == "-d"]
    main = doms[0]
    folder = home / (main + ("_ecc" if length.startswith("ec") else ""))
    conf, key, cer = folder / (main + ".conf"), folder / (main + ".key"), folder / (main + ".cer")
    saved = dict(re.findall(r"^(\w+)='(.*)'$", conf.read_text(), re.M)) if conf.exists() else {}
    def write():
        folder.mkdir(parents=True, exist_ok=True)
        conf.write_text("".join("%%s='%%s'\n" %% kv for kv in saved.items()))
    asked = sorted([main] + (doms[1:] or ["no"]))
    if not force and saved.get("Le_NextRenewTime") and time.time() < int(saved["Le_NextRenewTime"]) \
            and sorted((saved.get("Le_Domain", "") + "," + saved.get("Le_Alt", "")).split(",")) == asked:
        print("Domains not changed.\nSkipping. Next renewal time is: later")
        sys.exit(2)
    if os.path.exists(%(down)r):
        print("Cannot init API for the CA")
        sys.exit(1)
    saved.update(Le_Domain=main, Le_Alt=",".join(doms[1:]) or "no")
    write()
    has_key = key.exists() and key.stat().st_size > 0
    if not has_key or length != (saved.get("Le_Keylength") or "2048"):
        if has_key and not force:
            print("Domain key exists, do you want to overwrite it?\nIf so, add '--force' and try again.")
            print("Error creating domain key.")
            sys.exit(1)
        if length in CURVES:
            openssl("ecparam", "-genkey", "-name", CURVES[length], "-noout", "-out", str(key))
        else:
            openssl("genrsa", "-out", str(key), length)
        saved["Le_Keylength"] = length
        write()
    if os.path.exists(%(no)r):
        print("the CA said no")
        sys.exit(1)
    openssl("req", "-new", "-x509", "-key", str(key), "-subj", "/CN=" + main, "-days", "30",
            "-addext", "subjectAltName=" + ",".join("DNS:" + d for d in doms), "-out", str(cer))
    (folder / "fullchain.cer").write_text(cer.read_text())
    saved.update(Le_NextRenewTime=str(int(time.time()) + 60 * 86400), Le_NextRenewTimeStr="2027-02-10T04:12:11Z")
    write()
    print("Cert success.")
    sys.exit(0)
if "--install-cert" in args:
    main = val("-d")
    folder = home / (main + ("_ecc" if "--ecc" in args else ""))
    pathlib.Path(val("--fullchain-file")).write_text((folder / "fullchain.cer").read_text())
    pathlib.Path(val("--key-file")).write_text((folder / (main + ".key")).read_text())
sys.exit(0)
%(tail)s'''
# What 3.1.8 has, and what lengths_needing_force() reads.
RULE = '''"""
_keylength_replacement() {
  case "$1" in
  ec-256 | prime256v1 | secp256r1 | P-256) echo "ec-384" ;;
  esac
}
"""'''


def stand_in(refuses=(), rule=False):
    p = pathlib.Path(os.environ["HAM_ACME_SH"])
    p.write_text(STAND_IN % {"runs": RUNS, "down": CA_DOWN, "no": CA_SAYS_NO, "refuses": list(refuses),
                             "tail": RULE if rule else ""})
    os.chmod(p, 0o755)
    # another script, as far as the manager can tell, even within one clock tick
    stamp = time.time() + len(refuses) * 10 + (5 if rule else 0)
    os.utime(p, (stamp, stamp))


stand_in()

import ham; ham   # noqa: E402  (route registration)
from ham import acme   # noqa: E402
from ham.config import load_config, save_config   # noqa: E402
from ham.util import cert_path   # noqa: E402

fails = []


def ok(cond, msg):
    print(("  PASS  " if cond else "  FAIL  ") + msg)
    if not cond:
        fails.append(msg)


def issue_runs():
    try:
        return [l for l in pathlib.Path(RUNS).read_text().splitlines() if "--issue" in l.split()]
    except OSError:
        return []


def cert(name, key_type="ec-256", domains=None):
    c = {"id": name, "name": name, "domains": domains or name + ".example.com", "account": "a1",
         "challenge": "c1", "auto_renew": True}
    if key_type:
        c["key_type"] = key_type
    return c


def go(c, force=False):
    """One issue, as the round or the button makes it: what it returned and
    the acme.sh --issue runs it took, each as its list of arguments."""
    before = len(issue_runs())
    res = acme.acme_issue(load_config(), c, force=force)
    return res, [r.split() for r in issue_runs()[before:]]


def plain(ran):
    return len(ran) == 1 and "--force" not in ran[0]


def forced(ran):
    return len(ran) == 1 and ran[0].count("--force") == 1


def folder_of(c):
    main = c["domains"].split()[0]
    return HOME / (main + ("_ecc" if c.get("key_type", "ec-256").startswith("ec") else "")), main


def conf_of(c):
    folder, main = folder_of(c)
    return folder / (main + ".conf")


def set_conf(c, key, value):
    p = conf_of(c)
    p.write_text(re.sub(r"^%s='.*'$" % key, "%s='%s'" % (key, value), p.read_text(), flags=re.M))


def make_due(c):
    set_conf(c, "Le_NextRenewTime", int(time.time() - 60))


def held_pair(c):
    """Whether the key in acme.sh's folder is its certificate's."""
    folder, main = folder_of(c)
    return acme.key_belongs(folder / (main + ".cer"), folder / (main + ".key"))


def deployed(c):
    """The deployed file: its text, its key size, its names, and whether the key in it is the certificate's."""
    p = cert_path(c)
    text = subprocess.run(["openssl", "x509", "-in", str(p), "-noout", "-text"], capture_output=True, text=True).stdout
    bits = re.search(r"Public-Key: \((\d+) bit\)", text)
    return {"pem": p.read_text() if p.exists() else "", "bits": int(bits[1]) if bits else None,
            "names": sorted(re.findall(r"DNS:([^,\s]+)", text)), "pair": acme.key_belongs(p, p)}


ham.app.config["TESTING"] = True
client = ham.app.test_client()
cfg = load_config()
cfg["local"]["api_key"] = "force-key"
cfg["acme"]["accounts"] = [{"id": "a1", "name": "le", "email": "me@example.com", "ca": "letsencrypt"}]
cfg["acme"]["challenges"] = [{"id": "c1", "name": "http", "method": "http01"}]
save_config(cfg)
H = {"X-API-Key": "force-key"}

print("an acme.sh without the rule, a certificate in step: nothing changes")
ok(acme.lengths_needing_force() == set(), "no key length needs --force")
one = cert("one")
res, ran = go(one)
ok(res.get("ok") and res.get("changed") and plain(ran) and ran[0][ran[0].index("--keylength") + 1] == "ec-256",
   "a new ec-256 certificate is one run, without --force")
ok(deployed(one)["bits"] == 256 and deployed(one)["pair"] is True, "what is deployed is a 256-bit key and its certificate")
res, ran = go(one)
ok(res.get("ok") and not res.get("changed") and plain(ran), "a round asks acme.sh, which says it is not due")
res, ran = go(one, force=True)
ok(res.get("ok") and forced(ran), "Force is one run with --force, once")
make_due(one)
pathlib.Path(CA_SAYS_NO).write_text("")
res, ran = go(one)
ok(not res.get("ok") and res.get("error") == acme.ISSUE_FAILED and plain(ran), "a due one the CA refuses is a failed issue")
res, ran = go(one)
ok(not res.get("ok") and plain(ran), "and is run again as it is: acme.sh asks by itself for one that is due")
os.unlink(CA_SAYS_NO)
res, ran = go(one)
ok(res.get("ok") and res.get("changed") and plain(ran), "until the CA says yes")

print("a key type changed after issue")
up = cert("up")
go(up)
was = deployed(up)
up["key_type"] = "ec-384"
res, ran = go(up)
now = deployed(up)
ok(res.get("ok") and res.get("changed") and forced(ran) and "its key type was changed" in res.get("log", ""),
   "the next plain issue is run with --force, and says why")
ok(now["bits"] == 384 and now["pair"] is True and now["pem"] != was["pem"],
   "and deploys a 384-bit key with a certificate of its own: %s" % now["bits"])
res, ran = go(up)
ok(res.get("ok") and not res.get("changed") and plain(ran), "after which it is in step, and run as any other")
rsa = cert("rsa", key_type="rsa-2048")
go(rsa)
rsa["key_type"] = "rsa-4096"
res, ran = go(rsa)
ok(res.get("ok") and forced(ran) and deployed(rsa)["bits"] == 4096 and deployed(rsa)["pair"] is True,
   "rsa-2048 to rsa-4096 likewise: %s" % deployed(rsa)["bits"])
rsa["key_type"] = "ec-384"
res, ran = go(rsa)
ok(res.get("ok") and plain(ran) and deployed(rsa)["bits"] == 384,
   "RSA to EC is another folder to acme.sh, a new certificate, and needs nothing")

print("a name the CA refuses")
nt = cert("nt", key_type="ec-384")
go(nt)
was = deployed(nt)
nt["domains"] = "nt.example.com www.nt.example.com"
pathlib.Path(CA_SAYS_NO).write_text("")
res, ran = go(nt)
ok(not res.get("ok") and plain(ran) and deployed(nt) == was, "the issue fails, and what is deployed stays")
ok(acme.acme_would_issue(nt, nt["domains"].split()) == "",
   "acme.sh has written the new names down all the same, and would now say: not changed, not due")
res, ran = go(nt)
ok(not res.get("ok") and forced(ran) and "the last issue of it failed" in res.get("log", ""),
   "the next issue is forced instead, and fails again: no success is reported for a certificate without the name")
os.unlink(CA_SAYS_NO)
res, ran = go(nt)
ok(res.get("ok") and forced(ran) and deployed(nt)["names"] == ["nt.example.com", "www.nt.example.com"],
   "once the CA agrees, the forced run gets the certificate with both names")
res, ran = go(nt)
ok(res.get("ok") and not res.get("changed") and plain(ran), "and that is the end of forcing")

print("an issue that fails after the new key is made")
kt = cert("kt", key_type="ec-384")
go(kt)
was = deployed(kt)
kt["key_type"] = "ec-256"
pathlib.Path(CA_SAYS_NO).write_text("")
res, ran = go(kt)
ok(not res.get("ok") and forced(ran) and held_pair(kt) is False,
   "leaves acme.sh with a new key and the old certificate")
ok(deployed(kt) == was and was["pair"] is True, "and the deployed file as it was, key and certificate together")
os.unlink(CA_SAYS_NO)
ok(acme._out_of_step(kt, ["kt.example.com"], "ec-256") == "key", "the key is seen not to be the certificate's")
res, ran = go(kt)
now = deployed(kt)
ok(res.get("ok") and forced(ran) and now["bits"] == 256 and now["pair"] is True and held_pair(kt) is True,
   "the next plain issue fetches a certificate for the new key and deploys the two: %s bits" % now["bits"])
res, ran = go(kt)
ok(res.get("ok") and plain(ran), "and it is in step again")

print("a key that is not the certificate's, with nothing on record to explain it")
ok(acme.key_belongs(D + "/nothing.cer", D + "/nothing.key") is None, "files that cannot be read prove nothing")
lost = cert("lost", key_type="ec-384")
go(lost)
was = deployed(lost)
folder, main = folder_of(lost)
subprocess.run(["openssl", "ecparam", "-genkey", "-name", "secp384r1", "-noout", "-out", str(folder / (main + ".key"))],
               check=True, capture_output=True)
ok(held_pair(lost) is False and acme._out_of_step(lost, [main], "ec-384") == "key", "another key in acme.sh's folder")
real_check = acme._out_of_step
acme._out_of_step = lambda *a: ""
res, ran = go(lost)
ok(not res.get("ok") and res.get("error") == acme.ISSUE_FAILED and "Nothing was deployed" in res.get("log", "")
   and deployed(lost) == was, "even unnoticed before the run, it is not deployed: the file stays as it was")
acme._out_of_step = real_check
res, ran = go(lost)
ok(res.get("ok") and forced(ran) and deployed(lost)["pair"] is True and deployed(lost)["pem"] != was["pem"],
   "and the next run fetches a certificate for the key")

print("a Force the CA could not be reached for")
fo = cert("fo", key_type="ec-384")
go(fo)
pathlib.Path(CA_DOWN).write_text("")
res, ran = go(fo, force=True)
ok(not res.get("ok") and forced(ran), "fails")
os.unlink(CA_DOWN)
res, ran = go(fo)
ok(res.get("ok") and res.get("changed") and forced(ran), "and is made good by the next run")

print("never forced twice for the same thing")
set_conf(up, "Le_Keylength", "ec-256")
res, ran = go(up)
ok(res.get("ok") and plain(ran) and "Not forced: a forced run for these names and this key type succeeded on"
   in res.get("log", ""), "the reason a forced run answered, given again, is not answered with another")
res, ran = go(up, force=True)
ok(res.get("ok") and forced(ran), "Force is the person's own, and runs")
acme._forced[up["id"]] = (acme._forced[up["id"]][0], time.time() - acme.FORCED_AGAIN_AFTER - 1)
set_conf(up, "Le_Keylength", "ec-256")
res, ran = go(up)
ok(res.get("ok") and forced(ran), "a month later it would be answered again")

print("an acme.sh with the rule, found in its script")
stand_in(refuses=["ec-256"], rule=True)
ok(acme.lengths_needing_force() == {"ec-256", "prime256v1", "secp256r1", "P-256"},
   "the lengths are read from _keylength_replacement: %s" % sorted(acme.lengths_needing_force()))
was = deployed(one)
res, ran = go(one)
ok(res.get("ok") and not res.get("changed") and ran == [], "a certificate that is not due is not put to acme.sh at all")
ok("Not due" in res.get("log", "") and "2027-02-10T04:12:11Z" in res.get("log", ""),
   "its log says so, and when it is planned: %s" % res.get("log", "").splitlines()[0][:70])
cert_path(one).unlink()
res, ran = go(one)
ok(res.get("ok") and ran == [] and deployed(one) == was, "a deployed file that went missing is still put back, without a run")
make_due(one)
res, ran = go(one)
ok(res.get("ok") and res.get("changed") and forced(ran)
   and "only with --force. Added, because this certificate is due" in res.get("log", ""),
   "due: one run, with --force, and the log says why")
ok(deployed(one)["bits"] == 256 and deployed(one)["pem"] != was["pem"], "the new certificate is deployed, for the key it had")
res, ran = go(one)
ok(res.get("ok") and ran == [], "the round after it finds it not due again, and runs nothing")
make_due(one)
res, ran = go(one)
ok(res.get("ok") and forced(ran), "due again a month on, it is run again: what acme.sh itself would ask for is never held back")
one["domains"] = "one.example.com www.one.example.com"
res, ran = go(one)
ok(res.get("ok") and forced(ran) and deployed(one)["names"] == ["one.example.com", "www.one.example.com"],
   "other names: one run, with --force, for the new list")
res, ran = go(one)
ok(res.get("ok") and ran == [], "and none after that")
two = cert("two")
res, ran = go(two)
ok(res.get("ok") and forced(ran) and "acme.sh has no certificate for these names yet" in res.get("log", ""),
   "a new ec-256 certificate is one run, with --force")
old = cert("stored-without-a-type", key_type=None)
res, ran = go(old)
ok(res.get("ok") and forced(ran) and ran[0][ran[0].index("--keylength") + 1] == "ec-256",
   "a stored certificate without a key type is ec-256, as it was issued")
for kt_, length in (("ec-384", "ec-384"), ("rsa-2048", "2048")):
    c = cert("k-" + kt_, key_type=kt_)
    res, ran = go(c)
    first = res.get("ok") and plain(ran) and ran[0][ran[0].index("--keylength") + 1] == length
    res, ran = go(c)
    ok(first and res.get("ok") and not res.get("changed") and plain(ran),
       "%s is put to acme.sh as before, new and not due, without --force" % kt_)
down = cert("down", key_type="ec-384")
go(down)
down["key_type"] = "ec-256"
res, ran = go(down)
ok(res.get("ok") and forced(ran) and deployed(down)["bits"] == 256 and deployed(down)["pair"] is True,
   "a certificate changed to ec-256 gets its new key by the same forced run")
res, ran = go(down)
ok(res.get("ok") and ran == [], "and is then an ec-256 certificate like the others")

print("a forced run that fails, with the rule")
make_due(two)
pathlib.Path(CA_SAYS_NO).write_text("")
res, ran = go(two)
ok(not res.get("ok") and res.get("error") == acme.ISSUE_FAILED and forced(ran)
   and "the CA said no" in res.get("log", ""), "is a failed issue, with what acme.sh said")
os.unlink(CA_SAYS_NO)
res, ran = go(two)
ok(res.get("ok") and forced(ran), "and the next round runs it again")

print("names acme.sh will not keep, with the rule")
set_conf(one, "Le_Alt", "something.else.example.com")
ok(acme.acme_would_issue(one, one["domains"].split()) == "names", "acme.sh's record names another list")
res, ran = go(one)
ok(not res.get("ok") and ran == [] and "Not forced" in res.get("log", ""),
   "a certificate just forced for these very names is not forced a second time")
res, ran = go(one)
ok(not res.get("ok") and ran == [] and "Not forced" in res.get("log", ""),
   "nor at the round after, for all that the last issue now counts as failed")
res, ran = go(one, force=True)
ok(res.get("ok") and forced(ran), "Force still runs it")

print("the rule without its function: learned from the refusal")
stand_in(refuses=["4096"])
ok(acme.lengths_needing_force() == set(), "nothing is found in the script")
four = cert("four", key_type="rsa-4096")
res, ran = go(four)
ok(res.get("ok") and len(ran) == 2 and "--force" not in ran[0] and "--force" in ran[1],
   "the first run is refused, and run again with --force because the certificate is new")
ok("no longer recommended" not in res.get("log", "") and "only with --force. Added" in res.get("log", ""),
   "the log shows the run that counted, not the refusal")
ok(acme.lengths_needing_force() == {"4096"}, "and the length is remembered for this acme.sh")
res, ran = go(four)
ok(res.get("ok") and ran == [], "so the next round does not run into it again")
res, ran = go(cert("five", key_type="ec-384"))
ok(res.get("ok") and plain(ran), "another length is left alone")
stand_in()
ok(acme.lengths_needing_force() == set(), "another acme.sh is asked afresh")
c = load_config()
c["_meta"].setdefault("issue_log", {})["refused"] = {
    "ok": False, "error": acme.ISSUE_FAILED,
    "log": "--keylength ec-256 is no longer recommended, please use ec-384 instead.\nAdd '--force' if you really want to use ec-256."}
save_config(c)
refused = cert("refused")
conf_of(refused).parent.mkdir(parents=True)
conf_of(refused).write_text("Le_Domain='refused.example.com'\nLe_Alt='no'\nLe_Keylength='ec-256'\n"
                            "Le_NextRenewTime='%d'\n" % (time.time() + 86400))
ok(acme._out_of_step(refused, ["refused.example.com"], "ec-256") == "",
   "a certificate whose last issue was that refusal is not fetched anew for it: the run had changed nothing")

print("what acme.sh's own test is given")
now = time.time()
seven = cert("seven", domains="b.example.com a.example.com c.example.com")
doms = seven["domains"].split()
conf_of(seven).parent.mkdir(parents=True, exist_ok=True)
conf_of(seven).write_text("Le_Domain='b.example.com'\nLe_Alt='a.example.com,c.example.com'\n"
                          "Le_NextRenewTime='%d'\n" % (now + 100))
ok(acme.acme_would_issue(seven, doms, now) == "", "the same names with time left: not due")
ok(acme.acme_would_issue(seven, ["b.example.com", "c.example.com", "a.example.com"], now) == "",
   "the other names in another order are the same names, as they are to acme.sh")
ok(acme.acme_would_issue(seven, doms, now + 100) == "due", "due at the very second acme.sh says")
ok(acme.acme_would_issue(seven, doms[:2], now) == "names", "one name fewer")
conf_of(seven).write_text("Le_Domain='b.example.com'\nLe_Alt='a.example.com,c.example.com'\n")
ok(acme.acme_would_issue(seven, doms, now) == "new", "a record without a renewal time is one acme.sh issues for")

print("a new certificate's key type")
r = client.post("/api/acme/certificates", headers=H,
                json={"name": "api-plain", "domains": "p.example.com", "account": "a1", "challenge": "c1"})
ok(r.status_code == 200 and r.get_json().get("key_type") == "ec-384",
   "created without a key type, it is ec-384: %s" % r.get_json().get("key_type"))
r = client.post("/api/acme/certificates", headers=H,
                json={"name": "api-256", "domains": "q.example.com", "account": "a1", "challenge": "c1",
                      "key_type": "ec-256"})
ok(r.status_code == 200 and r.get_json().get("key_type") == "ec-256", "one that asks for ec-256 gets ec-256")
r = client.post("/api/wizard/certificate", headers=H,
                json={"domains": "w.example.com", "account": {"id": "a1"}, "challenge": {"id": "c1"},
                      "issue": False})
made = next((c for c in load_config()["acme"]["certificates"] if c.get("domains") == "w.example.com"), {})
ok(r.status_code == 200 and made.get("key_type") == "ec-384", "the wizard's is ec-384 too: %s" % made.get("key_type"))
c = load_config()
c["acme"]["certificates"].append({"id": "old1", "name": "from-before", "domains": "o.example.com",
                                  "account": "a1", "challenge": "c1"})
save_config(c)
r = client.put("/api/acme/certificates/old1", headers=H,
               json={"name": "from-before", "domains": "o.example.com", "account": "a1", "challenge": "c1",
                     "auto_renew": False})
kept = next(c for c in load_config()["acme"]["certificates"] if c["id"] == "old1")
ok(r.status_code == 200 and "key_type" not in kept, "a stored one saved again without a key type is not given one")
listed = {c["name"]: c for c in client.get("/api/acme/certificates", headers=H).get_json()}
ok(listed["from-before"].get("key_type") == "ec-256" and listed["api-plain"].get("key_type") == "ec-384",
   "and is listed as the ec-256 it is, so its form does not offer to save it as something else")
ROOT = pathlib.Path(__file__).resolve().parent.parent
for form in ("static/js/entities.js", "static/js/pages/certificates.js"):
    m = re.search(r'\{k:"key_type"[^}]*\bd:"([^"]+)"', (ROOT / form).read_text())
    ok(m and m[1] == acme.NEW_KEY_TYPE, "%s offers the same default: %s" % (form, m and m[1]))
ok('"error": "%s"' % acme.ISSUE_FAILED in (ROOT / "ham/acme.py").read_text(),
   "the error a failed issue is recognised by is the one a failed issue is given")

print()
print("FAILED: %d" % len(fails) if fails else "all passed")
sys.exit(1 if fails else 0)
