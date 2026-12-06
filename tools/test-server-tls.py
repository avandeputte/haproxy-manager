#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Alex Van de Putte
"""TLS to a Real Server, and a pool's default-server line. Issue #46.

    HAM_DATA_DIR=/tmp/x python3 tools/test-server-tls.py

A server spoken to over TLS can be told its name (sni, check-sni, verifyhost),
which CA signed its certificate (ca-file), and anything else its line needs
(extra arguments, as typed). "Verify server certificate" with no CA named
uses the node's own trust store, because HAProxy refuses a verification with
nothing to verify against -- which is what the checkbox used to render. A
default-server line among a pool's extra directives is placed ahead of the
servers, since it applies only to those declared after it.

With an haproxy binary on the PATH the rendered configuration is also run
through `haproxy -c`.
"""
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
os.environ.setdefault("HAM_DATA_DIR", tempfile.mkdtemp(prefix="ham-stls-"))
os.environ["HAM_DRY_RUN"] = "1"

import ham; ham   # noqa: E402  (route registration)
from ham import haproxy   # noqa: E402
from ham.config import load_config, save_config   # noqa: E402

fails = []


def ok(cond, msg):
    print(("  PASS  " if cond else "  FAIL  ") + msg)
    if not cond:
        fails.append(msg)


ham.app.config["TESTING"] = True
client = ham.app.test_client()
cfg = load_config()
cfg["local"]["api_key"] = "tls-key"
save_config(cfg)
H = {"X-API-Key": "tls-key"}


def server_line(name, text):
    m = re.search(r"^\s+server %s .*$" % re.escape(name), text, re.M)
    return m.group(0).strip() if m else ""


def backend_block(name, text):
    head = re.search(r"^backend \S*%s\n" % re.escape(name), text, re.M)
    i = head.end()
    j = text.find("\n\n", i)
    return [ln.strip() for ln in text[i:j if j >= 0 else None].splitlines() if ln.strip()]


def render(server, monitor=None, **pool):
    c = load_config()
    c["haproxy"]["servers"] = [dict({"id": "s1", "name": "api1", "address": "10.0.0.25",
                                     "port": 443, "enabled": True}, **server)]
    c["haproxy"]["healthchecks"] = [dict({"id": "h1", "name": "chk"}, **monitor)] if monitor else []
    c["haproxy"]["backends"] = [dict({"id": "b1", "name": "api", "mode": "http", "servers": ["s1"], "enabled": True,
                                      "healthcheck_enabled": bool(monitor), "healthcheck": "h1" if monitor else ""}, **pool)]
    save_config(c)
    return haproxy.render_haproxy(load_config())


print("the server line")
line = server_line("api1", render({"ssl": True}))
ok(line.endswith("ssl verify none"), "encrypted and unverified, as before: " + line)
line = server_line("api1", render({"ssl": True, "ssl_verify": True}))
ok("verify required ca-file @system-ca" in line and "verifyhost" not in line,
   "verified with no CA named checks against the node's own trust store: " + line)
line = server_line("api1", render({"ssl": True, "ssl_verify": True, "ca_file": "/etc/ssl/certs/corp-ca.pem"}))
ok("verify required ca-file /etc/ssl/certs/corp-ca.pem" in line, "or against the CA file named: " + line)
line = server_line("api1", render({"ssl": True, "sni": "api.internal.example"}))
ok(line.endswith("ssl verify none sni str(api.internal.example)") and "check-sni" not in line,
   "the server name goes into the hello; no checks, no check-sni: " + line)
line = server_line("api1", render({"ssl": True, "sni": "api.internal.example"}, monitor={"type": "http"}))
ok("sni str(api.internal.example) check-sni api.internal.example" in line,
   "with health checks on, the checks say the same name: " + line)
line = server_line("api1", render({"ssl": True, "ssl_verify": True, "sni": "api.internal.example"}))
ok("verify required ca-file @system-ca verifyhost api.internal.example sni str(api.internal.example)" in line,
   "verified and named: the certificate is checked for that name: " + line)
line = server_line("api1", render({"sni": "api.internal.example", "ssl_verify": True, "ca_file": "/x.pem"}))
ok("sni" not in line and "verify" not in line and "ca-file" not in line,
   "without Encrypt to server none of it is written: " + line)
line = server_line("api1", render({"ssl": True, "extra": "maxconn 100 slowstart 30s"}))
ok(line.endswith("ssl verify none maxconn 100 slowstart 30s"), "extra arguments end the line as typed: " + line)
line = server_line("api1", render({"extra": "maxconn 100 # and then\nserver evil 10.0.0.9:80"}))
ok(line.endswith("10.0.0.25:443 maxconn 100") and "\n    server evil" not in render({"extra": "x\nserver evil 10.0.0.9:80"}),
   "one line, no comment: a stored value cannot add a directive: " + line)
line = server_line("api1", render({"ssl": True, "sni": "a.example b.example", "ca_file": "/a.pem /b.pem", "ssl_verify": True}))
ok("sni str(a.example)" in line and "ca-file /a.pem " in line and "b.example" not in line,
   "a stored value with a space is cut to its first word: " + line)

print("default-server among the extra directives")
block = backend_block("api", render({"ssl": True, "ssl_verify": True},
                                    custom="default-server ca-file /etc/ssl/certs/corp-ca.pem inter 3s\nhttp-reuse safe"))
first = lambda prefix: next(i for i, ln in enumerate(block) if ln.startswith(prefix))
ds, sv, hr = first("default-server"), first("server "), first("http-reuse")
ok(ds < sv, "default-server is written ahead of the servers it applies to: %s" % block[ds:sv + 1])
ok(hr > sv, "the other extra directives keep their place after them")
ok(sum(1 for ln in block if ln.startswith("default-server")) == 1, "and it is written once")

print("what the editor refuses")
base = {"name": "s", "address": "10.0.0.9", "port": "443", "ssl": True}
r = client.post("/api/haproxy/servers", headers=H, json=dict(base, sni="api.example"))
ok(r.status_code == 200, "a server name for TLS: %s" % r.get_json())
r = client.post("/api/haproxy/servers", headers=H, json=dict(base, name="s2", sni="api.example evil"))
ok(r.status_code == 400 and "server name for TLS" in r.get_json()["error"],
   "two words are not a server name: " + r.get_json()["error"])
r = client.post("/api/haproxy/servers", headers=H, json=dict(base, name="s3", ca_file="corp-ca.pem"))
ok(r.status_code == 400 and "absolute path" in r.get_json()["error"],
   "a CA certificate is an absolute path: " + r.get_json()["error"])
r = client.post("/api/haproxy/servers", headers=H, json=dict(base, name="s4", ca_file="@system-ca"))
ok(r.status_code == 200, "or the system store by name")
r = client.post("/api/haproxy/servers", headers=H, json=dict(base, name="s5", extra="maxconn 10 # x"))
ok(r.status_code == 400 and "extra server arguments" in r.get_json()["error"],
   "extra arguments cannot carry a comment mark: " + r.get_json()["error"])
r = client.post("/api/haproxy/servers", headers=H, json=dict(base, name="s6", extra="maxconn 10\nbackup"))
ok(r.status_code == 400, "nor a line break")

bin_ = os.environ.get("HAM_HAPROXY_BIN") or shutil.which("haproxy")
if bin_:
    cases = (("verified-system", {"ssl": True, "ssl_verify": True}, {"type": "http"}, {}),
             ("named", {"ssl": True, "ssl_verify": True, "sni": "api.internal.example",
                        "ca_file": "/etc/ssl/certs/ca-certificates.crt"}, {"type": "http"}, {}),
             ("extra", {"ssl": True, "extra": "maxconn 100 slowstart 30s"}, None, {}),
             ("default-server", {"ssl": True, "ssl_verify": True}, {"type": "tcp"},
              {"custom": "default-server ca-file /etc/ssl/certs/ca-certificates.crt inter 3s"}))
    for name, server, monitor, pool in cases:
        path = pathlib.Path(os.environ["HAM_DATA_DIR"]) / ("check-%s.cfg" % name)
        path.write_text(render(server, monitor=monitor, **pool))
        r = subprocess.run([bin_, "-c", "-f", str(path)], capture_output=True, text=True)
        ok(r.returncode == 0, "haproxy -c accepts %s: %s" % (name, (r.stdout + r.stderr).strip()[-300:]))
    # The shape that failed before: the pool's CA given through default-server
    # after the servers left "verify required" with nothing to check against.
    path = pathlib.Path(os.environ["HAM_DATA_DIR"]) / "check-old-order.cfg"
    path.write_text("defaults\n    mode http\n    timeout connect 5s\n    timeout client 30s\n    timeout server 30s\n"
                    "backend be_api\n    server api1 10.0.0.25:443 ssl verify required\n"
                    "    default-server ca-file /etc/ssl/certs/ca-certificates.crt\n")
    r = subprocess.run([bin_, "-c", "-f", str(path)], capture_output=True, text=True)
    ok(r.returncode != 0 and "no CA file" in r.stdout + r.stderr,
       "and HAProxy refuses the old order, default-server after the server: it never applied")
else:
    print("  SKIP  haproxy -c (no haproxy binary; set HAM_HAPROXY_BIN)")

# ---- the service form -------------------------------------------------------
# The same three things, and the verification tick, set from the service form
# on every server behind the service -- and kept by the edit form, which
# would otherwise leave a server made during an edit without them.
print("the service form")
c = load_config()
c["haproxy"]["servers"], c["haproxy"]["backends"], c["haproxy"]["healthchecks"] = [], [], []
save_config(c)
base = {"url": "https://tls.example.com", "target": "a=https://10.0.0.41:443, b=https://10.0.0.42:443",
        "certificate": False, "http_redirect": False, "health": {"type": "tcp"}, "dry_run": False}
tls = {"ssl_verify": True, "sni": "svc.internal.example", "ca_file": "/etc/ssl/certs/corp.pem", "server_extra": "slowstart 30s"}
r = client.post("/api/wizard/publish", headers=H, json=dict(base, **tls))
j = r.get_json()
ok(r.status_code == 200 and j.get("ok"), "publish with TLS settings for the servers: " + str(j.get("error", "")))


def by_name():
    return {s["name"]: s for s in load_config()["haproxy"]["servers"]}


def service():
    return next((s for s in client.get("/api/services", headers=H).get_json() if s.get("host") == "tls.example.com"), {})


ok(all(s.get("sni") == "svc.internal.example" and s.get("ca_file") == "/etc/ssl/certs/corp.pem"
       and s.get("extra") == "slowstart 30s" and s.get("ssl_verify") is True for s in by_name().values()),
   "every server behind the service gets them")
svc = service()
ok(svc.get("sni") == "svc.internal.example" and svc.get("ca_file") == "/etc/ssl/certs/corp.pem"
   and svc.get("server_extra") == "slowstart 30s" and svc.get("ssl_verify") is True,
   "and the Services page hands them back for the edit form")
line = server_line("a", j.get("preview", ""))
ok("verify required ca-file /etc/ssl/certs/corp.pem verifyhost svc.internal.example sni str(svc.internal.example) check-sni svc.internal.example slowstart 30s" in line,
   "rendered: " + line)
r = client.post("/api/wizard/publish", headers=H, json=dict(base, service_id=svc.get("id")))
ok(r.status_code == 200 and all(s.get("sni") == "svc.internal.example" for s in by_name().values()),
   "an edit that does not mention them leaves them alone")
# a server given its own name on the Real Servers page keeps it through an
# edit that sends the form back as it was shown
c = load_config()
[s for s in c["haproxy"]["servers"] if s["name"] == "b"][0]["sni"] = "b.internal.example"
save_config(c)
r = client.post("/api/wizard/publish", headers=H, json=dict(base, service_id=svc.get("id"), **tls))
ok(r.status_code == 200 and by_name()["b"].get("sni") == "b.internal.example" and by_name()["a"].get("sni") == "svc.internal.example",
   "a server with a name of its own keeps it when the form is saved as shown")
r = client.post("/api/wizard/publish", headers=H, json=dict(base, service_id=svc.get("id"), **dict(tls, sni="new.internal.example")))
ok(r.status_code == 200 and {s.get("sni") for s in by_name().values()} == {"new.internal.example"},
   "and takes the new name when the field is changed")
# a changed address makes a new server: it starts as the others are spoken to
r = client.post("/api/wizard/publish", headers=H,
                json=dict(base, service_id=svc.get("id"), target="a=https://10.0.0.41:443, c=https://10.0.0.43:443", **dict(tls, sni="new.internal.example")))
ok(r.status_code == 200 and by_name().get("c", {}).get("sni") == "new.internal.example"
   and by_name()["c"].get("ca_file") == "/etc/ssl/certs/corp.pem" and by_name()["c"].get("ssl_verify") is True,
   "a server made during an edit is spoken to as the others are: %s" % by_name().get("c"))
r = client.post("/api/wizard/publish", headers=H, json=dict(base, service_id=svc.get("id"), sni="", ca_file="", server_extra="", ssl_verify=False))
ok(r.status_code == 200 and not any(s.get("sni") or s.get("ca_file") or s.get("extra") or s.get("ssl_verify") for s in by_name().values()),
   "sent empty, they are taken off every server")
r = client.post("/api/wizard/publish", headers=H, json=dict(base, service_id=svc.get("id"), sni="two words"))
ok(r.status_code == 400 and "server name for TLS" in (r.get_json().get("error") or ""),
   "the form refuses what the Real Server editor refuses: " + str(r.get_json().get("error")))

print("\n" + ("%d failed" % len(fails) if fails else "the servers are spoken to by name, and trusted for a reason"))
sys.exit(1 if fails else 0)
