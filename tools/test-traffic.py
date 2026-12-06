#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Alex Van de Putte
"""Traffic history, and telling someone when a service loses its servers.

    HAM_DATA_DIR=/tmp/x python3 tools/test-traffic.py
"""
import os
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
os.environ.setdefault("HAM_DATA_DIR", tempfile.mkdtemp(prefix="ham-traffic-"))
os.environ["HAM_DRY_RUN"] = "1"

import ham; ham                                   # noqa: E402  (route registration)
from ham import auth, notify, traffic             # noqa: E402
from ham.config import load_config                # noqa: E402

fails = []


def ok(cond, msg):
    print(("  PASS  " if cond else "  FAIL  ") + msg)
    if not cond:
        fails.append(msg)


def stats_for(up, total, req=0, e5=0, e4=0, pool="be_shop"):
    return {"ok": True, "backends": [{
        "proxy": pool, "servers_up": up, "servers_total": total,
        "stot": str(req), "hrsp_4xx": str(e4), "hrsp_5xx": str(e5), "econ": "0",
        "eresp": "0", "scur": "1",
        "servers": [{"name": "web%d" % i, "addr": "10.0.0.%d:80" % i,
                     "status": "UP" if i <= up else "DOWN",
                     "check_status": "L7OK" if i <= up else "L4CON"}
                    for i in range(1, total + 1)]}]}


sent = []
notify.send_to = lambda dest, subject, body, severity="warning", event="": (
    sent.append((subject, severity)), (True, ""))[1]

cfg = load_config()
cfg["notify"] = {"enabled": True, "repeat_hours": 24, "min_severity": "warning",
                 "destinations": [{"id": "d", "name": "t", "type": "webhook",
                                   "url": "http://example.invalid/", "enabled": True,
                                   "events": ["service"]}]}

# -- what gets said, and when ----------------------------------------------
traffic.check_services(cfg, stats_for(2, 2))
sent.clear()
traffic.check_services(cfg, stats_for(0, 2))
ok(len(sent) == 1 and "no servers left" in sent[0][0],
   "a service losing every server is reported once: %s" % (sent,))
traffic.check_services(cfg, stats_for(0, 2))
traffic.check_services(cfg, stats_for(0, 2))
ok(len(sent) == 1, "and not repeated while it stays down")
traffic.check_services(cfg, stats_for(1, 2))
ok(len(sent) == 2 and "1 of 2" in sent[1][0],
   "losing some of them is a different thing to say: %s" % (sent[-1:],))

# Recoveries are informational and the severity floor defaults to warning, so
# without care someone is told what broke and never that it came back -- which
# is worse than silence, because it leaves them thinking it is still broken.
traffic.check_services(cfg, stats_for(2, 2))
ok(len(sent) == 3 and "healthy again" in sent[2][0] and sent[2][1] == "info",
   "coming back is sent even though it is below the severity floor")

notify._notify_state.clear()
sent.clear()
traffic.check_services(cfg, stats_for(2, 2))
ok(sent == [], "but a recovery for something never reported is not sent")

# -- who says it -----------------------------------------------------------
sent.clear()
notify._notify_state.clear()
traffic.stats.haproxy_stats = lambda: stats_for(0, 2)
auth.node_role = lambda c: ("passive", [])
traffic.poll(cfg)
ok(sent == [], "a passive node says nothing about the services")
auth.node_role = lambda c: ("active", ["10.0.0.10"])
traffic.poll(cfg)
ok(len(sent) == 1, "the node holding the virtual IP does")
sent.clear()
notify._notify_state.clear()
auth.node_role = lambda c: ("standalone", [])
traffic.check_services(cfg, stats_for(0, 2))
ok(len(sent) == 1, "and so does a node that is on its own")

sent.clear()
traffic.check_services(cfg, {"ok": True, "backends": [
    {"proxy": "bk_acme_challenge", "servers_up": 0, "servers_total": 1, "servers": []}]})
ok(sent == [], "the app's own acme pool is not a service anybody published")

# -- what losing a server means is the pool's own business -------------------
# A Patroni pool is designed to have one server passing its check -- the check
# IS the routing -- so "down to 1 of 3" is its healthy state, and reporting it
# as degraded cried wolf on every round. Its news is nobody passing at all.
sent.clear()
notify._notify_state.clear()
cfg["haproxy"]["backends"] = [{"id": "pg", "name": "shop", "servers": [],
                               "notify_mode": "outage"}]
traffic.check_services(cfg, stats_for(1, 3))
ok(sent == [], "an outage-only pool with one of three passing is healthy, not degraded")
traffic.check_services(cfg, stats_for(0, 3))
ok(len(sent) == 1 and "no servers left" in sent[0][0],
   "losing the last one is still the emergency it always was")
traffic.check_services(cfg, stats_for(1, 3))
ok(len(sent) == 2 and "serving again" in sent[1][0],
   "and one server coming back closes it: %s" % (sent[-1:],))

ok("meant to run" not in sent[1][0], "with a subject that does not overclaim")

# -- a paused service says nothing about its servers -------------------------
# Pausing takes a service out with a clean 503, usually to work on its backend;
# the servers then fail their checks, and alerting that they are down would be
# telling the operator what they just did.
sent.clear()
notify._notify_state.clear()
cfg["haproxy"]["backends"] = [{"id": "b1", "name": "shop", "servers": [],
                               "maintenance": True}]
traffic.check_services(cfg, stats_for(0, 2))
traffic.check_services(cfg, stats_for(0, 2))
ok(sent == [], "a paused service losing every server is not reported")

# resumed and healthy again: the next round reports from wherever it was
cfg["haproxy"]["backends"] = [{"id": "b1", "name": "shop", "servers": []}]
traffic.check_services(cfg, stats_for(2, 2))
ok(sent == [], "and resuming to healthy servers is quietly fine, no false recovery")

sent.clear()
notify._notify_state.clear()
cfg["haproxy"]["backends"][0]["notify_mode"] = "off"
traffic.check_services(cfg, stats_for(0, 3))
traffic.check_services(cfg, stats_for(3, 3))
ok(sent == [], "a pool set to never is never spoken about, even for an outage")

sent.clear()
notify._notify_state.clear()
cfg["haproxy"]["backends"][0]["notify_mode"] = "servers"
traffic.check_services(cfg, stats_for(1, 3))
ok(len(sent) == 1 and "1 of 3" in sent[0][0],
   "the default still treats any lost server as news")
cfg["haproxy"]["backends"] = []
notify._notify_state.clear()

# -- a grace period, so a quick reboot does not page anyone -------------------
# A controllable clock: check_services reads traffic.time.time(), so a fake
# with a settable value lets the test move the grace window without sleeping.
import types                                              # noqa: E402
_clock = {"t": 10000.0}
_real_time = traffic.time
traffic.time = types.SimpleNamespace(time=lambda: _clock["t"])
try:
    cfg["notify"]["service_grace_seconds"] = 30

    # A service that bounces -- down, then back inside the window -- says nothing.
    sent.clear(); notify._notify_state.clear(); traffic._down_since.clear()
    _clock["t"] = 10000
    traffic.check_services(cfg, stats_for(0, 2))
    ok(sent == [], "a service just gone down is held through the grace period")
    _clock["t"] = 10015
    traffic.check_services(cfg, stats_for(0, 2))
    ok(sent == [], "and still held part-way through it")
    _clock["t"] = 10025
    traffic.check_services(cfg, stats_for(2, 2))          # back before 30s elapsed
    ok(sent == [], "recovering inside the window says nothing at all -- no alert, no recovery")

    # A service that stays down past the window is reported, then its recovery.
    sent.clear(); notify._notify_state.clear(); traffic._down_since.clear()
    _clock["t"] = 20000
    traffic.check_services(cfg, stats_for(0, 2))
    ok(sent == [], "the outage is not announced on the first round")
    _clock["t"] = 20031
    traffic.check_services(cfg, stats_for(0, 2))
    ok(len(sent) == 1 and "no servers left" in sent[0][0],
       "but once it has stood past the grace period it is")
    _clock["t"] = 20100
    traffic.check_services(cfg, stats_for(2, 2))
    ok(len(sent) == 2 and "healthy again" in sent[1][0],
       "and the recovery follows, because the outage was reported")

    # Zero disables the wait: the alert fires on the first round.
    sent.clear(); notify._notify_state.clear(); traffic._down_since.clear()
    cfg["notify"]["service_grace_seconds"] = 0
    traffic.check_services(cfg, stats_for(0, 2))
    ok(len(sent) == 1 and "no servers left" in sent[0][0],
       "a grace of zero alerts on the first check, as before")
finally:
    traffic.time = _real_time
    traffic._down_since.clear()
    cfg["notify"].pop("service_grace_seconds", None)
cfg["haproxy"]["backends"] = []
notify._notify_state.clear()

# -- several services at once are one message ---------------------------------
# A docker host with ten services on it goes down: ten alerts fire in the same
# round. The reader should get one email naming all ten, and one more when
# the host comes back -- not twenty.
import threading                                           # noqa: E402
_clock2 = {"t": 50000.0}
_real_ntime, _real_ttime = notify.time, traffic.time
notify.time = traffic.time = types.SimpleNamespace(time=lambda: _clock2["t"])


def multi(*pools):
    """One stats reading with several pools: (name, up, total) each."""
    return {"ok": True, "backends": [stats_for(u, t, pool=n)["backends"][0]
                                     for n, u, t in pools]}


try:
    cfg["notify"]["service_grace_seconds"] = 0
    cfg["notify"]["service_batch_seconds"] = 0        # same-round combining only

    sent.clear(); notify._notify_state.clear(); traffic._down_since.clear()
    traffic.check_services(cfg, multi(("be_a", 0, 2), ("be_b", 0, 2), ("be_c", 0, 2)))
    ok(len(sent) == 1, "three services lost in one round are one message, not three: %d" % len(sent))
    ok(sent and "3 services have no servers left" in sent[0][0],
       "and the subject counts them: %s" % sent[:1])
    ok(sent and sent[0][1] == "error", "at the severity of the worst of them")

    sent.clear()
    traffic.check_services(cfg, multi(("be_a", 2, 2), ("be_b", 2, 2), ("be_c", 2, 2)))
    ok(len(sent) == 1 and "3 services recovered" in sent[0][0],
       "and all three coming back is one message too: %s" % sent[:1])
    ok(sent and sent[0][1] == "info", "a recovery batch keeps its informational severity")

    # one down while another recovers: still one message, saying both
    sent.clear(); notify._notify_state.clear(); traffic._down_since.clear()
    traffic.check_services(cfg, multi(("be_a", 0, 2), ("be_b", 2, 2)))
    sent.clear()
    traffic.check_services(cfg, multi(("be_a", 2, 2), ("be_b", 0, 2)))
    ok(len(sent) == 1 and "2 service alerts: 1 down, 1 recovered" in sent[0][0],
       "a mixed round says what happened to each: %s" % sent[:1])

    # a lone alert reads exactly as it always did
    sent.clear(); notify._notify_state.clear(); traffic._down_since.clear()
    traffic.check_services(cfg, multi(("be_shop", 0, 2)))
    ok(len(sent) == 1 and sent[0][0].endswith("shop has no servers left"),
       "one service alone is not wrapped in a batch: %s" % sent[:1])

    # the hold window: stragglers a round later join the same message
    cfg["notify"]["service_batch_seconds"] = 60
    sent.clear(); notify._notify_state.clear(); traffic._down_since.clear()
    _clock2["t"] = 60000
    traffic.check_services(cfg, multi(("be_a", 0, 2), ("be_b", 2, 2)))
    ok(sent == [], "the first alert is held while the window is open")
    _clock2["t"] = 60020
    traffic.check_services(cfg, multi(("be_a", 0, 2), ("be_b", 0, 2)))
    ok(sent == [], "a straggler a round later is added, still held")
    _clock2["t"] = 60070
    traffic.check_services(cfg, multi(("be_a", 0, 2), ("be_b", 0, 2)))
    ok(len(sent) == 1 and "2 services have no servers left" in sent[0][0],
       "once the window closes they go out together: %s" % sent[:1])

    # a report from another thread mid-batch is not swallowed into it
    sent.clear()
    notify.batch_begin()
    other = threading.Thread(target=lambda: notify.notify(
        "certificates", "cert renewed elsewhere", "body", "warning", cfg))
    other.start(); other.join()
    ok(len(sent) == 1 and "cert renewed elsewhere" in sent[0][0]
       and not notify._batch["items"],
       "a notification from another thread sends on its own, not into the batch")
    notify.batch_end(cfg)
finally:
    notify.time, traffic.time = _real_ntime, _real_ttime
    traffic._down_since.clear(); notify._batch["items"] = []; notify._batch["since"] = 0.0
    cfg["notify"].pop("service_grace_seconds", None); cfg["notify"].pop("service_batch_seconds", None)
sent.clear(); notify._notify_state.clear()

# -- our own requests are not traffic ----------------------------------------
# The URL probes go through HAProxy on purpose, so HAProxy counts them like
# anyone else's requests -- and a service nobody visits would show a steady
# line of this app talking to itself.
from ham import probe   # noqa: E402
traffic._state.update({"loaded": True, "at": [], "series": {}, "last": {}, "sampled": 0.0})
traffic.record(stats_for(2, 2, req=100))
probe._count_self("be_shop", 200)
probe._count_self("be_shop", 401)
traffic.record(stats_for(2, 2, req=102))     # 2 more requests: both were ours
h = traffic.history()
ok(h["series"]["be_shop"]["req"][-1] == 0,
   "requests the probes made are not counted as traffic: %s"
   % h["series"]["be_shop"]["req"])
ok(probe.drain_generated() == {}, "and the count is drained, not reused")
probe._count_self("be_shop", 401)
traffic.record(stats_for(2, 2, req=103, e4=1))   # 1 request, 1 4xx: the probe's 401
ok(traffic.history()["series"]["be_shop"]["e4"][-1] == 0,
   "and neither is the 401 a sign-in answers a probe with")
probe._count_self("be_shop", 200)
probe._count_self("be_shop", 200)
probe._count_self("be_shop", 200)
traffic.record(stats_for(2, 2, req=104))     # probes counted across the boundary
ok(traffic.history()["series"]["be_shop"]["req"][-1] == 0,
   "a probe landing on the wrong side of a sample floors at zero, never negative")

# -- the history -----------------------------------------------------------
traffic._state.update({"loaded": True, "at": [], "series": {}, "last": {}, "sampled": 0.0})
traffic.record(stats_for(2, 2, req=100))
traffic.record(stats_for(2, 2, req=160))
traffic.record(stats_for(2, 2, req=200, e5=3))
h = traffic.history()
ok(h["series"]["be_shop"]["req"] == [0, 60, 40],
   "requests are stored per interval, not as a running total: %s"
   % h["series"]["be_shop"]["req"])
ok(h["series"]["be_shop"]["e5"] == [0, 0, 3], "and so are the errors")
ok(len(h["at"]) == 3, "every sample carries its timestamp")

traffic.record(stats_for(2, 2, req=5))
ok(traffic.history()["series"]["be_shop"]["req"][-1] == 0,
   "a counter that has gone backwards is a restart, not negative traffic")

# A pool that appears later must not have its history line up with the wrong
# minute, so shorter series are padded to the timeline.
traffic.record(stats_for(1, 1, req=10, pool="be_new"))
h = traffic.history()
ok(len(h["series"]["be_new"]["req"]) == len(h["at"]),
   "a pool that appears later is padded to the same timeline")
ok(h["series"]["be_new"]["up"][-1] == 1 and h["series"]["be_new"]["up"][0] == 0,
   "and padded at the front, where the pool did not exist -- not at the end, "
   "which would slide its history backwards in time: %s" % h["series"]["be_new"]["up"])
ok(h["series"]["be_shop"]["up"][-1] == 0,
   "a pool that has gone quiet shows the gap at the end")

traffic.KEEP_SAMPLES = 3
traffic.record(stats_for(2, 2, req=300))
h = traffic.history()
ok(len(h["at"]) == 3, "the window is bounded: %d samples kept" % len(h["at"]))
ok(all(len(v) == 3 for v in h["series"]["be_shop"].values()),
   "and every series is trimmed with it")

print()
print("traffic history and service alerts behave" if not fails
      else "%d failed" % len(fails))
sys.exit(1 if fails else 0)
