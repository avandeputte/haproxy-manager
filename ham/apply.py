# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Alex Van de Putte
"""Render, validate, write, reload."""

from flask import jsonify
from flask import request
from pathlib import Path
import copy
import grp
import os
import re
import shutil
import socket
import tempfile
import threading
import time

from .base import (ACME_SH, CERT_DIR, CLOUDFLARED_ENV, CROWDSEC_SPOE, ERROR_DIR, HAPROXY_CFG, KEEPALIVED_CFG,
    VERSION, _lock, _requests, app, log)
from .config import (CLUSTER_KEYS, config_hash, load_config, merged, save_config, shared_fingerprint,
    shared_objects, shared_parts, write_private)
from .util import _by_id, cert_details, cert_path, parse_domains, run
from .validate import check_setting_types
from . import acme, auth, cloudflare, cluster, crowdsec, errorpages, haproxy, keepalived, notify, sync, updates, vrrp, watchdog, wizard

# --------------------------------------------------------------------------

def _selfsigned_placeholder(path, names):
    """Create a throwaway self-signed cert so haproxy can start before ACME runs.

    Every name the certificate is for, not just the first: a service that
    answers for two names and holds a stand-in for one of them serves the wrong
    certificate on the other, which is indistinguishable from that address
    being down.
    """
    names = [n for n in (names or []) if n] or ["placeholder"]
    with tempfile.TemporaryDirectory() as td:
        crt, key = Path(td) / "c.pem", Path(td) / "k.pem"
        rc, _ = run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3",
            "-subj", "/CN=%s" % names[0],
            "-addext", "subjectAltName=" + ",".join("DNS:%s" % n for n in names),
            "-keyout", str(key), "-out", str(crt),
        ])
        if rc == 0:
            write_private(path, crt.read_text() + key.read_text())
            return True
    return False


def ensure_cert_files(cfg):
    made = []
    cfg = merged(cfg)          # this node's own certificates need files too
    certs = _by_id(cfg["acme"]["certificates"])
    for fe in cfg["haproxy"]["frontends"]:
        if not fe.get("ssl_enabled"):
            continue
        for cid in fe.get("certificates") or []:
            c = certs.get(cid)
            if not c:
                continue
            p = cert_path(c)
            doms = parse_domains(c) or [c["name"]]
            if not p.exists():
                CERT_DIR.mkdir(parents=True, exist_ok=True)
                if _selfsigned_placeholder(p, doms):
                    made.append(p.name)
                continue
            # A stand-in that no longer covers every name is replaced. Only a
            # stand-in: a real certificate is acme.sh's to change, and quietly
            # overwriting one with a self-signed file would take a working site
            # down to fix a cosmetic mismatch.
            on_disk = cert_details(p)
            if on_disk["self_signed"] and on_disk["names"] and \
                    not {d.lower() for d in doms} <= set(on_disk["names"]):
                if _selfsigned_placeholder(p, doms):
                    made.append(p.name)
    return made


def node_interfaces():
    """Interface names on this node, with their addresses and link state."""
    out_ifaces = {}
    rc, out = run(["ip", "-o", "link"])
    if rc == 0:
        for line in out.splitlines():
            m = re.match(r"\d+:\s+([^:@]+)[:@]", line)
            if m:
                name = m.group(1).strip()
                out_ifaces[name] = {"name": name, "addresses": [],
                                    "up": " state UP " in line or "LOWER_UP" in line}
    rc, out = run(["ip", "-o", "addr"])
    if rc == 0:
        for line in out.splitlines():
            m = re.match(r"\d+:\s+(\S+)\s+inet6?\s+(\S+)", line)
            if m and m.group(1) in out_ifaces:
                out_ifaces[m.group(1)]["addresses"].append(m.group(2))
    # Interfaces that actually carry an address first: a node is full of tunnel
    # stubs (gre0, sit0, ip_vti0) that are never the answer.
    return sorted(out_ifaces.values(),
                  key=lambda i: (i["name"] == "lo", not i["addresses"], not i["up"], i["name"]))


def _haproxy_hint(output):
    """Turn the checker's own words into the thing to go and do.

    haproxy -c says what is wrong precisely and says nothing about how to fix
    it, and its output is the last place someone looks when a button has just
    said "failed". The cases here are the ones that leave a node stuck:
    validation refuses, so nothing is written, so the fault stays until it is
    understood.
    """
    if "no SSL certificate specified for bind" in output:
        names = re.findall(r"Proxy '([^']+)': no SSL certificate specified", output)
        return (" %s listens for HTTPS with no certificate to serve it with. Add one "
                "under Advanced > HAProxy > Public Services, or -- if this is the "
                "listener your management UI hangs off -- open Settings > Web UI "
                "access, set Certificate to request a new one, and Save."
                % (", ".join(n.replace("fe_", "") for n in names) or "A Public Service"))
    if "unable to load SSL certificate" in output or "cannot open the file" in output:
        return (" A certificate file named by a Public Service is missing from the "
                "certificate directory. Issue it under Certificates, or remove it "
                "from the listener.")
    if "backend" in output and "not found" in output:
        return (" A rule points at a Backend Pool that is not there. That happens when "
                "an object was deleted while something still referred to it.")
    return ""


def _haproxy_not_serving():
    """"" if HAProxy is answering, otherwise why it is not.

    Given a moment first: a reload is not instantaneous, and reporting a
    failure because the check was quicker than the restart would be worse than
    not checking at all.
    """
    for _ in range(10):
        state, detail = watchdog.probe_haproxy(load_config())
        if state in ("ok", "idle"):
            return ""
        if state == "starting":
            time.sleep(1)
            continue
        time.sleep(1)
    state, detail = watchdog.probe_haproxy(load_config())
    return "" if state in ("ok", "idle") else detail


def _restore_previous_haproxy_cfg():
    """Put back the configuration that was working, and say what happened."""
    bak = Path(str(HAPROXY_CFG) + ".bak")
    if not bak.exists():
        return "There is no previous configuration to go back to."
    try:
        shutil.copy2(bak, HAPROXY_CFG)
    except OSError as e:
        return "The previous configuration could not be put back: %s" % e
    rc, out = run(["systemctl", "reload-or-restart", "haproxy"])
    if rc != 0 or _haproxy_not_serving():
        return ("The previous configuration was put back and HAProxy is still not "
                "serving, so the fault is not in what was just applied.")
    log.warning("put the previous haproxy.cfg back; HAProxy is serving again")
    return ("The previous configuration has been put back and HAProxy is serving "
            "again, so this node is answering -- but it is running what it had "
            "before, not what was just applied.")


def _keepalived_hint(output, k):
    """Turn keepalived's own complaint into the thing to actually go fix."""
    text = (output or "").lower()
    m = re.search(r"interface (\S+) .*?doesn't exist", output or "", re.I)
    if m or "doesn't exist" in text:
        ifaces = [i for i in node_interfaces() if i["name"] != "lo"]
        names = [i["name"] for i in ifaces if i["addresses"]] or [i["name"] for i in ifaces]
        return ("Interface \"%s\" does not exist on this node. Interfaces here: %s. "
                "The interface is node-local -- set it separately on each node."
                % (k.get("interface", ""), ", ".join(names) or "none found"))
    if "script" in text and "security" in text:
        return "Keepalived refused the tracking script; see the output below."
    return "See the keepalived output below."


@app.get("/api/keepalived/status")
def api_keepalived_status():
    """Why this node does or does not hold the virtual IP."""
    cfg = load_config()
    k = cfg["local"]["keepalived"]
    cl = cfg["cluster"]
    ifaces = node_interfaces()
    names = [i["name"] for i in ifaces]
    configured = k.get("interface", "")

    vips = [v.strip().split("/")[0] for v in (cl.get("vips") or "").splitlines() if v.strip()]
    held = []
    rc, out = run(["ip", "-o", "addr"])
    if rc == 0:
        held = [v for v in vips if re.search(r"\binet6? %s/" % re.escape(v), out)]

    rc, svc = run(["systemctl", "is-active", "keepalived"])
    service = (svc.splitlines() or ["unknown"])[0]

    # Validate what Apply would write right now -- this is what names the fault.
    validation = {"ran": False, "ok": None, "output": ""}
    if vrrp.keepalived_wanted(cfg):
        keepalived.write_track_script()
        fd, staging = tempfile.mkstemp(suffix=".conf")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(keepalived.render_keepalived(cfg))
            vrc, vout = run(["keepalived", "-t", "-f", staging], timeout=20)
            validation = {"ran": vrc != 127, "ok": vrc == 0, "output": vout[-4000:]}
        finally:
            if os.path.exists(staging):
                os.unlink(staging)

    journal = ""
    if shutil.which("journalctl"):
        # Enough lines to still contain the last transition on a node that has
        # been up for a while; only the tail is shown.
        lrc, lout = run(["journalctl", "-u", "keepalived", "-n", "200", "--no-pager"],
                        timeout=20)
        if lrc == 0:
            journal = lout[-6000:]

    # The journal names the state exactly, including FAULT, which nothing else
    # can tell apart from BACKUP. But it is not always there to be read: a
    # container has no journal, a node using plain syslog has none either, and
    # on a node that has been up for months the transition has scrolled away.
    # Holding the virtual IP is the same fact observed directly, so it answers
    # when the journal cannot.
    state, source = "", ""
    m = re.findall(r"Entering (\w+) STATE", journal)
    if m:
        state, source = m[-1], "journal"
    elif not vrrp.keepalived_wanted(cfg):
        state, source = "disabled", "settings"
    elif service != "active":
        state, source = "not running", "systemd"
    elif held:
        state, source = "MASTER", "holds the virtual IP"
    elif vips:
        state, source = "BACKUP", "does not hold the virtual IP"

    return jsonify({
        "hostname": socket.gethostname(),
        "enabled": vrrp.keepalived_wanted(cfg),
        "service": service if vrrp.keepalived_wanted(cfg) else "disabled",
        "config_present": KEEPALIVED_CFG.exists(),
        "config_path": str(KEEPALIVED_CFG),
        "interface": configured,
        "interface_exists": configured in names,
        "interfaces": ifaces,
        "vrid": cl.get("vrid"), "priority": k.get("priority"), "state_setting": cl.get("state"),
        "unicast_src": k.get("unicast_src", ""),
        "unicast_peer": [x for x in (k.get("unicast_peer") or "").split() if x],
        "vips": vips, "vip_held": held,
        "vrrp_state": state,
        "vrrp_state_source": source,
        "validation": validation,
        "log": journal,
    })


def _staged(cfg, text, stage):
    """The rendered text, pointed at copies of the files it names, in `stage`.

    haproxy -c reads every errorfile and the SPOE engine, so a check of a
    draft needs them on disk -- but written for real they would outlive a
    draft that is refused, and a stale-page sweep would take files the live
    haproxy.cfg still names. So the check gets its own copies, and only
    do_apply writes the real ones, after the check has passed.
    """
    pages = os.path.join(stage, "error-pages")
    os.mkdir(pages)
    for path, content in errorpages.files(cfg).items():
        with open(os.path.join(pages, path.name), "wb") as f:
            f.write(content)
    spoe = os.path.join(stage, "crowdsec.cfg")
    with open(spoe, "w") as f:
        f.write(crowdsec.spoe_text(cfg))
    return text.replace(str(ERROR_DIR) + "/", pages + "/").replace(str(CROWDSEC_SPOE), spoe)


def _haproxy_check(cfg, text=None):
    """haproxy -c over this configuration, against staged copies of its files:
    (rc, output, text). 127 means no haproxy here."""
    text = haproxy.render_haproxy(cfg) if text is None else text
    with tempfile.TemporaryDirectory(prefix="ham-check-") as stage:
        path = os.path.join(stage, "haproxy.cfg")
        with open(path, "w") as f:
            f.write(_staged(cfg, text, stage))
        rc, out = run(["haproxy", "-c", "-f", path], timeout=30)
    return rc, out, text


def check_rendered(cfg):
    """Run haproxy -c and keepalived -t over what this configuration renders to.

    Returns (ok, message). Used before saving settings, so a directive that
    cannot work is refused at the point it is typed rather than being stored
    and then blocking every Apply. Nothing is written for real here.
    """
    problems = []
    try:
        rc, out, _text = _haproxy_check(cfg)
        if rc not in (0, 127):
            problems.append("HAProxy rejected it:\n" + out.strip())
    except Exception as e:
        problems.append("could not render haproxy.cfg: %s" % e)

    if vrrp.keepalived_wanted(cfg):
        keepalived.write_track_script()
        fd, kstaging = tempfile.mkstemp(suffix=".conf")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(keepalived.render_keepalived(cfg))
            rc, out = run(["keepalived", "-t", "-f", kstaging], timeout=30)
            if rc not in (0, 127):
                problems.append("Keepalived rejected it:\n" + out.strip())
        except Exception as e:
            problems.append("could not render keepalived.conf: %s" % e)
        finally:
            if os.path.exists(kstaging):
                os.unlink(kstaging)

    if problems:
        return False, "\n\n".join(problems)
    return True, "haproxy -c accepts it" + (" and keepalived -t accepts it" if vrrp.keepalived_wanted(cfg) else "")


def draft_with(section, settings, shared=False):
    """This configuration as it would be with those settings in place.

    shared=True puts them in the cluster-wide section instead of a
    section's own settings.
    """
    draft = copy.deepcopy(load_config())
    if shared:
        draft["cluster"].update({k: v for k, v in settings.items() if k in CLUSTER_KEYS})
    else:
        draft[section]["settings"].update(settings)
    return draft


@app.post("/api/validate")
def api_validate():
    """Check settings without saving them."""
    body = request.get_json(force=True, silent=True) or {}
    section = body.get("section") or "haproxy"
    settings = body.get("settings") or {}
    if section == "cluster":
        draft = draft_with(None, settings, shared=True)
    elif section in ("haproxy", "acme"):
        bad = check_setting_types(section, settings)
        if bad:                      # the same rules the save applies, so
            return jsonify({"ok": False, "message": bad})   # Validate cannot
        draft = draft_with(section, settings)               # pass what save rejects
    else:
        return jsonify({"ok": False, "error": "unknown section"}), 400
    ok, message = check_rendered(draft)
    return jsonify({"ok": ok, "message": message})


# One Apply at a time. Separate from _lock, the store's lock: an Apply spends
# most of its time outside the store -- installing a package, resolving names,
# waiting for HAProxy to come up -- and holding the store's lock through that
# froze every save on the node and every push into it. Taken first, always;
# nothing that holds _lock may wait for this one.
_apply_lock = threading.RLock()


def _install_wanted(cfg):
    """Fetch the packages this configuration wants and this node lacks: steps.

    Before the store's lock, because an install can take minutes -- the
    scripts allow fifteen -- and a node installing cloudflared under the lock
    answered nothing for that long; the push that brought it the setting
    failed on it. Idempotent: a node that has the package, or tried recently,
    returns at once, and ensure_service then finds it in place.
    """
    steps = []
    for mod, what in ((crowdsec, "crowdsec bouncer"), (cloudflare, "cloudflared")):
        if mod.configured(cfg) and not mod.installed():
            ok, _out = mod.ensure_installed(cfg)
            if ok:
                steps.append(what + " installed")
    return steps


def _protect(path):
    """0640 root:haproxy where that group exists, otherwise 0600.

    haproxy.cfg carries the password hashes of everyone a service asks to
    sign in and the secret that signs the single sign-on cookie, and it was
    world-readable. HAProxy's master runs as root and is what reads the file,
    at start and at every reload; the workers never do. The group is for a
    haproxy -c run by hand as that user.
    """
    try:
        gid = grp.getgrnam("haproxy").gr_gid
        os.chown(path, 0, gid)
        os.chmod(path, 0o640)
    except (KeyError, OSError):
        os.chmod(path, 0o600)


def do_apply(cfg=None, allow_push=True):
    with _apply_lock:
        return _do_apply(cfg, allow_push)


def _do_apply(cfg, allow_push):
    result = {"ok": False, "steps": []}
    # What needs the network -- package repositories, name resolution -- is
    # done before the store is locked, on the configuration as it stands.
    pre = cfg or load_config()
    result["steps"] += _install_wanted(pre)
    unicast = vrrp.derive_unicast_values(pre) if vrrp.keepalived_wanted(pre) else None

    with _lock:
        cfg = cfg or load_config()

        placeholders = ensure_cert_files(cfg)
        if placeholders:
            result["steps"].append("created placeholder certificates: " + ", ".join(placeholders))

        # Checked against staged copies of the files it names, so a refused
        # configuration leaves nothing behind on disk.
        rc, out, text = _haproxy_check(cfg)
        result["haproxy_check"] = out
        if rc == 127:
            result["steps"].append("haproxy binary not found -- validation skipped")
        elif rc != 0:
            result["error"] = ("HAProxy configuration failed validation. Nothing was "
                               "changed." + _haproxy_hint(out))
            log.error("apply refused: haproxy -c rejected the rendered configuration: %s",
                      out.strip()[-400:])
            notify.notify("apply", "Apply was refused on this node",
                   "The generated HAProxy configuration did not validate, so nothing was "
                   "changed and the running configuration is untouched.\n\n%s"
                   % watchdog._why_rejected(out), "error", cfg)
            return result

        # It passed: now the real files, then the services. The pages and the
        # engine first, since the file about to be installed names them; the
        # bouncer before HAProxy, so the first request after the reload finds
        # someone to ask. Fail-open either way.
        pages = errorpages.write_files(cfg)
        if pages:
            result["steps"].append("error pages: " + ", ".join(pages))
        cs_files = crowdsec.write_files(cfg)
        step, warning = crowdsec.ensure_service(cfg, changed=bool(cs_files))
        if step:
            result["steps"].append(step)
        if warning:
            result.setdefault("warnings", []).append(warning)
        # cloudflared, the same way: running while Cloudflare is on.
        cf_files = cloudflare.write_files(cfg) if cloudflare.installed() else []
        step, warning = cloudflare.ensure_service(cfg, changed=CLOUDFLARED_ENV.name in cf_files)
        if step:
            result["steps"].append(step)
        if warning:
            result.setdefault("warnings", []).append(warning)
        fd, staging = tempfile.mkstemp(suffix=".cfg")
        with os.fdopen(fd, "w") as f:
            f.write(text)

        HAPROXY_CFG.parent.mkdir(parents=True, exist_ok=True)
        if HAPROXY_CFG.exists():
            bak = str(HAPROXY_CFG) + ".bak"
            shutil.copy2(HAPROXY_CFG, bak)
            _protect(bak)                  # the copy keeps the old file's mode
        shutil.move(staging, HAPROXY_CFG)
        _protect(HAPROXY_CFG)
        rc_haproxy, out_haproxy = run(["systemctl", "reload-or-restart", "haproxy"])
        result["steps"].append("haproxy reload: " + ("ok" if rc_haproxy == 0 else out_haproxy))

        k = cfg["local"]["keepalived"]
        if vrrp.keepalived_wanted(cfg):
            if vrrp.derive_unicast(cfg, unicast):
                result["steps"].append(
                    "unicast peers filled in from the node list: %s"
                    % ((k.get("unicast_peer") or "").replace("\n", ", ") or "none -- using multicast"))
            # Before the configuration that names it is validated, so
            # keepalived -t is checking something that exists and a reload can
            # never land on a missing script.
            keepalived.write_track_script()
            ktext = keepalived.render_keepalived(cfg)
            fd, kstaging = tempfile.mkstemp(suffix=".conf")
            with os.fdopen(fd, "w") as f:
                f.write(ktext)
            rc, out = run(["keepalived", "-t", "-f", kstaging])
            if rc not in (0, 127):
                os.unlink(kstaging)
                # Loud, not a step line: keepalived.conf is left untouched here,
                # so the node keeps whatever it had -- or never starts at all,
                # and every node sits passive with no VIP anywhere.
                result["steps"].append("keepalived config NOT updated")
                result.setdefault("warnings", []).append(
                    "Keepalived configuration was rejected, so /etc/keepalived/keepalived.conf "
                    "was left unchanged and Keepalived is still running the old configuration "
                    "(or not running at all). " + _keepalived_hint(out, k))
                result["keepalived_check"] = out
            else:
                KEEPALIVED_CFG.parent.mkdir(parents=True, exist_ok=True)
                if KEEPALIVED_CFG.exists():
                    shutil.copy2(KEEPALIVED_CFG, str(KEEPALIVED_CFG) + ".bak")
                shutil.move(kstaging, KEEPALIVED_CFG)
                rc, out = run(["systemctl", "reload-or-restart", "keepalived"])
                result["steps"].append("keepalived reload: " + ("ok" if rc == 0 else out))
                if rc != 0:
                    result.setdefault("warnings", []).append(
                        "Keepalived did not reload: %s. Without it this node cannot take the "
                        "virtual IP." % out.strip()[:300])
        # What this Apply changed in the configuration itself -- the unicast
        # addresses it filled in -- is saved now; the applied marker waits
        # below until HAProxy has been seen running what was written.
        save_config(cfg)

    # Did the configuration this apply rendered actually take effect? If it
    # was rolled back, HAProxy is running the previous one, and marking the
    # new config "applied" would make the dirty indicator lie -- it would
    # read clean while the proxy serves something else, and never prompt the
    # re-apply the fix needs. Waited for with the store's lock released: the
    # wait can run to ten seconds, and nothing here reads or writes the store.
    haproxy_took_effect = True
    if rc_haproxy == 0:
        # systemctl returning zero means the command was accepted, not that
        # HAProxy is serving. A configuration that passes haproxy -c can
        # still fail to start -- a port already taken is the classic one,
        # because -c never binds anything -- and the node is then simply
        # not listening, with nothing having reported a failure.
        bad = _haproxy_not_serving()
        if bad:
            log.error("haproxy is not serving after the reload: %s", bad)
            restored = _restore_previous_haproxy_cfg()
            haproxy_took_effect = False
            result["steps"].append("haproxy is not serving: " + bad)
            result.setdefault("warnings", []).append(
                "HAProxy accepted the reload but is not serving: %s. %s This node is "
                "not answering on its own address; if it holds the virtual IP, "
                "Keepalived will hand that over. The log says why: "
                "journalctl -u haproxy -n 50" % (bad, restored))
            notify.notify("apply", "HAProxy is not serving on this node",
                   "The configuration was written and validated, and the reload was "
                   "accepted, but HAProxy is not answering afterwards: %s\n\n%s"
                   % (bad, restored), "error", cfg)
        else:
            log.info("applied: haproxy.cfg written and reloaded")
    else:
        haproxy_took_effect = False
        log.error("applied haproxy.cfg but the reload failed: %s", out_haproxy.strip()[:300])
        notify.notify("apply", "HAProxy did not reload on this node",
               "The new configuration was written and validated, but HAProxy did not "
               "reload, so it is still running the previous one.\n\n%s"
               % out_haproxy.strip()[:400], "error", cfg)

    # Advance the applied marker only if HAProxy is really running this
    # config. On a rollback or a failed reload it is not, so the marker
    # stays where it was -- the node reads dirty and asks to re-apply once
    # the cause (a taken port, say) is cleared. The marker is of what was
    # rendered, set on the configuration as it is now: an edit saved during
    # the wait then reads as waiting, which it is.
    if haproxy_took_effect:
        with _lock:
            cur = load_config()
            cur["_meta"]["applied_hash"] = config_hash(cfg)
            save_config(cur)
    result["ok"] = True

    # The push talks to every other node over the network, and an unresponsive
    # one can hold it for the full timeout. That must happen with the lock
    # released, or this node's own UI is unusable until the slowest peer gives
    # up. cfg is already saved, so the snapshot being pushed is the applied one.
    # This node's own revision has just moved, so the health collected before
    # it would report this node as holding something it no longer holds.
    cluster.invalidate()
    # Cloudflare is told once, by the node the change was made on, and after
    # HAProxy here is ready for what Cloudflare will send. Outside the lock,
    # like the push: it is a conversation over the network. A passive node
    # re-applying what it holds says nothing -- it may be behind.
    passive = auth.node_role(cfg)[0] == "passive"
    if allow_push and result.get("ok") and not passive:
        steps, warnings = cloudflare.reconcile(cfg)
        result["steps"] += steps
        if warnings:
            result.setdefault("warnings", []).extend(warnings)
        # What was told is noted in the shared configuration, so the push
        # below carries it: the other nodes then know Cloudflare is in step.
        cfg = load_config()
    if allow_push and passive and cfg["local"]["sync"].get("auto_sync") and sync.enabled_peers(cfg):
        # The shared configuration is pushed from the node that holds the
        # virtual IP. A passive node that pushed what it holds would hand the
        # cluster whatever was changed on the wrong node -- and after an
        # edit made here under the lifted lock, its revision would win.
        result["steps"].append("auto-sync skipped: this node is passive, so the "
                               "active node is the one that pushes")
    elif allow_push and cfg["local"]["sync"].get("auto_sync") and sync.enabled_peers(cfg):
        r = sync.sync_push(cfg)
        result["steps"].append("auto-sync to %d peer(s): " % len(sync.enabled_peers(cfg)) +
                               ("ok" if r.get("ok") else str(r.get("error"))))
        if not r.get("ok"):
            result.setdefault("warnings", []).append(
                "This node applied its own configuration, but syncing it to the other "
                "nodes failed: %s" % r.get("error"))
        if r.get("warning"):
            result.setdefault("warnings", []).append(r["warning"])
    return result


@app.get("/api/preview")
def api_preview():
    cfg = load_config()
    ka = keepalived.render_keepalived(cfg) if vrrp.keepalived_wanted(cfg) else \
        "# No virtual IP is set (Cluster, under Shared settings), so Keepalived is not used."
    return jsonify({"haproxy": haproxy.render_haproxy(cfg), "keepalived": ka})


@app.post("/api/apply")
def api_apply():
    return jsonify(do_apply())


@app.get("/api/status")
def api_status():
    """How this node is. `?brief=1` leaves out the per-object tags.

    Those name what differs between nodes, which only the cluster comparison
    reads -- and it asks for them only when the nodes disagree. The browser
    polls this every ten seconds from every open tab, and with 180 services
    the tags were 66 of its 67 kB.
    """
    cfg = load_config()
    brief = request.args.get("brief") == "1"

    def svc_state(name):
        rc, out = run(["systemctl", "is-active", name])
        return out.splitlines()[0] if out else "unknown"

    vips = [v.strip().split("/")[0] for v in (cfg["cluster"].get("vips") or "").splitlines() if v.strip()]
    held = []
    if vips:
        rc, out = run(["ip", "-o", "addr"])
        if rc == 0:
            held = [v for v in vips if re.search(r"\binet6? %s/" % re.escape(v), out)]

    issue_log = cfg["_meta"].get("issue_log") or {}
    certs = []
    for c in merged(cfg)["acme"]["certificates"]:
        info = cert_details(cert_path(c))
        info["id"] = c["id"]
        info["name"] = c["name"]
        info["domains"] = parse_domains(c)
        info["auto_renew"] = c.get("auto_renew", True)
        # Names on the record that the issued file does not cover. Adding a
        # name to a certificate does not reissue it, so until it is issued
        # again those names are served the wrong certificate -- which looks
        # like the address being down rather than like a certificate problem.
        covered = info.get("names") or []
        info["not_issued_for"] = [
            d for d in info["domains"]
            if covered and not any(n == d.lower() or
                                   (n.startswith("*.") and wizard.domain_covers(n, d))
                                   for n in covered)]
        last = issue_log.get(c["id"])
        if last:
            # The full acme.sh log is fetched on demand from /api/acme/log/<id>.
            info["last_issue"] = {k: v for k, v in last.items() if k != "log"}
            info["last_issue"]["has_log"] = bool(last.get("log"))
        else:
            info["last_issue"] = None
        certs.append(info)

    objects = {} if brief else shared_objects(cfg)
    upd = cfg["_meta"].get("update") or {}
    ro, ro_why = auth.readonly_state(cfg)
    # Whether the passive-node lock has been lifted by hand, so the UI can
    # show it and offer to put it back.
    override = auth.session_unlocked(cfg) and auth.node_role(cfg)[0] == "passive" \
        and bool(sync.enabled_peers(cfg))
    out = {
        "read_only": ro,
        "read_only_reason": ro_why,
        "edit_override": override,
        "hostname": socket.gethostname(),
        "version": VERSION,
        "update_available": bool(upd.get("latest")) and updates.is_newer(upd["latest"], VERSION),
        "latest_version": upd.get("latest", ""),
        "haproxy": svc_state("haproxy"),
        "keepalived": svc_state("keepalived") if vrrp.keepalived_wanted(cfg) else "disabled",
        "vips": vips,
        "vip_held": held,
        "role": ("active" if held else "passive") if vips else "standalone",
        "dirty": cfg["_meta"].get("applied_hash") != config_hash(cfg),
        "crowdsec": crowdsec.summary(cfg),
        "cloudflare": cloudflare.summary(cfg),
        # Which shared configuration this node holds. Two nodes with the same
        # fingerprint agree; different fingerprints mean one of them is behind,
        # and the revision says which.
        "config_rev": int(cfg["_meta"].get("shared_rev") or 0),
        # Worked out now, as a push works it out, not read from the last
        # save: an upgrade that adds a shared setting changes the fingerprint
        # of what is held without a save, and the stored one then disagreed
        # with what this same node sent -- "changed independently", said the
        # Cluster page, until something happened to be saved.
        "config_fp": shared_fingerprint(cfg),
        # One tag per collection, so a disagreement can name the part it is in.
        "config_parts": shared_parts(cfg),
        # And one per object, so a disagreement can name the object rather
        # than the collection it is somewhere inside.
        "config_objects": objects or {},
        "config_objects_capped": objects is None,
        # Set when this node took a configuration and then did not match it,
        # which can only mean something node-specific travelled with it.
        # Only one this version recorded: before 2.5.1 a rolling upgrade
        # recorded one that was the versions' difference, not a leak (#44).
        "config_leak": _leak_note(cfg),
        "certs": certs,
        "acme_installed": Path(ACME_SH).exists(),
        "renews_here": acme.renewal_runs_here(cfg)[0],
        "renewal_note": acme.renewal_runs_here(cfg)[1],
        "peers": len(cfg["local"]["sync"].get("peers") or []),
        "api_key_fp": auth.key_fingerprint(cfg["local"].get("api_key")),
        "sync_available": _requests is not None,
    }
    if brief:
        out["brief"] = True     # so a reader can tell "left out" from "none"
    return jsonify(out)


def _leak_note(cfg):
    note = cfg["_meta"].get("config_leak")
    return note if isinstance(note, dict) and note.get("version") == VERSION else None


@app.get("/api/ping")
def api_ping():
    return jsonify({"ok": True, "node": socket.gethostname()})


# --------------------------------------------------------------------------
# ACME (acme.sh)
