# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Alex Van de Putte
"""The haproxy.cfg renderer."""

from datetime import datetime
from datetime import timezone
import base64
import functools
import re
import socket
import time

from .base import CERT_DIR, PORT
from .config import merged
from .util import _by_id, _sec, cert_path, rule_cond_ids, run
from .validate import HTTP_ONLY_CONDS, TCP_ONLY_CONDS
from . import access, cloudflare, crowdsec, errorpages, oauth

# --------------------------------------------------------------------------

def _redirect_target(value):
    """An address for `http-request redirect`: HAProxy reads that argument as
    a log-format string, where a % begins a variable, so a literal one --
    /docs%20v2 -- is written %%."""
    return _line_safe(value).replace("%", "%%")


def redirect_code(value):
    """A pool's redirect status as a number; 301 for anything that is not one
    of the four a redirect can be answered with."""
    try:
        code = int(value or 301)
    except (TypeError, ValueError):
        return 301
    return code if code in (301, 302, 307, 308) else 301


def _line_safe(value):
    """Strip anything that could end the line and begin a new directive.

    `_sec` is for names that must become a bare token; this is for values
    that legitimately hold richer text -- an address, a URI, an ACL pattern --
    where the only thing that must never survive is a control character. A
    newline in a field meant to hold one address is how an operator could
    smuggle a second directive that `haproxy -c` then accepts; without this
    the field is trusted to be one line, and nothing enforces it.
    """
    return re.sub(r"[\x00-\x1f\x7f]", "", "" if value is None else str(value)).strip()


def _one_line(value):
    """A value that is one line of its own directive and nothing more: a
    control character goes, and so does a `#` with everything after it,
    which HAProxy would read as a comment -- taking the rest of the line,
    an `if` condition included, with it."""
    return _line_safe(value).split("#", 1)[0].strip()


def _word(value):
    """A value that is one bare word on its line. HAProxy reads the word
    after a space as the next keyword -- "10.0.0.1:80 disabled" is a server
    that is disabled -- so only the first word is written. The forms refuse
    such values; this is for one that was stored before they did."""
    words = _one_line(value).split()
    return words[0] if words else ""


def _quoted(value):
    """A value as a double-quoted HAProxy string, for text that may hold a
    `#`, a space or a quote and must still be read as one argument: a
    redirect location, a header's value. Inside double quotes HAProxy keeps
    `#` literal and recognises three escapes -- the quote, the backslash and
    the dollar sign, which would otherwise start a variable -- so those are
    the three escaped. A control character cannot be quoted and goes."""
    return '"%s"' % re.sub(r'(["\\$])', r"\\\1", _line_safe(value))


# A browser puts the port in the Host header whenever it is not the scheme's
# default -- "app.example.com:3456" -- so a host compared as sent never matches
# a service on any other port. The port is cut off first: only a trailing
# ":digits", which leaves an IPv6 literal ("[2001:db8::1]") whole where
# field(1,:) would cut it at its first colon. Single quotes, because HAProxy
# expands $ inside double ones. regsub is as old as 1.6, so this holds on every
# HAProxy a distribution still ships. A prefix is not affected by what follows
# it, so starts-with needs none of this.
HOST = "hdr(host),regsub(':[0-9]+$','')"

def _host_test(c):
    """host_matches: the names as given, or -- when one of them is a wildcard
    -- all of them as anchored patterns. *.example.com stands for one label,
    as a wildcard certificate does: a.example.com, not example.com, not
    a.b.example.com, so a name is never routed where its certificate cannot
    follow."""
    values = c.get("value", "").split()
    if not any(v.startswith("*.") for v in values):
        return "%s -i %s" % (HOST, c.get("value", ""))
    def pattern(v):
        if v.startswith("*."):
            return "^[^.]+" + re.escape(v[1:]) + "$"
        return "^" + re.escape(v) + "$"
    return "%s -m reg -i %s" % (HOST, " ".join(pattern(v) for v in values))


COND_MAP = {
    "host_matches":     _host_test,
    "host_starts_with": lambda c: "hdr_beg(host) -i %s" % c.get("value", ""),
    "host_ends_with":   lambda c: "%s -m end -i %s" % (HOST, c.get("value", "")),
    "path_matches":     lambda c: "path %s" % c.get("value", ""),
    "path_starts_with": lambda c: "path_beg %s" % c.get("value", ""),
    "path_ends_with":   lambda c: "path_end %s" % c.get("value", ""),
    "path_contains":    lambda c: "path_sub %s" % c.get("value", ""),
    "url_parameter":    lambda c: "url_param(%s) -i %s" % (c.get("param", ""), c.get("value", "")),
    "http_header":      lambda c: "hdr(%s) -i %s" % (c.get("param", ""), c.get("value", "")),
    "source_ip":        lambda c: "src %s" % c.get("value", ""),
    "ssl_sni":          lambda c: "req.ssl_sni -i %s" % c.get("value", ""),
    "custom":           lambda c: c.get("value", ""),
    # "source_list" is not here: it names an address list, which takes the
    # configuration to look up, and may need more than one line.
}


def _cond_expr(c):
    """What a condition's acl line tests. A typed value holding a `#` is not
    written cut at the comment mark, which would quietly test less than was
    typed: the ACL is declared as never matching and the line says why. The
    forms refuse such a value; this is for one stored before they did. A
    custom condition is the raw-ACL field and is written as it is."""
    ctype = c.get("type", "custom")
    expr = _line_safe(COND_MAP.get(ctype, COND_MAP["custom"])(c))
    if ctype != "custom" and "#" in expr:
        return "always_false  # the value holds a #, which would be read as a comment; refused"
    return expr


def _never_matches(c, mode):
    """A comment ahead of a condition declared on a listener that can never
    have what it tests, or [] where it can. HAProxy accepts such an ACL
    and it silently never holds; the line in the preview says so."""
    ctype = c.get("type", "custom")
    if mode == "tcp" and ctype in HTTP_ONLY_CONDS:
        return ["# \"%s\" tests the HTTP request, which this TCP listener never reads: it never matches here"
                % _sec(c.get("name"))]
    if mode == "http" and ctype in TCP_ONLY_CONDS:
        return ["# \"%s\" tests the TLS server name in the raw hello, which an HTTP listener never sees: "
                "it never matches here" % _sec(c.get("name"))]
    return []


# HAProxy reads at most 64 words from a line. A list of addresses longer than
# this is declared as a named ACL over several lines -- the same name declared
# again adds to the set -- rather than inline, where it cannot be split.
SRC_PER_LINE = 40


def _src_acl(name, nets):
    """The acl lines declaring `name` as "the source is one of these".

    An empty list matches nobody, stated as such: `src` with no pattern is
    a parse error, and leaving the ACL out would make every rule that names
    it fail to parse instead.
    """
    if not nets:
        return ["acl %s always_false" % name]
    return ["acl %s src %s" % (name, " ".join(nets[i:i + SRC_PER_LINE]))
            for i in range(0, len(nets), SRC_PER_LINE)]


def _src_test(declared, name, nets):
    """The test "the source is one of these", for use inside a condition.

    A short list is tested inline, as it always was. A long one is declared
    first as a named ACL -- the lines go on `declared`, for the caller to
    write ahead of the test -- and the test names it.
    """
    if len(nets) <= SRC_PER_LINE:
        return "{ src %s }" % " ".join(nets)
    declared.extend(_src_acl(name, nets))
    return name


def acl_name(cond):
    """The ACL a condition is declared as: acl_ and its name as a token."""
    return cond.get("acl") or "acl_" + _sec(cond["name"])


def with_acl_names(conditions):
    """The conditions by id, each carrying the ACL name it renders under.

    Two conditions whose names become the same token -- "host a" and
    "host_a", or the same name twice -- would otherwise declare one ACL
    twice, and HAProxy reads a second declaration as more patterns for the
    first: every rule testing either would then match both. The forms
    refuse such a pair; one stored before they did keeps its name for the
    first condition and is told apart by its id for the rest.
    """
    out, taken = {}, set()
    for c in conditions:
        if "id" not in c:
            continue
        base = "acl_" + _sec(c.get("name"))
        token = base
        if token in taken:
            token = "%s_%s" % (base, _sec(str(c["id"]))[:8])
        taken.add(token)
        out[c["id"]] = dict(c, acl=token)
    return out


def _rule_test(rule, conds):
    """The " if ..." a rule's line ends with, or "" for one that always applies.

    A rule tests two lists: `any_of`, of which one must hold, and
    `conditions`, which must all hold. HAProxy has no parentheses, so
    "(A or B) and X" is written out as the alternatives it is: "A X || B X".
    Before 2.0 a rule had one list and an operator; "or" over that list is
    read as alternatives alone, so such a rule renders as it did.
    """
    def name(cid):
        c = conds.get(cid)
        return (("!" if c.get("negate") else "") + acl_name(c)) if c else None

    any_of = [n for n in map(name, rule.get("any_of") or []) if n]
    all_of = [n for n in map(name, rule.get("conditions") or []) if n]
    if rule.get("operator") == "or":
        any_of, all_of = any_of + all_of, []
    if any_of:
        expr = " || ".join(" ".join([a] + all_of) for a in any_of)
    elif all_of:
        expr = " ".join(all_of)
    else:
        return ""
    return " %s %s" % (rule.get("test", "if"), expr)


_UNITS = {"us": 0.001, "ms": 1, "s": 1000, "m": 60000, "h": 3600000, "d": 86400000}


def _ms(value):
    """An HAProxy time in milliseconds, or None when it is not one."""
    m = re.fullmatch(r"\s*(\d+)\s*(us|ms|s|m|h|d)?\s*", str(value or ""))
    return int(int(m.group(1)) * _UNITS[m.group(2) or "ms"]) if m else None


_version = {"at": 0.0, "value": None}


def haproxy_version():
    """(major, minor) of the HAProxy on this node, or None when it cannot be
    asked. Asked again every few minutes: a package upgrade changes it under
    a running app."""
    if time.time() - _version["at"] > 300:
        rc, out = run(["haproxy", "-v"], timeout=10)
        m = re.search(r"version (\d+)\.(\d+)", out or "") if rc == 0 else None
        _version.update(at=time.time(), value=(int(m.group(1)), int(m.group(2))) if m else None)
    return _version["value"]


# `http-request set-timeout client` came with HAProxy 3.0; before it only the
# server and tunnel timeouts could be set for one request.
CLIENT_TIMEOUT_SINCE = (3, 0)


def _long_client_timeout(pool, st):
    """The client timeout a request for this pool should be given, or "".

    A pool's server timeout says how long its connections are meant to last,
    but the listener holds the visitor's side to the client timeout that
    stands for everything, 50 s unless changed. A stream that is quiet in
    both directions -- gRPC, with its request still open -- is cut by that,
    whatever the pool says. So a pool that waits longer than the listener
    lends the listener its patience, for its own requests. Never shorter:
    a pool with a short server timeout leaves the client timeout alone.
    """
    if not pool or pool.get("mode", "http") != "http" or (pool.get("redirect_to") or "").strip():
        return ""
    own = _ms(pool.get("timeout_server"))
    base = _ms(st.get("timeout_client") or "50s")
    if own is None or base is None or own <= base:
        return ""
    return _sec(str(pool["timeout_server"]).strip())


def _hosts_of(rule, conds):
    """The host names a rule can match, or None when that cannot be told
    from its conditions: none of them names a host, or one is negated."""
    hosts = set()
    for cid in rule_cond_ids(rule):
        c = conds.get(cid)
        if c and c.get("type") == "host_matches" and c.get("value"):
            if c.get("negate"):
                return None
            hosts.add(str(c["value"]).strip().lower())
    return frozenset(hosts) or None


def _may_overlap(a, b):
    """Could one request match both rules? Two rules that name different
    hosts cannot; anything less certain is taken as yes."""
    if a is None or b is None:
        return True
    return not a.isdisjoint(b) or any("*" in h for h in a | b)


def _last_word(routed, catch_all=None):
    """Lines that set something per request, so that it follows the routing.

    `routed` is the listener's routing rules in order: (test, hosts, value),
    value empty for a rule that sets nothing. HAProxy routes by the first
    rule that matches, but of several lines that set the same thing the last
    to match holds. So the lines go in reverse, and a rule that sets nothing
    takes it back where a later rule it shadows would have set it: the rule
    that routes a request is then the one that decides. `catch_all` is the
    value for what no rule routes. Returns [(test, value or None)].
    """
    out, armed = [], []
    if catch_all:
        out.append(("", catch_all))
        armed.append(None)
    for test, hosts, value in reversed(routed):
        if value:
            out.append((test, value))
            armed.append(hosts)
        elif any(_may_overlap(hosts, h) for h in armed):
            out.append((test, None))
    return out


def _speaks_grpc(pool, servers):
    """Is this pool's service gRPC: HTTP/2 to its servers, asked for on the
    service or on one of its servers."""
    return bool(pool) and pool.get("mode", "http") == "http" and bool(
        pool.get("server_http2") or any((servers.get(sid) or {}).get("http2") for sid in pool.get("servers") or []))


def _rule_line(rule, conds, backends):
    suffix = _rule_test(rule, conds)
    t = rule.get("type")
    # param1/param2 hold values (a URL, a header name and value). A header
    # name is one word; a location and a header's value are written quoted,
    # so a `#` or a space in them stays part of the value rather than ending
    # the line ahead of its condition -- except a "custom" rule, which is the
    # deliberate raw-directive field and stays verbatim.
    p1 = rule.get("param1", "") if t == "custom" else _line_safe(rule.get("param1", ""))
    p2 = _quoted(rule.get("param2", ""))
    if t == "use_backend":
        be = backends.get(rule.get("backend"))
        return ("use_backend be_%s%s" % (_sec(be["name"]), suffix)) if be else None
    if t == "redirect_scheme_https":
        return "http-request redirect scheme https code 301" + suffix
    if t == "redirect_location":
        return "http-request redirect location %s code 302%s" % (_quoted(_redirect_target(p1)), suffix)
    if t == "http_request_deny":
        return "http-request deny" + suffix
    if t == "http_request_set_header":
        return "http-request set-header %s %s%s" % (_word(p1), p2, suffix)
    if t == "http_request_del_header":
        return "http-request del-header %s%s" % (_word(p1), suffix)
    if t == "http_response_set_header":
        return "http-response set-header %s %s%s" % (_word(p1), p2, suffix)
    if t == "tcp_request_content_accept":
        return "tcp-request content accept" + suffix
    if t == "tcp_request_content_reject":
        return "tcp-request content reject" + suffix
    if t == "custom":
        return (p1 + suffix) if p1 else None
    return None


# Two words per certificate against HAProxy's 64-word line limit, less the
# words the bind line already uses. Twenty is comfortably under it.
MAX_INLINE_CERTS = 20


@functools.lru_cache(maxsize=1)
def ipv6_available():
    """Can this node listen on IPv6? Asked once per process by binding the
    unspecified address, dual-stack, to a spare port. A kernel without IPv6
    refuses the socket outright, and a listener that cannot bind would stop
    HAProxy from starting at all."""
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            s.bind(("::", 0))
            return True
        finally:
            s.close()
    except OSError:
        return False


def _bind_addresses(addr, st):
    """A listener's address as HAProxy is given it: every IPv4 address is
    joined by every IPv6 one where IPv6 is wanted and works. A specific
    address -- a virtual IP -- is left exactly as it is.

    Two binds, not one dual-stack socket (`:::port v4v6`): on that socket
    the kernel hands HAProxy an IPv4 client as ::ffff:203.0.113.7, and that
    is what the log, X-Forwarded-For, the PROXY protocol and CrowdSec would
    then be given."""
    if addr.startswith("0.0.0.0:") and st.get("ipv6", True) and ipv6_available():
        return [addr, ":::%s v6only" % addr.split(":", 1)[1]]
    return [addr]


DEFAULT_SITE_BACKEND = "bk_default_site"


def _default_site_lines(st):
    """The backend that answers hosts no service answers, or [] for HAProxy's
    own 503, as before."""
    kind = st.get("default_site") or "503"
    if kind == "404":
        # No payload: HAProxy answers with the 404 error page when there is
        # one, its own otherwise.
        action = "http-request return status 404"
    elif kind == "drop":
        action = "http-request silent-drop"
    elif kind == "redirect" and (st.get("default_site_url") or "").strip():
        action = "http-request redirect location %s code 302" % _quoted(_redirect_target(st["default_site_url"]))
    else:
        return []
    return ["backend " + DEFAULT_SITE_BACKEND, "    mode http", "    " + action, ""]


def _rate_limit(be):
    """A pool's ceiling per client address: (requests, window in seconds).

    (0, 0) when there is none. Anything that is not a positive whole number
    is no limit rather than a broken one -- the form refuses such values, and
    the renderer must never write a directive HAProxy would trip over."""
    def num(key, default):
        v = be.get(key)
        s = "" if v is None else str(v).strip()
        return int(s) if s else default
    try:
        rate, window = num("rate_limit", 0), num("rate_window", 10)
    except ValueError:
        return 0, 0
    return (rate, window) if rate > 0 and window > 0 else (0, 0)


# A Real Server's proxy_protocol setting, and the server keyword each value
# becomes. Anything else -- empty, missing, mistyped -- sends no PROXY line.
PROXY_PROTOCOL = {"v1": "send-proxy", "v2": "send-proxy-v2"}


def render_haproxy(cfg):
    """What this node serves: the shared configuration plus its own objects.

    Merged here rather than by every caller, so nothing can render a
    configuration that leaves out the service publishing this node's own
    management UI.
    """
    # Asked of the shared configuration, before this node's own objects join
    # it: the tunnel's routes are one thing for the whole cluster.
    cf_routes = cloudflare.routes(cfg)
    cfg = merged(cfg)
    hp = cfg["haproxy"]
    st = hp["settings"]
    ac = cfg["acme"]["settings"]
    servers = _by_id(hp["servers"])
    backends = _by_id(hp["backends"])
    checks = _by_id(hp["healthchecks"])
    conds = with_acl_names(hp["conditions"])
    rules = _by_id(hp["rules"])
    certs = _by_id(cfg["acme"]["certificates"])
    acme_on = bool(ac.get("enabled") and ac.get("haproxy_integration"))
    sso = oauth.settings_of(cfg)
    sso_ready = oauth.ready(sso)
    sso_on = sso_ready and any(b.get("oauth_enabled") and b.get("enabled", True)
                               for b in hp["backends"])

    L = []
    A = L.append
    A("# Generated by haproxy-manager at %s" % datetime.now(timezone.utc).isoformat(timespec="seconds"))
    A("# Do not edit by hand -- changes are overwritten on Apply.")
    A("")
    A("global")
    A("    log /dev/log local0")
    A("    stats socket /run/haproxy/admin.sock mode 660 level admin expose-fd listeners")
    A("    stats timeout 30s")
    # The workers drop to the haproxy user (every distribution's package
    # creates it) once the ports are bound; the master stays root, so a reload
    # can bind again. No real chroot: HAProxy logs through /dev/log, which a
    # chroot would hide. 'chroot /' states that choice, where leaving it out
    # has HAProxy 3.3+ warn about it on every start. A custom global line
    # below overrides any of these.
    A("    user haproxy")
    A("    group haproxy")
    A("    chroot /")
    # One word each: the settings form refuses more, and a value from before
    # it did is cut to its first word rather than read as a second keyword.
    A("    maxconn %s" % (_word(st.get("maxconn")) or 4000))
    if _word(st.get("nbthread")):
        A("    nbthread %s" % _word(st["nbthread"]))
    if _word(st.get("hard_stop_after")):
        A("    hard-stop-after %s" % _word(st["hard_stop_after"]))
    if _word(st.get("ssl_min_ver")):
        A("    ssl-default-bind-options ssl-min-ver %s" % _word(st["ssl_min_ver"]))
    if _word(st.get("ssl_ciphers")):
        A("    ssl-default-bind-ciphers %s" % _word(st["ssl_ciphers"]))
    for ln in crowdsec.global_lines(cfg):
        A("    " + ln)
    for ln in (st.get("custom_global") or "").splitlines():
        if ln.strip():
            A("    " + ln.strip())
    A("")
    A("defaults")
    A("    log global")
    A("    option dontlognull")
    if st.get("redispatch", True):
        A("    option redispatch")
    A("    retries %s" % (_word(st.get("retries", 3)) or 3))
    A("    timeout connect %s" % (_word(st.get("timeout_connect")) or "5s"))
    A("    timeout client %s" % (_word(st.get("timeout_client")) or "50s"))
    A("    timeout server %s" % (_word(st.get("timeout_server")) or "50s"))
    # The error pages every service answers with; a pool may still pick its
    # own. The files are written by the node that applies this, from the
    # same configuration, so naming them here is safe on every node.
    for ln in errorpages.directives(errorpages.everywhere(cfg)):
        A("    " + ln)
    for ln in (st.get("custom_defaults") or "").splitlines():
        if ln.strip():
            A("    " + ln.strip())
    A("")
    if st.get("stats_enabled"):
        A("listen stats")
        A("    bind %s" % (_word(st.get("stats_bind")) or "127.0.0.1:8404"))
        A("    mode http")
        A("    stats enable")
        A("    stats uri %s" % (_word(st.get("stats_uri")) or "/stats"))
        A("    stats refresh 10s")
        A("")

    # Everyone who may be asked to sign in, in one list. Written before the
    # services so it reads in the order it is used: who exists, then what they
    # are let into.
    for ln in access.render_userlist(cfg):
        A(ln)

    for fe in hp["frontends"]:
        if not fe.get("enabled", True):
            continue
        mode = fe.get("mode", "http")
        A("frontend fe_%s" % _sec(fe["name"]))
        ssl_suffix = ""
        if fe.get("ssl_enabled"):
            crts = [str(cert_path(certs[cid])) for cid in (fe.get("certificates") or []) if cid in certs]
            # HAProxy truncates a configuration line after 64 words, and every
            # certificate costs two of them ("crt" and its path), so a listener
            # with enough HTTPS services silently loses the rest and fails to
            # parse. Past a safe count, point it at the directory instead: every
            # certificate this app deploys lives there, and SNI picks the right
            # one either way.
            if len(crts) > MAX_INLINE_CERTS:
                A("    # %d certificates: loading the whole directory, because a"
                  % len(crts))
                A("    # bind line cannot name that many.")
                crts = []
            if crts:
                ssl_suffix = " ssl " + " ".join("crt " + p for p in crts)
            else:
                ssl_suffix = " ssl crt %s/" % CERT_DIR
            if fe.get("http2"):
                ssl_suffix += " alpn h2,http/1.1"
        for b in (fe.get("binds") or "").splitlines():
            if b.strip():
                for addr in _bind_addresses(b.strip(), st):
                    A("    bind %s%s" % (addr, ssl_suffix))
        # Where cloudflared hands over what came down the tunnel: a loopback
        # port of this listener's own, in the clear -- the visitor's TLS ended
        # at Cloudflare.
        cf_binds, cf_decl, cf_asks = ([], [], []) if mode != "http" else \
            cloudflare.frontend_lines(cf_routes, fe)
        for addr in cf_binds:
            A("    bind %s" % addr)
        A("    mode %s" % mode)
        A("    option httplog" if mode == "http" else "    option tcplog")
        # First of all: who the visitor is, when Cloudflare brought them --
        # before the headers below are written from that address, and before
        # anything is decided by it.
        for ln in cf_decl + cf_asks:
            A("    " + ln)
        if mode == "http" and fe.get("forwardfor", True):
            A("    option forwardfor")
            # The names some applications read instead: the visitor's address
            # on its own, and the host it asked for. Set, not added, so a copy
            # a client sends never survives.
            A("    http-request set-header X-Real-IP %[src]")
            A("    http-request set-header X-Forwarded-Host %[req.hdr(host)]")
        # HAProxy runs every http-request rule before any use_backend, whatever
        # order they appear in, and warns on each reload when the file does not
        # say so. Group them the way it will actually evaluate them: ACLs, then
        # request rules, then routing.
        acls, requests, routes = [], [], []

        # CrowdSec first: a banned address is answered before anything else
        # is done for it. HTTP only -- the answer is a page.
        if mode == "http":
            # Which requests are gRPC streams: the ones a service that speaks
            # gRPC is routed by -- and only when that service is the one that
            # takes them, so a rule ahead of it on the same host takes its
            # requests back.
            streams = _last_word([
                (_rule_test(r, conds), _hosts_of(r, conds), _speaks_grpc(backends.get(r.get("backend")), servers))
                for r in (rules.get(rid) for rid in fe.get("rules") or [])
                if r and r.get("type") == "use_backend" and backends.get(r.get("backend"))])
            decl, asks = crowdsec.frontend_lines(cfg, _src_acl, streams)
            acls.extend(decl)
            requests.extend(asks)

        if mode == "http" and fe.get("ssl_enabled"):
            requests.append("http-request set-header X-Forwarded-Proto https if { ssl_fc }")
        if acme_on and mode == "http":
            acls.append("acl acme_challenge path_beg /.well-known/acme-challenge/")
            routes.append("use_backend bk_acme_challenge if acme_challenge")
        if mode == "http" and fe.get("http_to_https") and not fe.get("ssl_enabled"):
            excl = " if !acme_challenge !{ ssl_fc }" if acme_on else " unless { ssl_fc }"
            if cf_decl:
                # Down the tunnel the visitor is on HTTPS already; sending
                # them there again would never end.
                excl = (" if !acme_challenge !{ ssl_fc } !cf_tunnel" if acme_on
                        else " if !{ ssl_fc } !cf_tunnel")
            requests.append("http-request redirect scheme https code 301" + excl)
        if sso_on and mode == "http" and fe.get("ssl_enabled"):
            # The sign-in host: nothing but /.ham-sso/ lives on it, and this
            # app answers that. Dot-segments are refused outright -- HAProxy
            # forwards them literally at this version, and the app's other
            # routes are not for the world.
            acls.append("acl ham_sso_host hdr(host),field(1,:) -i %s" % sso["auth_host"])
            acls.append("acl ham_sso_path path_beg /.ham-sso/")
            requests.append("http-request deny if ham_sso_host { path_sub .. }")
            requests.append('http-request return status 404 content-type "text/plain" '
                            'string "only the sign-in lives on this host" '
                            "if ham_sso_host !ham_sso_path"
                            + (" !acme_challenge" if acme_on else ""))
            routes.append("use_backend bk_ham_sso if ham_sso_host ham_sso_path")

        # named ACLs for every condition referenced by this frontend's rules
        used = []
        for rid in fe.get("rules") or []:
            r = rules.get(rid)
            for cid in rule_cond_ids(r) if r else []:
                if cid in conds and cid not in used:
                    used.append(cid)
        need_inspect = False
        for cid in used:
            c = conds[cid]
            acls.extend(_never_matches(c, mode))
            if c.get("type") == "source_list":
                nets, _bad = access.list_networks(cfg, [c.get("list")])
                acls.extend(_src_acl(acl_name(c), nets))
                continue
            acls.append("acl %s %s" % (acl_name(c), _cond_expr(c)))
            if mode == "tcp" and c.get("type") == "ssl_sni":
                need_inspect = True
        if need_inspect:
            # Hold the connection until the TLS hello is in, so the server
            # name can be read. The accept goes after this listener's own
            # content rules below: HAProxy stops at the first content rule
            # that decides, so an accept ahead of a reject would make the
            # reject dead text.
            requests.append("tcp-request inspect-delay 5s")

        routed = []
        for rid in fe.get("rules") or []:
            r = rules.get(rid)
            if not r:
                continue
            ln = _rule_line(r, conds, backends)
            if not ln:
                continue
            # Relative order is preserved inside each group, so first-match
            # routing and rule precedence are unchanged.
            (routes if ln.startswith("use_backend") else requests).append(ln)
            if mode == "http" and r.get("type") == "use_backend":
                routed.append((_rule_test(r, conds), _hosts_of(r, conds),
                               _long_client_timeout(backends.get(r.get("backend")), st)))
        if need_inspect:
            requests.append("tcp-request content accept if { req_ssl_hello_type 1 }")
        # The client timeout of a service that waits longer than the listener
        # does, for the requests that service takes: the default pool's for
        # what no rule routes, and the listener's own given back where a
        # service that does not wait shadows one that does. Only where
        # HAProxy knows the directive; an older one keeps the listener's.
        if mode == "http" and (haproxy_version() or (0, 0)) >= CLIENT_TIMEOUT_SINCE:
            own = _sec(str(st.get("timeout_client") or "50s").strip())
            for test, wait in _last_word(routed, _long_client_timeout(backends.get(fe.get("default_backend")), st)):
                requests.append("http-request set-timeout client %s%s" % (wait or own, test))

        for ln in acls + requests + routes:
            A("    " + ln)

        db = backends.get(fe.get("default_backend"))
        if db:
            A("    default_backend be_%s" % _sec(db["name"]))
        elif mode == "http" and _default_site_lines(st):
            A("    default_backend " + DEFAULT_SITE_BACKEND)
        for ln in (fe.get("custom") or "").splitlines():
            if ln.strip():
                A("    " + ln.strip())
        A("")

    if acme_on:
        A("backend bk_acme_challenge")
        A("    mode http")
        A("    server acme_sh 127.0.0.1:%s" % ac.get("challenge_port", 9080))
        A("")

    if sso_on:
        A("backend bk_ham_sso")
        A("    mode http")
        A("    server app 127.0.0.1:%s" % PORT)
        A("")

    for be in hp["backends"]:
        mode = be.get("mode", "http")
        A("backend be_%s" % _sec(be["name"]))
        A("    mode %s" % mode)
        if not be.get("enabled", True):
            # Disabled: the pool is still there to be named by the rules and
            # listeners that route to it -- a reference to a backend that is
            # not declared would fail the whole configuration, and with it
            # every Apply until the pool was turned on again. It just has no
            # servers, and answers as a pool with every server down does: a
            # 503, the error page for it when there is one, or a refused
            # connection in TCP.
            A("    # this pool is disabled: no servers, every request is answered 503"
              if mode == "http" else
              "    # this pool is disabled: no servers, every connection is refused")
            A("    http-request return status 503" if mode == "http" else "    tcp-request content reject")
            A("")
            continue
        A("    balance %s" % (_one_line(be.get("balance")) or "roundrobin"))
        hc = checks.get(be.get("healthcheck")) if be.get("healthcheck_enabled") else None
        inter = _word(hc.get("interval") if hc else None) or "2s"
        if hc:
            htype = hc.get("type")
            if htype == "http":
                # An HTTP check can front a TCP service -- Patroni's /master on
                # 8008 deciding which PostgreSQL takes connections on 5432.
                method = _sec(hc.get("http_method") or "GET")
                uri = _word(hc.get("http_uri")) or "/"
                ver, host_hdr = hc.get("http_version"), _word(hc.get("http_host"))
                if ver or host_hdr:
                    # the form that can carry a version and headers
                    A("    option httpchk")
                    send = "    http-check send meth %s uri %s" % (method, uri)
                    if ver in ("HTTP/1.0", "HTTP/1.1", "HTTP/2"):
                        send += " ver %s" % ver      # the slash must survive sanitising
                    if host_hdr:
                        # As typed: a Host header carries its port after a
                        # colon, which a token would not keep.
                        send += " hdr Host %s" % host_hdr
                    A(send)
                else:
                    A("    option httpchk %s %s" % (method, uri))
                if _word(hc.get("expect_status")):
                    A("    http-check expect status %s" % _word(hc["expect_status"]))
            elif htype == "ssl":
                A("    option ssl-hello-chk")
            elif htype == "pgsql":
                # HAProxy opens a PostgreSQL startup packet as this user; the
                # server only has to answer the handshake, no password is sent.
                A("    option pgsql-check user %s" % _sec(hc.get("db_user") or "postgres"))
            elif htype == "mysql":
                A("    option mysql-check user %s%s" % (_sec(hc.get("db_user") or "haproxy"),
                                                        " post-41" if hc.get("mysql_post41", True) else ""))
            # "tcp" needs nothing here: `check` on the server line is a connect test
        if be.get("log_health_checks"):
            A("    option log-health-checks")
        # This pool's own error pages, over the ones every service has.
        if mode == "http":
            for ln in errorpages.directives(errorpages.chosen(cfg, be.get("error_pages"))):
                A("    " + ln)
        # Maintenance: every request answered 503, cleanly, while the servers
        # and their health checks stay exactly as they were -- pausing a
        # service must not look like the service breaking, and resuming must
        # not wait for checks to pass again. First among the rules, so it
        # wins over the allow-list and the sign-in. The 503 page, when there
        # is one, is what a visitor sees here too.
        if be.get("maintenance"):
            if mode == "http":
                page = errorpages.page_for(cfg, be, 503)
                if page:
                    A('    http-request return status 503 content-type "text/html; charset=utf-8" '
                      'file %s' % errorpages.path(page, 503, "html"))
                else:
                    A('    http-request return status 503 content-type "text/plain" '
                      'string "This service is down for maintenance."')
            else:
                A("    tcp-request content reject")
        # Through Cloudflare only: what did not come down the tunnel stops
        # here, before the allow-list -- which the tunnel's visitors are then
        # still held to, by their own addresses.
        for ln in cloudflare.backend_lines(cf_routes, be):
            A("    " + ln)
        # Who may reach this pool by source address. Works for TCP too --
        # unlike the sign-in, an address needs no place in the protocol to
        # carry it. A list where every entry is malformed refuses everyone:
        # dropping the list because it could not be read would open the
        # service to exactly the people it names by not naming them. The
        # typed networks and the named address lists count together.
        if (be.get("allow_src") or "").strip() or be.get("allow_lists"):
            nets, bad = access.networks(be.get("allow_src"))
            more, more_bad = access.list_networks(cfg, be.get("allow_lists"))
            nets += [n for n in more if n not in nets]
            for token in bad + more_bad:
                A("    # not a valid network, left out: %s" % _sec(token))
            deny = "http-request deny" if mode == "http" else "tcp-request content reject"
            if nets:
                declared = []
                test = _src_test(declared, "allowed_src", nets)
                for ln in declared:
                    A("    " + ln)
                A("    %s unless %s" % (deny, test))
            else:
                A("    # every allowed network is malformed, so nobody is")
                A("    " + deny)
        # A ceiling per client address: one that asks more than `rate` times
        # in `window` seconds is refused until it slows down -- a 429 in
        # HTTP, a dropped connection in TCP. The counter lives in the pool's
        # stick table, declared further down with the persistence settings,
        # since a proxy has one table and both uses share it. Before the
        # sign-in rules, deliberately: refusing is cheap, and a flood should
        # not get to exercise the identity provider.
        rate, window = _rate_limit(be)
        if rate:
            if mode == "http":
                A("    http-request track-sc0 src")
                A("    http-request deny deny_status 429 if { sc_http_req_rate(0) gt %d }" % rate)
            else:
                A("    tcp-request content track-sc0 src")
                A("    tcp-request content reject if { sc_conn_rate(0) gt %d }" % rate)
        if sso_ready and mode == "http":
            # Identity headers are the proxy's word alone: whatever a client
            # sent under these names dies here, on every pool, whether or not
            # this one forwards them -- an app trusting the header behind an
            # unprotected pool must meet an empty one, not a forgery.
            A("    http-request del-header X-Auth-Request-Email")
            A("    http-request del-header Remote-User")
        # A sign-in through the identity provider. HAProxy verifies the SSO
        # cookie's signature and expiry right here, in configuration, and
        # matches the signed-in address against this pool's allow-list -- the
        # app that issued the cookie is not in the traffic path, and a
        # failover changes nothing because every node holds the signing
        # secret. The address travels hex-encoded, which is what makes the
        # @domain suffix match byte-exact: two characters per byte, so a hex
        # suffix can only ever align on a character boundary.
        if be.get("oauth_enabled") and mode == "http":
            entries, _bad = oauth.parse_allow(be.get("oauth_allow"))
            if not sso_ready or not entries:
                # Half-configured is not a little protected: refusing every
                # request is the only safe reading, exactly as basic auth
                # does below when nobody could sign in.
                A("    # an OIDC sign-in is required here, but single sign-on "
                  "is not configured or nobody is allowed")
                A("    http-request deny")
            else:
                key = base64.b64encode(sso["secret"].encode()).decode()
                A("    http-request set-var(txn.sso) req.cook(%s)" % oauth.COOKIE)
                A("    http-request set-var(txn.sso_msg) var(txn.sso),regsub(\\.[a-f0-9]+$,)")
                A("    http-request set-var(txn.sso_sig) var(txn.sso),word(4,.)")
                A("    http-request set-var(txn.sso_exp) var(txn.sso),word(1,.)")
                A("    http-request set-var(txn.sso_who) var(txn.sso),word(2,.)")
                A("    http-request set-var(txn.sso_b64) var(txn.sso),word(3,.)")
                A("    http-request set-var(txn.now) date()")
                A('    acl sso_valid var(txn.sso_msg),hmac(sha256,"%s"),hex,'
                  "lower,secure_memcmp(txn.sso_sig)" % key)
                A("    acl sso_fresh var(txn.sso_exp),sub(txn.now) gt 0")
                anyone = "*" in entries
                emails = [e for e in entries if e != "*" and not e.startswith("@")]
                domains = [e for e in entries if e.startswith("@")]
                if not anyone:
                    if emails:
                        A("    acl sso_who_ok var(txn.sso_who) -m str %s" %
                          " ".join(e.encode().hex() for e in emails))
                    if domains:
                        A("    acl sso_who_ok var(txn.sso_who) -m end %s" %
                          " ".join(d.encode().hex() for d in domains))
                # The two halves of the return address go hex-encoded and
                # separate: a hostname can be entirely hex digits, so a
                # concatenation could never be split apart again.
                A("    http-request redirect location https://%s/.ham-sso/login"
                  "?rd_h=%%[req.hdr(host),hex]&rd_p=%%[pathq,hex]"
                  " unless sso_valid sso_fresh" % sso["auth_host"])
                if not anyone:
                    A("    http-request deny deny_status 403 if !sso_who_ok")
                if be.get("oauth_forward"):
                    # Only requests the redirect and the deny let through get
                    # here, so what lands in these headers is a signed,
                    # allow-listed identity -- and the client's own copies
                    # were deleted below before anything trusted them.
                    A("    http-request set-header X-Auth-Request-Email "
                      "%[var(txn.sso_b64),b64dec] if sso_valid sso_fresh")
                    A("    http-request set-header Remote-User "
                      "%[var(txn.sso_b64),b64dec] if sso_valid sso_fresh")
        # A sign-in in front of this pool. HAProxy checks it against the
        # userlist itself, so a request without credentials is answered with a
        # 401 here and never reaches a server. Only in HTTP mode: there is no
        # such thing as basic authentication on a raw TCP port.
        if be.get("auth_enabled") and mode == "http":
            wanted = be.get("auth_groups") or []
            allowed = [_sec(n) for n in access.group_names(cfg, wanted)]
            # Addresses that are trusted without a password -- the LAN, most
            # of the time. They go in front of both halves below: they skip
            # the prompt, and they still get in when nobody else could.
            exempt, _bad = access.networks(be.get("auth_exempt_src") or "")
            more, _bad = access.list_networks(cfg, be.get("auth_exempt_lists"))
            exempt += [n for n in more if n not in exempt]
            declared = []
            trusted = _src_test(declared, "exempt_src", exempt) if exempt else ""
            for ln in declared:
                A("    " + ln)
            skip = (trusted + " or ") if exempt else ""
            if not access.users_with_passwords(cfg) or (wanted and not allowed):
                # Either nobody can give the sign-in this service asks for, or
                # the only groups it admits no longer exist. Refusing every
                # request is the one safe reading: serving it openly would turn
                # a missing user or a deleted group into no protection at all.
                A("    # a sign-in is required here and nobody can satisfy it")
                if exempt:
                    A("    http-request deny unless %s" % trusted)
                else:
                    A("    http-request deny")
            else:
                # No group named means anybody in the list, which is what the
                # form says an empty selection does.
                test = ("http_auth_group(%s) %s" % (access.USERLIST, " ".join(allowed))
                        if allowed else "http_auth(%s)" % access.USERLIST)
                # The realm is what the browser shows above its password box,
                # so it keeps its spaces and is quoted rather than sanitised
                # into something nobody would recognise.
                realm = re.sub(r'["\\\n]', "", be.get("auth_realm") or be.get("name") or "Restricted")
                A('    http-request auth realm "%s" unless %s{ %s }' % (realm, skip, test))
                if access.admins_at_services(cfg):
                    # Somebody HAProxy checks is also an administrator of
                    # this UI, and their password opens it. HAProxy has
                    # checked it; the application behind this service has no
                    # business being handed it as well. Only theirs: another
                    # visitor's header goes on as it always has, for the
                    # application that reads the name out of it.
                    A("    http-request del-header Authorization if { http_auth_group(%s) %s }"
                      % (access.USERLIST, access.ADMIN_GROUP))
        if sso_ready and mode == "http":
            # The browser offers the domain-wide SSO cookie to every service
            # on the domain; no server behind any pool has business holding a
            # token that opens the others. Two passes: the cookie first in the
            # header, and the cookie anywhere after another.
            A("    http-request replace-header Cookie ^%s=[^;]*(?:;\\s*)?(.*)$ \\1"
              % oauth.COOKIE)
            A("    http-request replace-header Cookie ^(.*);\\s*%s=[^;]*(.*)$ \\1\\2"
              % oauth.COOKIE)
        for key, directive in (("timeout_connect", "timeout connect"),
                               ("timeout_server", "timeout server"),
                               ("timeout_check", "timeout check")):
            if be.get(key):
                A("    %s %s" % (directive, _sec(str(be[key]))))
        # The WebSocket idle timeout, on HTTP pools only. In `defaults` it
        # would govern every tcp:// service too, where a tunnel is the whole
        # connection and this would replace the client and server timeouts.
        if mode == "http" and (st.get("timeout_tunnel") or "").strip():
            A("    timeout tunnel %s" % _sec(st["timeout_tunnel"].strip()))
        # A tcp:// service is a tunnel from its first byte, and HAProxy holds
        # both halves to their own timeout: the listener's `timeout client`
        # (the 50 s in `defaults`) cut an idle session, or a query the server
        # was still working on, whatever `timeout server` said here. The
        # tunnel timeout replaces both, so the pool's server timeout is the
        # one that counts. A pool that names its own in Extra directives
        # keeps that.
        if (mode == "tcp" and be.get("timeout_server")
                and not re.search(r"(?mi)^\s*timeout\s+tunnel\b", be.get("custom") or "")):
            A("    timeout tunnel %s" % _sec(str(be["timeout_server"])))
        use_cookie = be.get("persistence") == "cookie" and mode == "http"
        if use_cookie:
            A("    cookie %s insert indirect nocache" % (_word(be.get("cookie_name")) or "SRVID"))
        # One stick table serves both source persistence and the rate limit:
        # HAProxy allows a single table per proxy, and a key that is a client
        # address is what both want. Persistence sets its shape; a rate limit
        # on its own gets a small table keyed by ipv6, which holds IPv4
        # clients too, kept three windows so a burst is still on record
        # when its sender comes back.
        table = None
        if not use_cookie and be.get("persistence") == "source":
            # Pin a client to one server by source address -- the usual choice
            # for TCP services, where there is no cookie to work with.
            # HAProxy spells the IPv4 type "ip"; "ipv4" is rejected outright.
            # With a rate limit on the same table the type is ipv6 whatever
            # was picked: an "ip" table has no room for an IPv6 client, who
            # would then be neither pinned nor counted, and ipv6 holds the
            # IPv4 clients as well.
            stype = be.get("stick_type") if be.get("stick_type") in ("ip", "ipv6") else "ip"
            if rate:
                stype = "ipv6"
            table = (stype, _sec(be.get("stick_size") or "50k"), _sec(be.get("stick_expire") or "30m"))
        elif rate:
            table = ("ipv6", "30k", "%ds" % (window * 3))
        if table:
            store = ""
            if rate:
                store = " store %s(%ds)" % ("http_req_rate" if mode == "http" else "conn_rate", window)
            A("    stick-table type %s size %s expire %s%s" % (table + (store,)))
            if not use_cookie and be.get("persistence") == "source":
                A("    stick on src")
        # HSTS: browsers that have been here over HTTPS come back over HTTPS
        # for two years, without trying plain HTTP first. Only ever sent over
        # TLS, where it means something.
        if mode == "http" and be.get("hsts"):
            A('    http-response set-header Strict-Transport-Security "max-age=63072000%s" if { ssl_fc }'
              % ("; includeSubDomains" if be.get("hsts_subdomains") else ""))
        # A service that redirects: no servers, the answer is the redirect.
        # After the allow-list and the sign-in, so those still hold. With the
        # path kept, /a?b on this name arrives as /a?b on the other.
        if mode == "http" and (be.get("redirect_to") or "").strip():
            to = _redirect_target(be["redirect_to"])
            if be.get("redirect_keep_path", True):
                to = to.rstrip("/")
            A("    http-request redirect %s %s code %d"
              % ("prefix" if be.get("redirect_keep_path", True) else "location", _quoted(to),
                 redirect_code(be.get("redirect_code"))))
        # A "default-server" line applies to the servers declared after it and
        # to no other, so one written among the pool's extra directives goes
        # ahead of the servers; the rest of those lines keep their place at
        # the end, where a rule or an option is read whatever came before.
        extra_lines = [ln.strip() for ln in (be.get("custom") or "").splitlines() if ln.strip()]
        for ln in extra_lines:
            if ln.split()[0] == "default-server":
                A("    " + ln)
        for sid in be.get("servers") or []:
            sv = servers.get(sid)
            if not sv or not sv.get("enabled", True):
                continue
            # The address and the port are one word: a space in either would
            # be followed by what HAProxy reads as a server keyword.
            parts = ["server %s %s:%s" % (_sec(sv["name"]),
                                          _word(sv.get("address", "")),
                                          _word(sv.get("port", "")))]
            if be.get("healthcheck_enabled"):
                parts.append("check inter %s" % inter)
                if _word(sv.get("check_port")):
                    parts.append("port %s" % _sec(_word(sv["check_port"])))
            if _word(sv.get("weight")):
                parts.append("weight %s" % _word(sv["weight"]))
            if sv.get("ssl"):
                parts.append("ssl")
                sni = _word(sv.get("sni"))
                if sv.get("ssl_verify"):
                    # HAProxy refuses "verify required" with nothing to verify
                    # against, so the node's own trust store stands in when no
                    # CA file is named; the name checked is the one the server
                    # is addressed by, when there is one.
                    parts.append("verify required")
                    parts.append("ca-file %s" % (_word(sv.get("ca_file")) or "@system-ca"))
                    if sni:
                        parts.append("verifyhost %s" % sni)
                else:
                    parts.append("verify none")
                # The server name in the TLS hello: a server that holds several
                # certificates picks by it, and one behind a CDN or a strict
                # front end refuses a hello without it. Health checks, which
                # HAProxy makes over TLS too when the server is, send the same.
                if sni:
                    parts.append("sni str(%s)" % sni)
                    if be.get("healthcheck_enabled"):
                        parts.append("check-sni %s" % sni)
            # The PROXY protocol tells the server who the client really is, the
            # way X-Forwarded-For does for HTTP -- and works for raw TCP, where
            # there is no header to add. Only the two known values become a
            # keyword: the field is stored as sent. HAProxy also sends it with
            # health checks on the traffic port, and deliberately not to a
            # separate check port, which is usually another service.
            pp = PROXY_PROTOCOL.get(sv.get("proxy_protocol"))
            if pp:
                parts.append(pp)
            # HTTP/2 to the server, which gRPC cannot do without: HAProxy
            # speaks HTTP/1.1 to a server unless told otherwise, whatever the
            # visitor speaks to it. Over TLS it is offered and the server
            # chooses, so one that only knows HTTP/1.1 still works; in the
            # clear there is nothing to negotiate with, and it is HTTP/2 or
            # nothing. Asked for on the service -- its pool -- or on this one
            # server. An HTTP health check on the traffic port speaks the
            # same, since a server that knows only HTTP/2 would fail any
            # other; one on a separate check port is another service, and is
            # spoken HTTP/1.1 to. In the clear a check takes the server's
            # protocol unless told, so there it is the other port that has
            # to be told.
            if (be.get("server_http2") or sv.get("http2")) and mode == "http":
                http_check = bool(hc) and hc.get("type") == "http"
                if sv.get("ssl"):
                    parts.append("alpn h2,http/1.1")
                    if http_check and not sv.get("check_port"):
                        parts.append("check-alpn h2,http/1.1")
                else:
                    parts.append("proto h2")
                    if http_check and sv.get("check_port"):
                        parts.append("check-proto h1")
            if sv.get("backup"):
                parts.append("backup")
            if use_cookie:
                parts.append("cookie %s" % _sec(sv["name"]))
            # Keywords the fields do not cover, as typed, on this line: the
            # same trust as the pool's extra directives, kept to one line.
            if _one_line(sv.get("extra")):
                parts.append(_one_line(sv["extra"]))
            A("    " + " ".join(parts))
        # Rules this pool holds for itself, picked on the Services page: acted
        # on inside the backend, so they reach this service alone and never
        # its neighbours on the same port. A routing rule means nothing here
        # and is left out.
        own = [rules[r] for r in (be.get("rules") or [])
               if r in rules and rules[r].get("type") != "use_backend"]
        if own:
            declared = []
            for r in own:
                for cid in rule_cond_ids(r):
                    if cid in conds and cid not in declared:
                        declared.append(cid)
            for cid in declared:
                c = conds[cid]
                for ln in _never_matches(c, mode):
                    A("    " + ln)
                if c.get("type") == "source_list":
                    nets, _bad = access.list_networks(cfg, [c.get("list")])
                    for ln in _src_acl(acl_name(c), nets):
                        A("    " + ln)
                else:
                    A("    acl %s %s" % (acl_name(c), _cond_expr(c)))
            for r in own:
                ln = _rule_line(r, conds, backends)
                if ln:
                    A("    " + ln)
        for ln in extra_lines:
            if ln.split()[0] != "default-server":
                A("    " + ln)
        A("")

    for ln in crowdsec.backend_lines(cfg):
        A(ln)
    for ln in _default_site_lines(st):
        A(ln)
    return "\n".join(L).rstrip() + "\n"
