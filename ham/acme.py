# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Alex Van de Putte
"""Certificates through acme.sh, and the renewal timer."""

from datetime import datetime
from datetime import timezone
from flask import Response
from flask import abort
from flask import jsonify
from flask import request
from pathlib import Path
import os
import subprocess
import tempfile
import threading
import time
import uuid

from .base import ACME_HOME, ACME_SH, CERT_DIR, _lock, app, log
from .config import is_webui_cert, load_config, merged, save_config, write_private
from .util import _by_id, _sec, cert_path, parse_domains, run

import re

# A DNS credential line, NAME=value, goes whole into the environment of
# acme.sh, which runs as root and takes its own settings from that same
# environment: ACCOUNT_CONF_PATH=/some/file makes it source that file at the
# next issue, HTTPS_INSECURE=1 switches off TLS verification, HTTP_HEADER
# names a file it writes, and the loader variables, PATH and IFS redirect any
# process. So a name is accepted only when the selected hook's script reads
# it (see credential_names), and never when it is one of these -- acme.sh's
# own variables by name and by prefix, the shell's, the loader's. Where
# acme.sh is not installed yet there is no script to ask, and the refusals
# here stand on their own.
_SAFE_ENV = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DANGEROUS_ENV = {"PATH", "IFS", "ENV", "BASH_ENV", "SHELLOPTS", "BASHOPTS", "PS4", "PROMPT_COMMAND",
                  "PYTHONPATH", "PERL5LIB", "HOME", "SHELL", "USER_PATH", "USER_AGENT", "NO_TIMESTAMP",
                  "NO_DETECT_SH", "NO_ARI", "AUTO_UPGRADE", "OPENSSL_BIN", "OPENSSL_CONF", "HTTP_HEADER",
                  "FORCE", "FORCE_DNS_MANUAL", "STAGE", "DEBUG", "VER", "BRANCH", "PROFILE", "SHELLTYPE",
                  "OUTPUT_INSECURE", "DETECTED_PROFILE", "RENEW_SKIP", "CSR_PATH", "JWK_HEADER"}
_DANGEROUS_PREFIXES = ("_", "LD_", "DYLD_", "ACME_", "LE_", "Le_", "CA_", "ACCOUNT_", "DOMAIN_",
                       "CERT_", "HTTPS_", "LOG_", "DEBUG", "SYSLOG", "SYS_", "DEFAULT_", "NOTIFY_",
                       "MAX_", "APACHE_", "NGINX", "BACKUP_", "FOUND_", "JWK_", "SUDO_", "BASH_",
                       "VTYPE_", "W_", "DOH_", "CODE_", "MODE_", "STATE_", "ECC_", "PROJECT", "BEGIN_",
                       "END_", "B64CONF_", "HIDDEN_", "ID_TYPE", "LOCAL_", "CONTENT_TYPE", "DNS_ALIAS",
                       "TLS_", "SOCAT_", "OPENSSL", "USE_")
# What acme.sh keeps in its conf files between single quotes, and a version
# before 3.1.7 does not escape: a quote ends the string and the rest runs as
# root. A control character has no place in a token, a key ID or an address
# either.
_PLAIN_VALUE = re.compile(r"^[^\x00-\x1f\x7f']*$")
from . import adcs, auth, notify, sync

# A DNS alias target is a plain host name: it ends up on the command line of a
# root process, so nothing else is let through. Its last label starts with a
# letter, which an address or an option does not.
_ALIAS_NAME = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+"
                         r"[A-Za-z][A-Za-z0-9-]{0,61}[A-Za-z0-9]$")
# acme.sh's own word for "this domain is validated in its own zone", for a
# certificate where only some of the domains go through an alias.
NO_ALIAS = "no"
_ALIAS_PREFIX = "_acme-challenge."

# acme.sh keeps what it is given in conf files of the form KEY='value', and
# later runs those files as shell code: a quote in a value ends the string and
# the rest runs as root. The account e-mail lands in the CA's conf, which the
# next --issue reads; the DNS hook name and the domain names in the
# certificate's own. A domain name is also a directory name to acme.sh. So
# each of the three is held to a shape that has no quote, no $, no slash and
# no leading dash -- checked when saved, and again before acme.sh runs, for a
# configuration that came by sync, restore or an older version.
_LABEL = r"[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
_DOMAIN_NAME = re.compile(r"^(?=.{1,253}$)(\*\.)?%s(\.%s)*$" % (_LABEL, _LABEL))
_IPV6 = re.compile(r"^[0-9A-Fa-f:]{2,39}$")
_DNS_HOOK = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_EMAIL = re.compile(r"^(?=.{3,254}$)[A-Za-z0-9._%+=-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")


def check_domains(doms):
    """Raise ValueError naming the first domain name acme.sh must not be given."""
    for d in doms:
        if not (_DOMAIN_NAME.match(d) or (":" in d and _IPV6.match(d))):
            raise ValueError("%r is not a domain name: letters, digits, - and _ in labels "
                             "separated by dots, optionally starting with *." % d)


def check_dns_hook(ch):
    """Raise ValueError when a DNS-01 challenge type's hook name could be more than a name."""
    hook = ch.get("dns_provider") or ""
    if ch.get("method") == "dns01" and hook and not (isinstance(hook, str) and _DNS_HOOK.match(hook)):
        raise ValueError("%r is not a DNS API hook name: it is a name such as dns_cf, "
                         "letters, digits and _ only" % (hook,))


def check_email(acc):
    """Raise ValueError when an ACME account's e-mail address holds what acme.sh cannot keep."""
    mail = acc.get("email") or ""
    if mail and not (isinstance(mail, str) and _EMAIL.match(mail)):
        raise ValueError("%r is not an e-mail address this node can give acme.sh: letters, "
                         "digits and . _ %% + = - before the @, a domain after it" % (mail,))


def dangerous_name(name):
    """Is this a variable acme.sh, the shell or the loader would act on?"""
    return name in _DANGEROUS_ENV or name.startswith(_DANGEROUS_PREFIXES)


def credential_names(hook):
    """The variable names a DNS hook takes, from its script in the installed
    acme.sh; None when there is no script to read, so the caller falls back
    to refusing by name alone."""
    from . import dnsapi
    return dnsapi.hook_variables(hook)


def credential_env(ch):
    """The DNS credentials of a DNS-01 challenge type as the environment for
    acme.sh's hook. Raises ValueError naming the first line it must not be
    given: a name that is not a variable name, one acme.sh or the shell
    would act on, one the hook does not read, or a value acme.sh could not
    keep in its conf. Lines that are blank or start with # are skipped."""
    env = {}
    if ch.get("method") != "dns01":
        return env
    text = ch.get("dns_credentials") or ""
    if not isinstance(text, str):
        raise ValueError("the DNS API credentials are lines of NAME=value, not a %s" % type(text).__name__)
    hook = ch.get("dns_provider") or ""
    known = credential_names(hook) if hook else None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if "=" not in line:
            raise ValueError("DNS credential line %r is not NAME=value" % line.strip()[:60])
        name, value = line.split("=", 1)
        name, value = name.strip(), value.strip()
        if not _SAFE_ENV.match(name):
            raise ValueError("%r is not a variable name: a DNS credential is NAME=value, the name "
                             "letters, digits and _" % name[:60])
        if dangerous_name(name):
            raise ValueError("%s is a variable acme.sh or the shell acts on, not a credential of a "
                             "DNS hook, so it cannot be set here" % name)
        if known and name not in known:
            raise ValueError("%s is not a variable the %s hook reads; it takes %s"
                             % (name, hook, ", ".join(sorted(known)[:12])
                                + (", ..." if len(known) > 12 else "")))
        if not _PLAIN_VALUE.match(value):
            raise ValueError("the value of %s holds a quote or a control character, which acme.sh "
                             "cannot keep in its configuration" % name)
        env[name] = value
    return env


def check_credentials(ch):
    """Raise ValueError when a challenge type's DNS credentials hold a line acme.sh must not be given."""
    credential_env(ch)


def colliding_certificate(cfg, item):
    """The other certificate whose PEM file this one would be written to, or None.

    A certificate is stored as <name>.pem with the name reduced to letters,
    digits, . _ and -, so "a b" and "a_b" are one file: the second issued
    would silently replace the first, and be sent to the other nodes as it.
    The node's own UI certificate is among the candidates, so a shared one
    cannot take its file either.
    """
    mine = _sec(item.get("name"))
    for other in merged(cfg)["acme"]["certificates"]:
        if other.get("id") != item.get("id") and _sec(other.get("name")) == mine:
            return other
    return None


def check_certificate_name(cfg, item):
    """What a certificate's name is refused for when it is saved: nothing
    there, the name every node gives its own UI's certificate, or a file it
    would share with another certificate."""
    name = item.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("the certificate needs a name")
    if is_webui_cert(item):
        raise ValueError("%s is the name of the certificate each node keeps for its own web UI; "
                         "that one is managed under Settings > Web UI access" % name.strip())
    other = colliding_certificate(cfg, item)
    if other is not None:
        raise ValueError("certificate %r would be stored in the same file as %r (%s.pem): two names "
                         "that differ only in characters other than letters, digits, . _ and - are "
                         "one file" % (name.strip(), other.get("name") or "", _sec(name)))


def taken_names(certs):
    """The names a new certificate must not take, for a wizard that picks
    one: those in use, and those that would share a file with one in use."""
    return {c.get("name") for c in certs} | {_sec(c.get("name")) for c in certs}


def parse_challenge_alias(value):
    """The alias domains typed on a challenge type, as a list.

    One name per line (or separated by spaces or commas); an API client may
    send a list. A name is taken as it appears in a zone file too: a trailing
    dot is dropped, and so is a leading _acme-challenge. label, which acme.sh
    adds itself -- left in, the record would be made one label too deep.
    Raises ValueError with why when one is not a host name.
    """
    if isinstance(value, (list, tuple)) and all(isinstance(x, str) for x in value):
        value = " ".join(value)
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValueError("the challenge alias is one host name, or one per domain, not a %s"
                         % type(value).__name__)
    names = []
    for typed in re.split(r"[\s,]+", value.strip()):
        if not typed:
            continue
        n = typed[:-1] if typed.endswith(".") else typed
        if n.lower().startswith(_ALIAS_PREFIX):
            n = n[len(_ALIAS_PREFIX):]
        if n != NO_ALIAS and not _ALIAS_NAME.match(n):
            raise ValueError("%r is not a valid challenge alias domain" % typed)
        names.append(n)
    return names


def check_alias_count(ch, doms, cert_name=""):
    """One alias serves every domain of a certificate; several are paired
    with its domains by position, so there must be exactly as many. Raises
    ValueError when there are not; returns the aliases."""
    names = parse_challenge_alias(ch.get("challenge_alias"))
    if len(names) > 1 and len(names) != len(doms):
        raise ValueError("challenge type %s has %d alias domains but %s has %d domain names: "
                         "give one alias for all of them, or one per domain name, in order"
                         % (ch.get("name") or "", len(names),
                            ("certificate %s" % cert_name) if cert_name else "the certificate", len(doms)))
    return names


def check_challenge(item, cfg=None):
    """What a challenge type is refused for when it is saved: an alias that
    is not a host name, and a list of them that does not fit a certificate
    already using it -- that certificate's next renewal would fail -- and a
    DNS hook name that is not a plain name."""
    if item.get("method") != "dns01":
        return                      # the alias is not used, and not shown
    if isinstance(item.get("dns_provider"), str):
        item["dns_provider"] = item["dns_provider"].strip()
    check_dns_hook(item)
    check_credentials(item)
    names = parse_challenge_alias(item.get("challenge_alias"))
    item["challenge_alias"] = " ".join(names)
    if not cfg or not item.get("id"):
        return
    for cert in cfg["acme"]["certificates"]:
        if cert.get("challenge") == item["id"] and not is_custom(cert):
            check_alias_count(item, parse_domains(cert), cert.get("name") or "")


def check_certificate(cfg, item):
    """A certificate whose domain names no longer fit its challenge type's
    per-domain aliases is refused when saved, not at its next renewal, and
    so is one with a name acme.sh must not be given, or a name whose file
    another certificate already has."""
    check_certificate_name(cfg, item)
    if is_custom(item):
        return
    check_domains(parse_domains(item))
    ch = _by_id(cfg["acme"]["challenges"]).get(item.get("challenge"))
    if not ch or ch.get("method") != "dns01":
        return
    try:
        parse_challenge_alias(ch.get("challenge_alias"))
    except ValueError:
        return                      # the challenge type's own fault, said when issuing
    check_alias_count(ch, parse_domains(item), item.get("name") or "")


def challenge_alias_args(ch, doms, cert_name=""):
    """acme.sh's --challenge-alias arguments for a DNS-01 challenge type.

    With the validation records CNAMEd to another zone (acme.sh's DNS alias
    mode), _acme-challenge.<domain> is answered in that zone instead. One alias
    applies to every domain on the certificate; otherwise there must be exactly
    one per domain, in the order the domains are listed -- acme.sh pairs them
    by position.
    """
    args = []
    for n in check_alias_count(ch, doms, cert_name):
        args += ["--challenge-alias", n]
    return args


# --------------------------------------------------------------------------

# The public CAs, by the short names acme.sh knows (its CA_NAMES). acme.sh
# takes a name it does not know for a directory URL, so a CA it drops has to
# go here too: Buypass stopped issuing on 31 October 2025 and left acme.sh in
# 3.1.2. The ones in EAB_REQUIRED will not register an account without it.
# Two more are not public CAs: "custom" is any ACME server by its directory
# URL, and "adcs" is Active Directory Certificate Services through the
# acme2certifier this node runs for it (see adcs.py).
CA_SERVERS = {
    "letsencrypt": "letsencrypt",
    "letsencrypt_test": "letsencrypt_test",
    "zerossl": "zerossl",
    "google": "google",
    "google_test": "google_test",
    "sslcom": "sslcom",
    "actalis": "actalis",
}
EAB_REQUIRED = {"google": "Google", "google_test": "Google", "sslcom": "SSL.com",
                "actalis": "Actalis"}
# The ones with no External Account Binding at all: Let's Encrypt has none,
# and AD CS is not reached over ACME. (ZeroSSL takes it, or makes its own
# from the e-mail address; a custom server may ask for it.)
NO_EAB = {"letsencrypt", "letsencrypt_test", "adcs"}
KEYLEN = {"ec-256": "ec-256", "ec-384": "ec-384", "rsa-2048": "2048", "rsa-4096": "4096"}
# What a new certificate gets when nobody chose a key type. Let's Encrypt asked
# ACME clients on 3 December 2026 to default to 384-bit ECDSA keys, and acme.sh
# followed in 3.1.8. A certificate stored without a key type is older than
# that and is what it was issued as, ec-256, which is why the code that reads
# one still falls back to ec-256.
NEW_KEY_TYPE = "ec-384"


# acme.sh reads account.conf at the start of every run, so it is rewritten
# whole, in one rename, and by one thread at a time: a run that starts while
# another thread is writing it sees either the old file or the new one.
_conf_lock = threading.Lock()


def _forget_ca_bundle():
    """Take a saved CA_BUNDLE out of acme.sh's account.conf.

    acme.sh saves --ca-bundle there after an issue, and reads account.conf
    after its command line, so a bundle saved for a custom CA would go on
    replacing the system's trust for every CA after it. Each run passes the
    bundle it needs instead.
    """
    conf = Path(ACME_HOME) / "account.conf"
    with _conf_lock:
        try:
            lines = conf.read_text().splitlines(keepends=True)
        except OSError:
            return
        keep = [l for l in lines if not re.match(r"\s*(export\s+)?CA_BUNDLE=", l)]
        if keep != lines:
            write_private(conf, "".join(keep))


def acme_run(args, env_extra=None):
    if not Path(ACME_SH).exists():
        return 127, "acme.sh not found at %s -- run install.sh or set HAM_ACME_SH" % ACME_SH
    env = os.environ.copy()
    env.update(env_extra or {})
    _forget_ca_bundle()
    # --log makes acme.sh keep its own log in ACME_HOME, which is what the log
    # viewer reads back. At level 1: acme.sh's default is level 2, which
    # traces every call to the DNS hook's API, and those carry the provider
    # credentials.
    return run([ACME_SH, "--home", str(ACME_HOME), "--log", "--log-level", "1"] + args, env=env)


# --------------------------------------------------------------------------
# a certificate authority of your own: any ACME server, by its directory URL

SYSTEM_BUNDLES = ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                  "/etc/ssl/cert.pem")


def check_account(acc):
    """What an ACME account refuses before it is stored. Raises ValueError with why."""
    ca = acc.get("ca") or "letsencrypt"
    # Text fields, from a client that may send anything JSON allows: nothing
    # is read as text, a number or a list is said no to rather than tripped
    # over further down.
    for k in ("email", "server", "ca_bundle", "eab_kid", "eab_hmac"):
        if acc.get(k) is None:
            acc[k] = ""
        elif not isinstance(acc[k], str):
            raise ValueError("%s must be text, not a %s" % (k, type(acc[k]).__name__))
    if isinstance(acc.get("email"), str):
        acc["email"] = acc["email"].strip()
    check_email(acc)
    # acme.sh keeps these in its conf files as shell code (see _PLAIN_VALUE).
    for k, what in (("eab_kid", "the EAB key ID"), ("eab_hmac", "the EAB HMAC key"),
                    ("server", "the ACME directory address")):
        if not _PLAIN_VALUE.match(acc.get(k) or ""):
            raise ValueError("%s holds a quote or a control character, which acme.sh cannot "
                             "keep in its configuration" % what)
    if ca in NO_EAB:
        # The editor hides the EAB rows for these, so what was typed for
        # another CA before switching must not stay behind, unseen: one of
        # the two is a key.
        for k in ("eab_kid", "eab_hmac"):
            if acc.get(k):
                acc[k] = ""
    if ca == "buypass":
        raise ValueError("Buypass stopped issuing certificates on 31 October 2025: "
                         "choose another certificate authority for this account")
    if ca not in ("custom", "adcs") and ca not in CA_SERVERS:
        raise ValueError("unknown certificate authority %r" % ca)
    if ca in EAB_REQUIRED and not (acc.get("eab_kid") or "").strip():
        raise ValueError("%s needs External Account Binding: fill in the EAB key ID and "
                         "HMAC key from your account with them" % EAB_REQUIRED[ca])
    if ca == "adcs":
        adcs.check_account(acc)
        return
    if ca != "custom":
        return
    url = (acc.get("server") or "").strip()
    if not re.match(r"^https?://[^\s/?#]+(/\S*)?$", url):
        raise ValueError("a custom certificate authority needs the address of its ACME "
                         "directory, such as https://ca.example.lan/directory")
    bundle = (acc.get("ca_bundle") or "").strip()
    if bundle:
        blocks = _pem_blocks(bundle)
        if not blocks or any(kind != "CERTIFICATE" for kind, _ in blocks):
            raise ValueError("the CA certificate to trust must be one or more PEM "
                             "certificates (-----BEGIN CERTIFICATE-----)")
        for _, block in blocks:
            rc, _ = _openssl_out(["x509", "-noout"], block)
            if rc != 0:
                raise ValueError("the CA certificate to trust is not a certificate "
                                 "openssl can read")


def _bundle_file(acc):
    """The system's trusted CAs plus the account's own, as a file for --ca-bundle.

    The system's are kept because the bundle is all curl trusts for the run,
    and a DNS hook calls its provider's public API in the same run.
    """
    import ssl
    system = ssl.get_default_verify_paths().cafile
    found = [p for p in ((system,) if system else ()) + SYSTEM_BUNDLES if Path(p).is_file()]
    text = Path(found[0]).read_text() if found else ""
    path = Path(ACME_HOME) / "ca-bundles" / ("%s.pem" % re.sub(r"[^A-Za-z0-9_-]", "_",
                                                              acc.get("id") or "account"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text.rstrip("\n") + "\n" + acc["ca_bundle"].strip() + "\n")
    return path


def check_directory(acc):
    """Read a custom CA's ACME directory before acme.sh does. Returns why not, or "".

    acme.sh does not give up on a server it cannot reach or does not trust:
    it asks again for a nonce every 20 seconds until run() times it out ten
    minutes later, and says only that it timed out.
    """
    if acc.get("ca") != "custom":
        return ""
    import json
    import ssl
    import urllib.error
    import urllib.request
    url = (acc.get("server") or "").strip()
    ctx = ssl.create_default_context()
    # Python 3.13 adds RFC 5280 strictness that curl does not, and internal
    # CAs often lack an extension it wants; trust what acme.sh will trust.
    ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    if (acc.get("ca_bundle") or "").strip():
        ctx.load_verify_locations(cadata=acc["ca_bundle"])
    try:
        with urllib.request.urlopen(url, timeout=15, context=ctx) as r:
            body = json.loads(r.read(200000) or b"null")
    except urllib.error.URLError as e:
        if isinstance(e.reason, ssl.SSLCertVerificationError):
            return ("this node does not trust the HTTPS certificate of %s (%s). Paste the "
                    "certificate of the CA that signed it into the account's CA certificate "
                    "to trust." % (url, e.reason.verify_message or e.reason))
        if isinstance(e, urllib.error.HTTPError):
            return "%s answered HTTP %d: is that the address of the ACME directory?" % (url, e.code)
        return "could not reach the ACME server at %s: %s" % (url, e.reason)
    except (OSError, ValueError) as e:
        return "could not read an ACME directory at %s: %s" % (url, e)
    if not (isinstance(body, dict) and body.get("newNonce") and body.get("newAccount")):
        return "%s is not an ACME directory: it has no newNonce and newAccount" % url
    return ""


def server_args(acc):
    """--server, and --ca-bundle when the account brings one, for acme.sh."""
    if acc.get("ca") == "adcs":
        return ["--server", adcs.directory_url()]
    if acc.get("ca") != "custom":
        return ["--server", CA_SERVERS.get(acc.get("ca", "letsencrypt"), "letsencrypt")]
    args = ["--server", (acc.get("server") or "").strip()]
    if (acc.get("ca_bundle") or "").strip():
        args += ["--ca-bundle", str(_bundle_file(acc))]
    return args


# The accounts this process has registered, as (id, e-mail, server, EAB):
# registering is a request to the CA, and one per account is enough until
# something about it changes or the process restarts. acme.sh's --issue
# registers on its own when the account key is new, so a wiped acme.sh home
# still gets an account; what this call adds is the e-mail and the EAB.
_registered = set()


def _account_signature(acc):
    return (acc.get("id"), acc.get("email") or "", acc.get("ca") or "", acc.get("server") or "",
            acc.get("eab_kid") or "", acc.get("eab_hmac") or "")


def ensure_account(acc):
    if _account_signature(acc) in _registered:
        return 0, ""
    args = ["--register-account", "-m", acc.get("email", "")] + server_args(acc)
    # An account stored before the EAB rows were hidden for these CAs may
    # still carry credentials meant for another one.
    if acc.get("eab_kid") and (acc.get("ca") or "letsencrypt") not in NO_EAB:
        args += ["--eab-kid", acc["eab_kid"], "--eab-hmac-key", acc.get("eab_hmac", "")]
    rc, out = acme_run(args)
    if rc == 0:
        _registered.add(_account_signature(acc))
    return rc, out


def record_issue(cert, res, started):
    """Remember the outcome of an issuance attempt so the UI can show it.

    Kept in _meta rather than on the certificate itself: _meta is outside
    config_hash (so a renewal does not flag the configuration as changed) and
    outside the payload pushed to the peer.
    """
    cid = cert.get("id")
    if not cid:
        return
    with _lock:
        cur = load_config()
        cur["_meta"].setdefault("issue_log", {})[cid] = {
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "seconds": round(time.time() - started, 1),
            "ok": bool(res.get("ok")),
            "error": res.get("error") or "",
            "log": (res.get("log") or "")[-6000:],
        }
        save_config(cur)


def propagate_certificate(cfg, cert):
    """Send a freshly issued certificate to the other nodes.

    The deployed PEMs travel with a configuration push, so the other nodes get
    the file and reload. Without this a renewal only ever reached the node that
    performed it, and a failover served the old certificate.
    """
    peers = sync.enabled_peers(cfg)
    if not peers:
        return ""
    r = sync.sync_push(load_config())
    if r.get("ok"):
        return "sent to %d other node(s)" % len(peers)
    return "could not send it to the other nodes: %s" % r.get("error")


def is_custom(cert):
    """A certificate brought here rather than issued: nothing to renew."""
    return (cert or {}).get("source") == "custom"


# One acme.sh run per certificate at a time. The renewal tick, Renew all,
# the Issue button and the wizard all end up here, and two runs for the
# same certificate would write the same acme.sh folder and the same PEM
# over each other. A second caller is told so and does not wait: the run
# it would start is the one already going.
_issuing = {}
_issuing_guard = threading.Lock()


def _issue_lock(cert):
    with _issuing_guard:
        return _issuing.setdefault(cert.get("id") or cert.get("name") or "", threading.Lock())


def acme_issue(cfg, cert, force=False):
    lock = _issue_lock(cert)
    if not lock.acquire(blocking=False):
        return {"ok": False, "busy": True,
                "error": "certificate %s is already being issued; wait for that run to finish"
                         % cert.get("name")}
    try:
        return _acme_issue_recorded(cfg, cert, force)
    finally:
        lock.release()


def _acme_issue_recorded(cfg, cert, force):
    started = time.time()
    res = _acme_issue(cfg, cert, force=force)
    try:
        record_issue(cert, res, started)
        if not res.get("ok"):
            log.error("certificate %s failed: %s", cert.get("name"), res.get("error"))
            notify.notify_transition(
                "cert:" + str(cert.get("id")), "failed", "certificates",
                "Certificate %s could not be issued" % cert.get("name"),
                "Issuing %s failed.\n\n%s\n\nDomains: %s\n\nUntil this succeeds the "
                "existing certificate stays in use, and it will eventually expire."
                % (cert.get("name"), res.get("error"), ", ".join(parse_domains(cert))),
                "error", cfg)
    except OSError:
        pass  # never fail an issuance because the log could not be written
    if res.get("ok") and not res.get("changed", True):
        # Not due: acme.sh kept the certificate it has and the deployed file
        # already is that one. Nothing to reload, announce or send.
        log.debug("certificate %s is not due; the deployed one is current", cert.get("name"))
    elif res.get("ok"):
        log.info("certificate issued: %s (%s)", cert.get("name"), ", ".join(parse_domains(cert)))
        notify.notify("certificates", "Certificate %s issued" % cert.get("name"),
               "The certificate %s was issued and deployed.\n\nDomains: %s"
               % (cert.get("name"), ", ".join(parse_domains(cert))), "info", cfg)
        note = propagate_certificate(cfg, cert)
        if note:
            res["propagated"] = note
    return res


def _acme_issue(cfg, cert, force=False):
    if is_custom(cert):
        # Whatever asked -- a button, the wizard, MCP -- an uploaded
        # certificate is not issued over: it would stay marked as uploaded,
        # and so never be renewed.
        return {"ok": False, "error": "this certificate was uploaded, not issued: "
                                      "upload a new one to replace it"}
    accounts = _by_id(cfg["acme"]["accounts"])
    challenges = _by_id(cfg["acme"]["challenges"])
    acc = accounts.get(cert.get("account"))
    ch = challenges.get(cert.get("challenge"))
    if not acc or not ch:
        return {"ok": False, "error": "certificate needs both an account and a challenge type"}
    doms = parse_domains(cert)
    if not doms:
        return {"ok": False, "error": "certificate has no domain names"}
    # Saving refuses these, but a synced, restored or older configuration has
    # not been through that, and acme.sh would keep them as shell code.
    try:
        check_domains(doms)
        check_dns_hook(ch)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    if ch.get("method") == "dns01":
        # Checked before anything is asked of the CA: an alias list that does
        # not fit is this node's own configuration, and saving refuses it, but
        # a restored or synced configuration has not been through that.
        try:
            challenge_alias_args(ch, doms, cert.get("name") or "")
        except ValueError as e:
            return {"ok": False, "error": str(e)}

    try:
        check_account(acc)
    except ValueError as e:
        return {"ok": False, "error": "ACME account %s: %s" % (acc.get("name") or "", e)}
    why = check_directory(acc)
    if why:
        return {"ok": False, "error": why}

    trace = []
    if adcs.is_adcs(acc) and not adcs.installed():
        # Every node gets acme2certifier when the service starts. Where that
        # failed, or is still running, this is the next try.
        ok, out = adcs.ensure_installed()
        trace.append(out)
        if not ok:
            return {"ok": False, "error": "acme2certifier is not installed on this node and could not "
                                          "be installed: %s" % out.strip()[-300:], "log": "\n".join(trace)}
    a2c_out = []
    with adcs.serving(acc, a2c_out) as why:
        if why:
            return {"ok": False, "error": why, "log": "\n".join(x for x in trace + a2c_out if x)}
        res = _acme_run_issue(cfg, cert, acc, ch, doms, force, trace)
    # acme2certifier's output is complete only now that it has stopped. Its
    # last lines go under acme.sh's in the log; the line that says what the
    # CA made of the request goes into the error.
    said = "\n".join(a2c_out)
    if said.strip():
        res["log"] = "%s\n\n--- acme2certifier ---\n%s" % (res.get("log") or "",
                                                           "\n".join(said.splitlines()[-40:]))
    if not res.get("ok") and "error" in res:
        why = adcs.explain(said)
        if why:
            res["error"] = "%s -- acme2certifier: %s" % (res["error"], why)
    return res


# --------------------------------------------------------------------------
# what acme.sh has to be told with --force
#
# acme.sh --issue decides by itself whether to ask the CA: it does when it
# has no certificate for the names, when the renewal time has come, and when
# the names are others than last time; otherwise it answers "not due". Four
# things do not fit that. The first ended in no certificate at all, the others
# in a certificate that was not what the configuration said while the Issue
# button reported success:
#
# - acme.sh 3.1.8 takes some key lengths only with --force ("--keylength
#   ec-256 is no longer recommended, please use ec-384 instead"), and says so
#   before it looks at the certificate. ec-256 is what every certificate made
#   here before then was stored as, so each of them failed its renewal round.
# - A key type changed after issue. acme.sh keeps the key it has, answers "not
#   due" until the certificate is, and then refuses to make another key
#   ("Domain key exists, do you want to overwrite it?") until forced.
# - An issue that fails after acme.sh has written down what it was asked. It
#   records the names, and makes a new key, before it asks the CA; when the CA
#   then says no, the next run finds the names "not changed" and answers "not
#   due" -- for a certificate that has neither the new names nor the new key.
# - A key in acme.sh's folder that is not the certificate's, which is what
#   such a failure leaves after a change of key type. The next "not due" used
#   to deploy the two together, and HAProxy refuses that file.
#
# --force is the answer to each, and cannot simply go on every run: it also
# switches off the "not due" test, and a renewal round would then fetch a new
# certificate for every one of them every day. So that test is made here, the
# way acme.sh makes it (acme_would_issue), and what acme.sh holds is compared
# with what is asked for (_out_of_step). A run gets --force when the CA would
# have been asked anyway and the key length needs it, or when what acme.sh
# holds is not what was asked for. A certificate that is in step and not due
# is put to acme.sh only where acme.sh takes its key length unforced.
#
# A forced run that succeeds leaves acme.sh in step, so the reason for it is
# gone. Should the same reason be given again regardless, the run is not
# forced a second time (_forced): better a certificate that waits for its
# renewal than a new one from the CA at every round.
#
# Which key lengths need --force is read from the acme.sh this node runs
# rather than from its version number: from the function that names them and,
# should that ever move, from the refusal itself the first time it is met.
ISSUE_FAILED = "issuance failed -- see log"
_REFUSED_LENGTH = re.compile(r"--keylength (\S+) is no longer recommended")
_force_lengths = {"script": None, "lengths": set()}
# Certificate id -> ((names, key length), when) of the last run this module
# forced because acme.sh was out of step, and which succeeded.
_forced = {}
FORCED_AGAIN_AFTER = 30 * 86400


def lengths_needing_force():
    """The --keylength values this node's acme.sh takes only with --force."""
    try:
        st = os.stat(ACME_SH)
        script = (st.st_mtime_ns, st.st_size)
    except OSError:
        script = None
    if _force_lengths["script"] != script:
        found = set()
        try:
            text = Path(ACME_SH).read_text(errors="replace")
        except OSError:
            text = ""
        # _keylength_replacement() { case "$1" in
        #   ec-256 | prime256v1 | secp256r1 | P-256) echo "ec-384" ;;
        m = re.search(r"^_keylength_replacement\(\) \{\n(.*?)^\}", text, re.S | re.M)
        for alternatives in re.findall(r"^\s*([^\n()]+)\)\s*echo\b", m.group(1) if m else "", re.M):
            found.update(a.strip() for a in alternatives.split("|"))
        _force_lengths.update(script=script, lengths=found)
    return _force_lengths["lengths"]


def _acme_folder(cert, doms):
    """Where acme.sh keeps a certificate: <name>_ecc for an EC key, <name>
    for an RSA one. Only the folder of the key type the certificate has now:
    one issued as EC and switched to RSA leaves the _ecc folder behind, with
    a plan that is forever in the past."""
    return Path(ACME_HOME) / (doms[0] + ("_ecc" if cert.get("key_type", "ec-256").startswith("ec") else ""))


def _domain_conf(cert, doms):
    """acme.sh's own record of a certificate, as text; "" when it has none."""
    try:
        return (_acme_folder(cert, doms) / (doms[0] + ".conf")).read_text()
    except OSError:
        return ""


def _conf_value(text, key):
    m = re.search(r"^%s='?(.*?)'?\s*$" % re.escape(key), text, re.M)
    return m.group(1) if m else ""


def acme_would_issue(cert, doms, now=None):
    """Why acme.sh --issue would ask the CA for this certificate now, or ""
    when it would answer that the certificate is not due.

    This is the test at the top of acme.sh's issue(), which --force switches
    off. It asks the CA when it has no record of the certificate ("new"),
    when the renewal time in that record has come ("due"), and when the names
    asked for are not the names in it ("names").
    """
    text = _domain_conf(cert, doms)
    m = re.search(r"^Le_NextRenewTime='?(\d+)'?\s*$", text, re.M)
    if not m:
        return "new"
    if int(m.group(1)) <= (now or time.time()):
        return "due"
    # acme.sh compares the two lists sorted, with its "no" for no other names.
    saved = (_conf_value(text, "Le_Domain") + "," + _conf_value(text, "Le_Alt")).split(",")
    asked = [doms[0]] + (doms[1:] or ["no"])
    return "" if sorted(saved) == sorted(asked) else "names"


def _public_key(*args):
    """A public key as openssl prints it; None when there is none to read."""
    try:
        p = subprocess.run(["openssl"] + list(args), capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return p.stdout.strip() if p.returncode == 0 and "PUBLIC KEY" in p.stdout else None


def key_belongs(cert_file, key_file):
    """Whether a private key is the one a certificate was issued for. None
    when either cannot be read, and nothing is concluded from that."""
    of_cert = _public_key("x509", "-in", str(cert_file), "-noout", "-pubkey")
    of_key = _public_key("pkey", "-in", str(key_file), "-pubout")
    return None if of_cert is None or of_key is None else of_cert == of_key


def _out_of_step(cert, doms, length):
    """Why what acme.sh holds for a certificate is not what is asked for, or "".

    "type": its key is of another length than the one asked for. "key": its
    key is not the certificate's. "retry": the last issue failed in acme.sh,
    which may have recorded names, or made a key, that the certificate it
    still holds does not have.
    """
    folder, text = _acme_folder(cert, doms), _domain_conf(cert, doms)
    key = folder / (doms[0] + ".key")
    try:
        has_key = key.stat().st_size > 0
    except OSError:
        has_key = False
    # acme.sh reads a record without a length as 2048.
    if text and has_key and (_conf_value(text, "Le_Keylength") or "2048") != length:
        return "type"
    if has_key and key_belongs(folder / (doms[0] + ".cer"), key) is False:
        return "key"
    last = (load_config()["_meta"].get("issue_log") or {}).get(cert.get("id")) or {}
    # Not a refusal of the key length: that run changed nothing.
    if last and not last.get("ok") and last.get("error") == ISSUE_FAILED \
            and not _REFUSED_LENGTH.search(last.get("log") or ""):
        return "retry"
    return ""


_BECAUSE = {"new": "acme.sh has no certificate for these names yet",
            "due": "this certificate is due for renewal",
            "names": "the names on this certificate have changed",
            "type": "its key type was changed, and acme.sh makes the new key only when forced",
            "key": "the key acme.sh holds is not this certificate's, as after an issue that failed "
                   "once a new key had been made",
            "retry": "the last issue of it failed, and acme.sh would otherwise answer that it is not due"}


def _run_issue(cert, doms, args, env, length, force):
    """Run acme.sh --issue, with --force where acme.sh has to be told (see
    above). Returns acme.sh's exit code (2 is "not due") and what to show."""
    if force:
        return acme_run(args + ["--force"], env)
    refuses = length in lengths_needing_force()
    why = acme_would_issue(cert, doms)
    odd = _out_of_step(cert, doms, length)
    key = cert.get("id") or cert.get("name") or ""
    target = (sorted(doms), length)
    held = ""
    done = _forced.get(key)
    if done and done[0] == target and time.time() - done[1] < FORCED_AGAIN_AFTER \
            and (odd or (why == "names" and refuses)):
        held = ("Not forced: a forced run for these names and this key type succeeded on %s, and "
                "acme.sh is out of step with them again. Issue it with Force to try anyway.\n"
                % datetime.fromtimestamp(done[1], timezone.utc).strftime("%Y-%m-%d"))
        odd = ""
        if why == "names" and refuses:
            return 1, held.strip()      # unforced, acme.sh would only refuse the key length
    if odd == "type" or (odd and not why):
        reason, forced = odd, True
    elif why:
        reason, forced = why, refuses
    elif refuses:
        when = _conf_value(_domain_conf(cert, doms), "Le_NextRenewTimeStr")
        return 2, held + ("Not due%s. acme.sh was not run: it takes a %s key only with --force, and "
                          "with --force it fetches a new certificate whether one is due or not."
                          % ("; the next renewal is planned for " + when if when else "", length))
    else:
        reason, forced = "", False

    rc, out = acme_run(args + ["--force"] if forced else args, env)
    if not forced and not refuses and rc not in (0, 2):
        refused = _REFUSED_LENGTH.search(out)
        if refused and refused.group(1) == length:
            lengths_needing_force().add(length)
            return _run_issue(cert, doms, args, env, length, force)
    if not forced:
        return rc, held + out
    if rc == 0 and reason not in ("new", "due"):
        _forced[key] = (target, time.time())
    if reason in ("type", "key", "retry"):
        return rc, "Run with --force, because %s.\n%s" % (_BECAUSE[reason], out)
    return rc, ("acme.sh takes a %s key only with --force. Added, because %s.\n%s"
                % (length, _BECAUSE[reason], out))


def _acme_run_issue(cfg, cert, acc, ch, doms, force, trace):
    """Register the account if need be, run acme.sh --issue, deploy the result."""
    rc, out = ensure_account(acc)
    trace.append(out)
    if rc != 0:
        return {"ok": False, "error": "ACME account registration failed", "log": "\n".join(trace)}

    args = ["--issue"] + server_args(acc)
    for d in doms:
        args += ["-d", d]
    length = KEYLEN.get(cert.get("key_type", "ec-256"), "ec-256")
    args += ["--keylength", length]
    env = {}
    if ch.get("method") == "dns01":
        args += ["--dns", ch.get("dns_provider", "")]
        args += challenge_alias_args(ch, doms)
        # The credentials go into the environment of a root process. Saving
        # refuses a line that is not a hook's credential, but a synced,
        # restored or older configuration has not been through that.
        try:
            env = credential_env(ch)
        except ValueError as e:
            return {"ok": False, "error": "challenge type %s: %s" % (ch.get("name") or "", e),
                    "log": "\n".join(trace)}
    else:
        args += ["--standalone", "--httpport", str(cfg["acme"]["settings"].get("challenge_port", 9080))]

    rc, out = _run_issue(cert, doms, args, env, length, force)
    trace.append(out)
    if rc not in (0, 2):  # 2 = cert not yet due for renewal, treat as success
        # The account is registered again before the next try: a failure may
        # be acme.sh's home having been emptied under it, EAB and all.
        _registered.discard(_account_signature(acc))
        return {"ok": False, "error": "issuance failed -- see log", "log": "\n".join(trace)}

    dep = deploy_cert(cfg, cert)
    trace.append(dep.get("log", ""))
    res = {"ok": dep["ok"], "changed": dep.get("changed", True), "log": "\n".join(x for x in trace if x)}
    if not dep["ok"]:
        res["error"] = dep.get("error")
    return res


def deploy_cert(cfg, cert):
    """Copy fullchain+key from acme.sh into a combined PEM HAProxy can load."""
    doms = parse_domains(cert)
    main = doms[0]
    with tempfile.TemporaryDirectory() as td:
        fc, key = Path(td) / "fullchain.pem", Path(td) / "key.pem"
        args = ["--install-cert", "-d", main, "--fullchain-file", str(fc), "--key-file", str(key)]
        if cert.get("key_type", "ec-256").startswith("ec"):
            args.append("--ecc")
        rc, out = acme_run(args)
        if rc != 0 or not fc.exists() or not key.exists():
            return {"ok": False, "error": "acme.sh --install-cert failed", "log": out}
        if key_belongs(fc, key) is False:
            # What a failed issue leaves after a change of key type, and what HAProxy
            # refuses to load. The error is the one a failed issue has, so that the
            # next run fetches a certificate for the key (_out_of_step).
            return {"ok": False, "error": "issuance failed -- see log",
                    "log": (out + "\nThe key acme.sh hands over is not this certificate's. Nothing "
                            "was deployed: HAProxy keeps the certificate it has, and the next "
                            "run fetches a new one.").strip()}
        CERT_DIR.mkdir(parents=True, exist_ok=True)
        p = cert_path(cert)
        pem = fc.read_text() + key.read_text()
        # A round asks acme.sh about every certificate, and one that is not
        # due comes back as it was. The file is compared rather than acme.sh's
        # exit code trusted, so a PEM that went missing or was replaced by a
        # placeholder is still put back.
        try:
            if p.read_text() == pem:
                return {"ok": True, "changed": False, "log": out.strip()}
        except OSError:
            pass
        write_private(p, pem)
    auto = after_certificate_deployed(cfg, cert)
    return {"ok": True, "changed": True, "log": (out + ("\n" + auto if auto else "")).strip()}


def after_certificate_deployed(cfg, cert):
    """What always has to happen once a certificate lands on disk.

    HAProxy holds certificates in memory, so a new file changes nothing until
    it reloads -- this used to be an optional Automation, which meant a renewed
    certificate could sit on disk unserved. Sending it to the other nodes is
    handled by the caller.
    """
    rc, out = run(["systemctl", "reload-or-restart", "haproxy"])
    return "reloaded HAProxy" if rc == 0 else "HAProxy did not reload: %s" % out.strip()[:200]


@app.post("/api/acme/issue/<cid>")
def api_acme_issue(cid):
    cfg = load_config()
    # merged, so a node's own UI certificate -- moved into the local section --
    # can be issued from the button the Certificates page shows for it.
    cert = _by_id(merged(cfg)["acme"]["certificates"]).get(cid)
    if not cert:
        abort(404)
    if is_custom(cert):
        return jsonify({"ok": False, "error": "this certificate was uploaded, not issued: "
                                               "upload a new one to replace it"}), 400
    force = bool((request.get_json(silent=True) or {}).get("force"))
    res = acme_issue(cfg, cert, force=force)
    return jsonify(res), (409 if res.get("busy") else 200)


@app.get("/api/acme/log/<cid>")
def api_acme_log(cid):
    """The acme.sh output of the last issue/renew attempt for one certificate."""
    entry = (load_config()["_meta"].get("issue_log") or {}).get(cid)
    if not entry:
        return jsonify({"ok": False, "error": "no issuance has been attempted for this certificate yet"})
    return jsonify({"ok": True, "entry": entry})


@app.post("/api/acme/renew")
def api_acme_renew():
    cfg = load_config()
    ok, why = renewal_runs_here(cfg)
    if not ok:
        return jsonify({"ok": False, "error": why}), 409
    results = {}
    for cert in merged(cfg)["acme"]["certificates"]:
        if cert.get("auto_renew", True) and not is_custom(cert):
            results[cert["name"]] = acme_issue(cfg, cert)
    return jsonify({"ok": all(r.get("ok") for r in results.values()) if results else True,
                    "results": results})


def renewal_runs_here(cfg):
    """Only the node serving traffic renews.

    Every node used to run this loop. HTTP-01 validation arrives at the virtual
    IP, so a passive node cannot answer it; with DNS-01 the nodes would instead
    race each other for the same certificate and burn the CA's rate limits.
    """
    role, _ = auth.node_role(cfg)
    if role == "passive":
        return False, "this node is passive; the node holding the virtual IP renews"
    return True, ""


# The renewal timer. It lives here rather than with the other background
# loops because it is the only state renewal keeps, and keeping it beside
# the code that decides whether renewal runs at all is what lets this
# module stand on its own.
_last_renew = time.time()


RETRY_AFTER = 3600


def renewal_due(cfg, cert, now=None):
    """Whether acme.sh's own schedule says this certificate is due, between rounds.

    The rounds run every renew_hours, a day by default. A CA of your own may
    issue certificates for a day (step-ca does by default), which acme.sh
    plans to renew an hour before they end, so a daily round can miss that
    hour; the 10-minute tick reads the plan instead. A failed attempt is not
    repeated for an hour, so a CA that is down is not asked every 10 minutes.
    """
    now = now or time.time()
    doms = parse_domains(cert)
    if not doms:
        return False
    m = re.search(r"^Le_NextRenewTime='?(\d+)'?\s*$", _domain_conf(cert, doms), re.M)
    if not m or int(m.group(1)) > now:
        return False
    last = (cfg.get("_meta", {}).get("issue_log") or {}).get(cert.get("id")) or {}
    if last and not last.get("ok"):
        try:
            at = datetime.fromisoformat(last["time"]).timestamp()
        except (KeyError, TypeError, ValueError):
            at = 0
        if now - at < RETRY_AFTER:
            return False
    return True


def _renew_tick():
    """One pass of the renewal timer: a full round when renew_hours have
    passed, otherwise only the certificates acme.sh's own schedule says are
    due. Returns the certificates it tried."""
    global _last_renew
    cfg = load_config()
    st = cfg["acme"]["settings"]
    if not (st.get("enabled") and st.get("auto_renew")):
        return []
    ok, why = renewal_runs_here(cfg)
    if not ok:
        with _lock:
            cur = load_config()
            cur["_meta"]["renewal"] = {
                "checked": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "ran": False, "reason": why}
            save_config(cur)
        return []
    interval = max(1, int(st.get("renew_hours") or 24)) * 3600
    full = time.time() - _last_renew >= interval
    if full:
        _last_renew = time.time()
    tried = []
    for cert in merged(cfg)["acme"]["certificates"]:
        if cert.get("auto_renew", True) and not is_custom(cert) \
                and (full or renewal_due(cfg, cert)):
            tried.append(cert)
            # One certificate's trouble is its own: the round goes on to the
            # others, which would otherwise wait behind it on every tick,
            # since it comes first every time.
            try:
                acme_issue(cfg, cert)
            except Exception:
                log.exception("renewing certificate %s failed; the round goes on", cert.get("name"))
    return tried


def _renew_loop():
    while True:
        time.sleep(600)
        try:
            _renew_tick()
        except Exception:
            # The loop must survive anything, but not silently: a renewal
            # loop that dies quietly is discovered as an expired certificate.
            log.exception("the renewal round failed; it runs again in 10 minutes")


# --------------------------------------------------------------------------
# certificates brought here: uploaded, and taken away again

PEM_BLOCK = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----", re.S)


def _pem_blocks(text):
    """(kind, block) for every PEM block in the text, in order."""
    return [(m.group(1), m.group(0)) for m in PEM_BLOCK.finditer(text or "")]


def _openssl_out(args, data):
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
        f.write(data)
        path = f.name
    try:
        os.chmod(path, 0o600)
        return run(["openssl"] + args + ["-in", path], timeout=30)
    finally:
        os.unlink(path)


def _stray_pem_marker(text, what):
    """Raise ValueError when a BEGIN or END line stands outside any complete
    block: a certificate missing its END line, or a mistyped header, would
    otherwise be dropped from the chain without a word."""
    left = PEM_BLOCK.sub("", text or "")
    if "-----" in left:
        raise ValueError("%s has a PEM marker outside a complete block: a block is missing its "
                         "BEGIN or END line, or one of them is mistyped" % what)


def check_upload(cert_text, key_text, chain_text):
    """The combined PEM HAProxy reads, and the names it covers; raises
    ValueError with what is wrong."""
    for text, what in ((cert_text, "the certificate"), (key_text, "the private key"),
                       (chain_text, "the chain")):
        _stray_pem_marker(text, what)
    certs = [b for k, b in _pem_blocks(cert_text) if k == "CERTIFICATE"]
    chain = [b for k, b in _pem_blocks(chain_text) if k == "CERTIFICATE"]
    keys = [(k, b) for k, b in _pem_blocks(key_text) if k.endswith("PRIVATE KEY")]
    if not certs:
        raise ValueError("no certificate found: paste the PEM, -----BEGIN CERTIFICATE----- and all")
    if not keys:
        raise ValueError("no private key found: paste the PEM, -----BEGIN PRIVATE KEY----- and all")
    if keys[0][0].startswith("ENCRYPTED"):
        raise ValueError("the private key is encrypted; HAProxy needs it without a passphrase")
    leaf, extra = certs[0], certs[1:] + chain
    rc, cert_pub = _openssl_out(["x509", "-noout", "-pubkey"], leaf)
    if rc != 0:
        raise ValueError("the certificate could not be read: %s" % cert_pub.strip()[-200:])
    # Every block of the chain goes into the file HAProxy loads, and HAProxy
    # refuses the whole file over one it cannot read -- at Apply, long after
    # the upload said yes. So each is read here, and named by its place.
    for i, block in enumerate(extra, 1):
        rc, text = _openssl_out(["x509", "-noout"], block)
        if rc != 0:
            raise ValueError("certificate %d of the chain could not be read: %s"
                             % (i, text.strip()[-200:] or "not a certificate"))
    rc, key_pub = _openssl_out(["pkey", "-pubout"], keys[0][1])
    if rc != 0:
        raise ValueError("the private key could not be read: %s" % key_pub.strip()[-200:])
    if cert_pub.strip() != key_pub.strip():
        raise ValueError("the private key does not belong to this certificate")
    rc, text = _openssl_out(["x509", "-noout", "-ext", "subjectAltName", "-subject"], leaf)
    names = re.findall(r"DNS:([^,\s]+)", text)
    if not names:
        m = re.search(r"CN\s*=\s*([^,/\n]+)", text)
        names = [m.group(1).strip()] if m else []
    pem = "\n".join([leaf] + extra + [keys[0][1]]) + "\n"
    return pem, names


@app.post("/api/acme/certificates/upload")
def api_certificate_upload():
    """A certificate issued elsewhere -- a commercial one, an internal CA's --
    stored like an issued one: a combined PEM in the certificate directory,
    sent to the other nodes with it, attached and matched by its names. It is
    never renewed here; uploading again replaces it."""
    body = request.get_json(force=True, silent=True) or {}
    name = (body.get("name") or "").strip()
    try:
        pem, names = check_upload(body.get("cert") or "", body.get("key") or "", body.get("chain") or "")
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    with _lock:
        cfg = load_config()
        certs = cfg["acme"]["certificates"]
        cert = _by_id(certs).get(body.get("id") or "")
        if body.get("id") and cert is None:
            return jsonify({"ok": False, "error": "the certificate being replaced no longer exists"}), 400
        if cert is not None and not is_custom(cert):
            return jsonify({"ok": False, "error": "%s is issued by ACME; upload under a new name"
                                                   % cert.get("name")}), 400
        if cert is None:
            if any(c.get("name") == name for c in merged(cfg)["acme"]["certificates"]):
                return jsonify({"ok": False, "error": "a certificate named %s already exists" % name}), 400
            cert = {"id": str(uuid.uuid4()), "name": name}
            try:
                check_certificate_name(cfg, cert)
            except ValueError as e:
                return jsonify({"ok": False, "error": str(e)}), 400
            certs.append(cert)
        cert.update({"source": "custom", "domains": " ".join(names), "auto_renew": False})
        write_private(cert_path(cert), pem)
        save_config(cfg)
    log.info("certificate %s uploaded, covering %s", cert["name"], ", ".join(names) or "no names")
    sent = propagate_certificate(load_config(), cert)
    return jsonify({"ok": True, "certificate": {"id": cert["id"], "name": cert["name"]},
                    "names": names, "note": ("Apply to serve it." + (" " + sent if sent else ""))})


@app.get("/api/acme/certificates/<cid>/download")
def api_certificate_download(cid):
    """The certificate and its chain, or its private key, as files: to move a
    certificate to another server, or to keep a copy of an uploaded one."""
    cert = _by_id(merged(load_config())["acme"]["certificates"]).get(cid)
    if not cert:
        abort(404)
    try:
        blocks = _pem_blocks(cert_path(cert).read_text())
    except OSError:
        return jsonify({"ok": False, "error": "there is no file for this certificate yet"}), 404
    part = request.args.get("part") or "chain"
    # The file is named as it is on disk: a quote or a line break in the
    # certificate's name has no place in a header.
    if part == "key":
        body = "\n".join(b for k, b in blocks if k.endswith("PRIVATE KEY")) + "\n"
        filename = "%s.key" % _sec(cert["name"])
        log.warning("the private key of %s was downloaded", cert["name"])
    else:
        body = "\n".join(b for k, b in blocks if k == "CERTIFICATE") + "\n"
        filename = "%s.crt" % _sec(cert["name"])
    return Response(body, mimetype="application/x-pem-file",
                    headers={"Content-Disposition": 'attachment; filename="%s"' % filename,
                             "Cache-Control": "no-store"})
