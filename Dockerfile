# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Alex Van de Putte
# haproxy-manager -- all-in-one image.
#
# The app is a control plane for HAProxy + Keepalived + acme.sh, so the image
# ships those alongside it. There is no systemd in a container, so supervisord
# runs the processes and a small `systemctl` shim (docker/systemctl) translates
# the handful of calls app.py makes into supervisorctl commands.
FROM debian:trixie-slim

# The versions this image carries. Both are checked against upstream weekly by
# .github/workflows/upstream.yml, which opens a pull request when either moves.
#
# HAProxy comes from haproxy.debian.net, the Debian HAProxy maintainers' own
# backports, rather than from Debian itself: a Debian release freezes HAProxy
# at whatever branch it shipped with and backports only security fixes, so the
# stock package is always an old LTS. That repository tracks one branch per
# suite, for amd64 and arm64, and publishes each point release as it comes.
ARG HAPROXY_BRANCH=3.4
# Normally empty: the newest point release of the branch. Set to one point
# release when the newest cannot be installed -- 3.4.9-1~bpo13+1 was built
# against a libpcre2 (10.47) that Debian 13 does not have, so apt refused it
# and did not fall back on its own, until the +2 rebuild. Apt refuses, it does
# not fall back, so a broken package shows as a failed build, not an old one.
ARG HAPROXY_PIN=
ARG ACME_VERSION=3.1.7
# acme2certifier, for certificates from Active Directory Certificate Services
# (ham/adcs.py pins the same release for nodes that install it on demand).
ARG A2C_VERSION=0.47.1
# What those two downloads must hash to. HAProxy comes from a signed apt
# repository; these two are plain files from GitHub, so the build holds them
# to the digest of the release it was pinned to -- a tarball that changed
# under the same tag fails the build instead of going into the image. The
# upstream check recomputes them when it moves a version.
ARG ACME_SHA256=1b674f31aab8844e0ed770d4a5907a777d259f58b476c5f9334cc846832081e7
ARG A2C_SHA256=a25fc6b2b4e6fa75a24cae5b8cfb0f2073166b12559eded28c68ec244d453328

ENV DEBIAN_FRONTEND=noninteractive

# socat is here for acme.sh's --standalone mode. (The syslog collector that
# once used it is now docker/syslogd.py.) supervisor runs the processes;
# iproute2 lets the app report which addresses this node holds, and
# iputils-arping lets it notice when another machine is using one of them.
#
# One layer, so a scheduled rebuild without the cache refreshes everything at
# once -- the Debian security updates along with HAProxy's point releases.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        gnupg \
    && curl -fsSL https://haproxy.debian.net/haproxy-archive-keyring.gpg \
        --create-dirs --output /etc/apt/keyrings/haproxy-archive-keyring.gpg \
    && . /etc/os-release \
    && echo "deb [signed-by=/etc/apt/keyrings/haproxy-archive-keyring.gpg] https://haproxy.debian.net ${VERSION_CODENAME}-backports-${HAPROXY_BRANCH} main" \
        > /etc/apt/sources.list.d/haproxy.list \
    # CrowdSec's SPOA bouncer, from CrowdSec's own repository. Its Debian 13
    # suite is empty; the bookworm build is a static Go binary with one
    # trivial dependency and runs here unchanged. Installed, not started: the
    # app starts it once CrowdSec is switched on.
    # The slim image drops /usr/share/doc, and the bouncer's post-install
    # copies its example engine from there; let that one package keep it
    # (read after the image's own exclude, which is why the name sorts last).
    && echo "path-include /usr/share/doc/crowdsec-haproxy-spoa-bouncer/*" > /etc/dpkg/dpkg.cfg.d/zz-crowdsec \
    && curl -fsSL https://packagecloud.io/crowdsec/crowdsec/gpgkey | gpg --dearmor -o /etc/apt/keyrings/crowdsec.gpg \
    && gpg --show-keys --with-colons /etc/apt/keyrings/crowdsec.gpg | grep -q '^fpr:::::::::6A89E3C2303A901A889971D3376ED5326E93CD0C:' \
    && echo "deb [signed-by=/etc/apt/keyrings/crowdsec.gpg] https://packagecloud.io/crowdsec/crowdsec/debian/ bookworm main" \
        > /etc/apt/sources.list.d/crowdsec.list \
    # cloudflared, from Cloudflare's own repository, for services published
    # through a Cloudflare Tunnel. Installed, not started: the app starts it
    # once Cloudflare is switched on. The key is held to its fingerprint.
    && curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg --create-dirs --output /usr/share/keyrings/cloudflare-main.gpg \
    && gpg --show-keys --with-colons /usr/share/keyrings/cloudflare-main.gpg | grep -q '^fpr:::::::::CC94B39C77AE7342A68B89628A682D308D4E5E73:' \
    && echo "deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main" \
        > /etc/apt/sources.list.d/cloudflared.list \
    && apt-get update && apt-get install -y --no-install-recommends \
        python3 \
        python3-flask \
        python3-requests \
        python3-waitress \
        "haproxy=${HAPROXY_PIN:-${HAPROXY_BRANCH}.}*" \
        crowdsec-haproxy-spoa-bouncer \
        cloudflared \
        keepalived \
        openssl \
        socat \
        iproute2 \
        iputils-arping \
        procps \
        supervisor \
        tzdata \
    # acme2certifier: an ACME server in front of a CA that does not speak
    # ACME, run by the app on localhost while a certificate is requested from
    # Active Directory Certificate Services. Its .deb comes from its GitHub
    # release, as acme.sh's tarball does; its dependencies are Debian's own,
    # Impacket included, which MS-ICPR enrolls through. Impacket's package
    # also carries example scripts (secretsdump and the like) that scanners
    # flag and enrollment never uses: left out, as its own documentation
    # recommends.
    && printf 'path-exclude /usr/bin/impacket-*\npath-exclude /usr/share/doc/python3-impacket/*\n' \
        > /etc/dpkg/dpkg.cfg.d/zz-impacket \
    && curl -fsSL "https://github.com/grindsa/acme2certifier/releases/download/${A2C_VERSION}/acme2certifier_${A2C_VERSION}-1_all.deb" \
        -o /tmp/acme2certifier.deb \
    && echo "${A2C_SHA256}  /tmp/acme2certifier.deb" | sha256sum -c - \
    && apt-get install -y --no-install-recommends /tmp/acme2certifier.deb python3-impacket \
    && rm -f /tmp/acme2certifier.deb \
    && rm -rf /var/lib/apt/lists/* \
    && cp /etc/keepalived/keepalived.config-opts /usr/sbin/keepalived.config-opts

# Debian 13 builds Keepalived reproducibly, which moves its build-options
# string out of the binary into /etc/keepalived/keepalived.config-opts, and
# Keepalived refuses to start without that file. /etc/keepalived is a volume,
# so the copy above keeps an image-only version next to the binary (a
# location Keepalived also accepts) and the entrypoint puts it back into the
# volume on every start -- a volume created by an older image never had it.

# acme.sh is installed into an image-only directory. The entrypoint seeds
# $HAM_ACME_HOME (a volume) from it, so account keys and issued certificates
# survive upgrades while the program files are refreshed on every start.
RUN curl -fsSL "https://github.com/acmesh-official/acme.sh/archive/refs/tags/${ACME_VERSION}.tar.gz" \
        -o /tmp/acme.tar.gz \
    && echo "${ACME_SHA256}  /tmp/acme.tar.gz" | sha256sum -c - \
    && mkdir -p /tmp/acme \
    && tar -xzf /tmp/acme.tar.gz -C /tmp/acme --strip-components=1 \
    && cd /tmp/acme \
    && ./acme.sh --install --nocron --noprofile \
        --home /opt/acme.sh --config-home /opt/acme.sh \
    && rm -rf /tmp/acme /tmp/acme.tar.gz

WORKDIR /opt/haproxy-manager
COPY app.py ./app.py
COPY ham/ ./ham/
COPY VERSION ./VERSION
COPY static/ ./static/

COPY docker/syslogd.py /usr/local/bin/ham-syslogd
COPY docker/systemctl /usr/local/bin/systemctl
COPY docker/crowdsec-run /usr/local/bin/crowdsec-run
COPY docker/cloudflared-run /usr/local/bin/cloudflared-run
COPY docker/haproxy-run /usr/local/bin/haproxy-run
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY docker/supervisord.conf /etc/supervisor/supervisord.conf
RUN chmod 0755 /usr/local/bin/systemctl /usr/local/bin/haproxy-run /usr/local/bin/crowdsec-run /usr/local/bin/cloudflared-run \
               /usr/local/bin/entrypoint.sh /usr/local/bin/ham-syslogd

ENV HAM_DATA_DIR=/var/lib/haproxy-manager \
    HAM_CERT_DIR=/etc/haproxy/certs \
    HAM_HAPROXY_CFG=/etc/haproxy/haproxy.cfg \
    HAM_KEEPALIVED_CFG=/etc/keepalived/keepalived.conf \
    HAM_ACME_HOME=/var/lib/acme.sh \
    HAM_ACME_SH=/var/lib/acme.sh/acme.sh \
    HAM_LISTEN=0.0.0.0 \
    HAM_PORT=8080

# 8080 UI/API, 9080 acme.sh HTTP-01 standalone listener. Whatever ports your
# Public Services bind to (80/443/...) must be published separately.
EXPOSE 8080 9080

VOLUME ["/var/lib/haproxy-manager", "/var/lib/acme.sh", "/etc/haproxy"]

# Reports whether the UI actually answers, which is the same question the
# in-app watchdog asks of itself. Docker honours only the last HEALTHCHECK in
# a Dockerfile, so there must be exactly one.
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${HAM_PORT}/api/whoami" >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["/usr/bin/supervisord", "-c", "/etc/supervisor/supervisord.conf"]
