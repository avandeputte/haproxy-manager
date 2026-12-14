<!-- docs-site:skip -->
<img src="static/logo.svg" alt="HAProxy Cluster Manager" width="268" height="64">

> **📖 Documentation: [ham.iothing.net/docs](https://ham.iothing.net/docs/)** — the complete guide: every feature, every setting, and why it works the way it does.
<!-- /docs-site:skip -->

A small self-hosted web UI to manage an **HAProxy** configuration, obtain
**Let's Encrypt** certificates (or your own CA's, Active Directory Certificate
Services included), and run a **cluster of any number of nodes with
Keepalived** on a shared virtual IP — one node active, the rest ready to take
over, with settings and certificates syncing across all of them. Since 2.0 it
also keeps named **address lists**, lets a service carry its own **rules** and
**error pages**, and can put a **CrowdSec** bouncer in front of every HTTP
service — with CrowdSec's WAF, AppSec, behind it since 2.3. Since 2.4 it
publishes services through a **Cloudflare Tunnel**, with Cloudflare Access in
front of the ones that ask for a sign-in. Since 2.7 the **users** a service
asks to sign in can be let in here too — to their own account, or as
**administrators**, each with their own password and second factor on every
node.

**No database to run — no PostgreSQL, no Redis, no message broker.** The whole
configuration is one JSON file on disk, and a cluster keeps its nodes in step
by syncing that file between them over HTTPS. There is no separate datastore to
install, secure, tune, back up, or keep alive alongside the proxy — which is
the point: the tool that manages your load balancer should not itself be a
stack that needs managing. A backup is one file; moving to new hardware is
copying it across.

```bash
# from a package: .deb and .rpm on every release (Debian, Ubuntu, RHEL, Fedora)
sudo apt-get install -y ./haproxy-manager_2.6.2_all.deb

# or the install script, on any Debian-based server
curl -fsSL https://raw.githubusercontent.com/avandeputte/haproxy-manager/main/install.sh | sudo bash

# or in Docker (linux/amd64 and linux/arm64)
docker run -d --network host --cap-add NET_ADMIN --cap-add NET_BROADCAST --cap-add NET_RAW \
  -v ham-data:/var/lib/haproxy-manager -v ham-acme:/var/lib/acme.sh \
  -v ham-haproxy:/etc/haproxy -v ham-keepalived:/etc/keepalived \
  ghcr.io/avandeputte/haproxy-manager:latest

# or as a Proxmox VE LXC, from the Proxmox host (community-scripts engine)
bash -c "$(curl -fsSL https://raw.githubusercontent.com/avandeputte/haproxy-manager/main/proxmox/ct/haproxy-manager.sh)"
```

Then open `http://<node>:8080`.

<img src="https://ham.iothing.net/docs/img/overview.png" alt="The Overview page: three nodes, their roles and versions, and every published service with a day of traffic" width="900">

<sub>Every screenshot here is the real application, driven by a browser against
a three-node cluster holding made-up data — see
[tools/screenshots](tools/screenshots/).</sub>

<!-- docs-site:skip -->
This README is the install guide. Everything else — publishing services, certificates,
clustering, sign-in, notifications, Home Assistant, Prometheus, the watchdog, and how it
all works — is at **[ham.iothing.net/docs](https://ham.iothing.net/docs/)**, whose source is the
[HAProxyManagerDocs](https://github.com/avandeputte/HAProxyManagerDocs) repository, where it is
still checked against this code.
<!-- /docs-site:skip -->

## Install

Debian-based distributions (Debian 12/13, Ubuntu 22.04/24.04), on **every** node:

```bash
curl -fsSL https://raw.githubusercontent.com/avandeputte/haproxy-manager/main/install.sh | sudo bash
```

From a checkout, `sudo ./install.sh` installs those files instead of
downloading. If HAProxy Cluster Manager is already installed the same command detects
it and offers to **update**, **remove** (keeping `config.json` and
certificates), **purge** (removing those too), or cancel; piped from `curl`
with no terminal to ask on, it updates in place and says so.

It installs `haproxy`, `keepalived`, `python3-flask`, `python3-requests`,
`python3-waitress`, `openssl`, `socat` and `iproute2` from apt, a pinned
[`acme.sh`](https://github.com/acmesh-official/acme.sh) with no cron of its own
(the manager drives renewals), enables `net.ipv4.ip_nonlocal_bind` so HAProxy
can bind a VIP this node does not hold, creates the administrator and API key,
and installs the systemd unit. It also adds one third-party apt source —
CrowdSec's repository, its signing key checked against a pinned fingerprint —
for the SPOA bouncer, left stopped until CrowdSec is switched on;
`--without-crowdsec` leaves that out.

Nothing in HAProxy's configuration is touched until you press Apply. The first
Apply overwrites `/etc/haproxy/haproxy.cfg`, keeping a `.bak`.

**→ [Full installation guide](https://ham.iothing.net/docs/install-standalone/)** — every option, what
happens in what order, where each file lives, updating, uninstalling and
troubleshooting.

## Docker

Multi-architecture images (**linux/amd64** and **linux/arm64**) are published to
the GitHub Container Registry:

```bash
docker pull ghcr.io/avandeputte/haproxy-manager:latest   # or :2.6.2 to pin
docker compose up -d                                     # on every node
```

The image is all-in-one: the manager, HAProxy, Keepalived and `acme.sh` in one
container. There is no systemd inside a container, so `supervisord` runs the
processes and a small `systemctl` shim ([docker/systemctl](docker/systemctl))
translates the calls the app makes. HAProxy runs in master-worker mode and is
reloaded with `SIGUSR2`, so Apply does not drop established connections.

Host networking is the intended mode — Keepalived's VRRP and the virtual IP need
a real interface — and Keepalived needs `NET_ADMIN`, `NET_BROADCAST` and
`NET_RAW`. One container per node.

One thing a container cannot do: **restart a hung manager**. On a systemd host
`WatchdogSec` handles that; supervisord only restarts a process that exits. The
image's `HEALTHCHECK` reports it, but something has to act on that. For a
production cluster, the native install is the better fit.

**→ [Full Docker guide](https://ham.iothing.net/docs/install-docker/)** — images and tags, compose,
networking modes, volumes, environment, health, logs, upgrading and limitations.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE); every source file carries an SPDX line
saying so. The two Proxmox helper scripts build on the community-scripts template
and keep its MIT terms, as their headers state.
