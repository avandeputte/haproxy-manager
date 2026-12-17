#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Alex Van de Putte
#
# Certificates from a real ACME server, through the real acme.sh.
#
#     IMAGE=ham-test:ci bash tools/e2e-acme-ca.sh
#     IMAGE=ham-test:ci OLD=ghcr.io/avandeputte/haproxy-manager:2.6.2 bash tools/e2e-acme-ca.sh
#
# The suites stand in for acme.sh, so they cannot notice that a new release of
# it takes other arguments than the last: acme.sh 3.1.8 refused the key type
# every certificate here had, and every suite passed on an image carrying it.
# This starts the image beside Pebble, Let's Encrypt's test CA, on a network
# with no way out and no port on the host, and has the node issue a
# certificate of every key type, leave them alone when they are not due and
# renew them when they are; change a key type and get a certificate for the
# new key; and come through an issue the CA refuses, and one that fails after
# the new key is made, with a deployed key that is still its certificate's
# (tools/e2e-acme-ca.py, run inside the node).
#
# With OLD set, the certificates are issued by that image and the container
# is then replaced by IMAGE on the same volumes: the upgrade a node gets.
#
# Pebble answers every challenge as valid (PEBBLE_VA_ALWAYS_VALID), so this is
# about what acme.sh is asked and what it leaves on disk, not about reaching
# the node from outside. It hands out a new authorization for every order
# (PEBBLE_AUTHZREUSE=0; half of them are reused otherwise), so that an issue
# always has a challenge to set up, and one whose DNS hook is missing always
# fails where the test needs it to.
set -u
IMAGE=${IMAGE:?set IMAGE to the image under test}
OLD=${OLD:-$IMAGE}
# Pebble v2.10.3. By digest: a test CA that changed under a tag would change
# what this proves.
PEBBLE=${PEBBLE:-ghcr.io/letsencrypt/pebble@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef}
T=$(cd "$(dirname "$0")" && pwd)
P=${P:-ham-e2e-acme}      # the name everything it starts carries; another one runs beside it

clean() {
  docker rm -f $P-node $P-ca
  docker network rm $P
  docker volume rm $P-data $P-haproxy $P-keepalived $P-acme $P-state
} >/dev/null 2>&1
[ "${KEEP:-0}" = 1 ] || trap clean EXIT
clean

node() {
  docker rm -f $P-node >/dev/null 2>&1
  docker run -d --name $P-node --hostname $P-node --network $P \
    -v $P-data:/var/lib/haproxy-manager -v $P-haproxy:/etc/haproxy -v $P-keepalived:/etc/keepalived \
    -v $P-acme:/var/lib/acme.sh -v $P-state:/state -v "$T/e2e-acme-ca.py":/e2e-acme-ca.py:ro "$1" >/dev/null || return 1
  for _ in $(seq 60); do
    docker exec $P-node curl -fsS http://127.0.0.1:8080/api/whoami >/dev/null 2>&1 && return 0
    sleep 1
  done
  echo "the node did not answer"; docker logs $P-node 2>&1 | tail -30
  return 1
}

docker network create --internal $P >/dev/null || exit 1
docker run -d --name $P-ca --network $P --network-alias pebble \
  -e PEBBLE_VA_ALWAYS_VALID=1 -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 -e PEBBLE_AUTHZREUSE=0 \
  "$PEBBLE" >/dev/null || exit 1

echo "== $OLD"
node "$OLD" || exit 1
# Pebble's HTTPS certificate comes from a CA of its own; the account names it.
docker cp $P-ca:/test/certs/pebble.minica.pem - | docker exec -i $P-node tar -xf - -C /state || exit 1
docker exec $P-node python3 /e2e-acme-ca.py issue || exit 1

if [ "$OLD" != "$IMAGE" ]; then
  echo "== the same volumes, $IMAGE"
  node "$IMAGE" || exit 1
fi
docker exec $P-node python3 /e2e-acme-ca.py renew || exit 1
[ "$(docker logs $P-node 2>&1 | grep -c Traceback)" = 0 ] || { echo "a traceback in the node's log"; docker logs $P-node 2>&1 | grep -B2 -A12 Traceback | tail -40; exit 1; }
