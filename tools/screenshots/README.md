# Regenerating the screenshots in HAProxyManagerDocs/docs/img/

They are photographs of the real application, driven by a real browser against
a real three-node cluster holding made-up data. Nothing is mocked: a picture of
a page that cannot happen is worse than no picture.

## The cluster

The whole rig is a script. It builds three containers on one Docker network,
so Keepalived runs actual VRRP and one node genuinely holds the virtual IP;
publishes services whose health checks pass against listeners that exist;
creates users, groups and a sign-in; issues certificates from a throwaway CA
that the node trusts, so they verify; and seeds a day of plausible traffic
with one incident, so the error line has something to show.

```bash
docker build -t ham-shot .
docker network create --subnet 172.28.0.0/24 shotnet
for n in 1 2 3; do
  docker run -d --name proxy$n --hostname proxy$n --network shotnet \
    --ip 172.28.0.1$n --cap-add NET_ADMIN --cap-add NET_BROADCAST \
    --cap-add NET_RAW -p 1590$n:8080 ham-shot
done
bash tools/screenshots/demo-cluster.sh
```

The script also starts two `db1`/`db2` containers on the same network as the
galera service's servers (a node's own HAProxy binds 3306, so they cannot be
listeners on a node), and hands the virtual IP to proxy1 if a joining node
won the first election (nopreempt: whoever took it first keeps it).

## Taking them

```bash
npm i puppeteer
OUT=/tmp/shots BASE=http://127.0.0.1:15901 node tools/screenshots/shoot.js
```

A `wizard-recipe.png` is committed as `publish-wizard.png`; `wizard.png` and
`backends.png` are taken but not used by the guide.

Then scale to 1600px wide and quantise to a 256-colour palette before
committing -- the interface is flat colour and text, so a palette holds it
exactly at about a fifth of the bytes. With Pillow:

```python
im = Image.open(f).convert("RGB")
im = im.resize((1600, round(im.height * 1600 / im.width)), Image.LANCZOS)
im.convert("P", palette=Image.ADAPTIVE, colors=256).save(out, optimize=True)
```

`tools/check-docs.py` (run from the docs repository's build, or here with the two repositories side by side) holds the guards: every committed screenshot is
referenced, every referenced one is committed, and none is over 400 KB.
