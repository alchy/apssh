#!/bin/sh
# @component relay_deploy
# @purpose Pripravi stroj pro relay a Redis v kontejnerech pod jednim uctem ap-relay (vyjimka testovaciho serveru).
# @depends -
#
#     sudo deploy/container-install-ap-relay.sh [--user JMENO] [--home CESTA]
#
# Co udela (idempotentne):
#   1. systemovy ucet (nologin), adresare conf.d, secrets (0700), ipc, redis-data, logs
#   2. subuid/subgid a linger (rootless podman bez prihlaseni)
#   3. wrappery do /usr/local/bin, unity do /etc/systemd/system (UID a domov dosadi)
#   4. ukazkovou konfiguraci a PRAZDNE soubory tajemstvi (jen jmena promennych)
# Nic nespousti a nikam se nepripojuje.
set -eu

ACCOUNT=apssh-relay
HOME_DIR=""
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

while [ "$#" -gt 0 ]; do
    case "$1" in
        --user) ACCOUNT="$2"; shift 2 ;;
        --home) HOME_DIR="$2"; shift 2 ;;
        --help|-h) sed -n '5,14p' "$0"; exit 0 ;;
        *) echo "neznamy prepinac: $1" >&2; exit 2 ;;
    esac
done
[ -n "$HOME_DIR" ] || HOME_DIR="/srv/$ACCOUNT"

[ "$(id -u)" -eq 0 ] || { echo "spustte jako root" >&2; exit 1; }
command -v podman >/dev/null || { echo "podman neni nainstalovan" >&2; exit 1; }

if ! id "$ACCOUNT" >/dev/null 2>&1; then
    useradd --system --home-dir "$HOME_DIR" --create-home --shell /usr/sbin/nologin \
            --comment "apssh-relay service" "$ACCOUNT"
fi
ACCOUNT_UID=$(id -u "$ACCOUNT")

for DIR in conf.d secrets ipc redis-data logs; do
    install -d -o "$ACCOUNT" -g "$ACCOUNT" -m 0700 "$HOME_DIR/$DIR"
done

if ! grep -q "^$ACCOUNT:" /etc/subuid 2>/dev/null; then
    usermod --add-subuids 300000-365535 --add-subgids 300000-365535 "$ACCOUNT"
fi
loginctl enable-linger "$ACCOUNT"

install -m 0755 "$ROOT/deploy/ap-relay-container" /usr/local/bin/ap-relay-container
install -m 0755 "$ROOT/deploy/ap-redis-container" /usr/local/bin/ap-redis-container
for UNIT in ap-relay@.service ap-redis.service; do
    sed -e "s#/run/user/980#/run/user/$ACCOUNT_UID#g" \
        -e "s#user@980.service#user@$ACCOUNT_UID.service#g" \
        -e "s#^User=apssh-relay\$#User=$ACCOUNT#" \
        -e "s#^Group=apssh-relay\$#Group=$ACCOUNT#" \
        -e "s#^Environment=HOME=/srv/apssh-relay\$#Environment=HOME=$HOME_DIR#" \
        "$ROOT/deploy/$UNIT" > "/etc/systemd/system/$UNIT"
    chmod 0644 "/etc/systemd/system/$UNIT"
done

if ! ls "$HOME_DIR/conf.d/"*.json >/dev/null 2>&1; then
    install -o "$ACCOUNT" -g "$ACCOUNT" -m 0600 "$ROOT/deploy/conf.d/10-relay.json" "$HOME_DIR/conf.d/10-relay.json"
fi
for FILE in ap-relay.env ap-redis.env; do
    if [ ! -f "$HOME_DIR/secrets/$FILE" ]; then
        install -o "$ACCOUNT" -g "$ACCOUNT" -m 0600 "$ROOT/deploy/$FILE.example" "$HOME_DIR/secrets/$FILE"
    fi
done

systemctl daemon-reload
cat <<NEXT
hotovo. Dal (podrobne relay/README.md, oddil Provoz):
  1) $HOME_DIR/conf.d/10-relay.json  (public_host, smtp.*, realmy; realm spravce admin.realm
     musi byt mezi realm.<jmeno>.* - jinak start skonci "admin.realm ... neni mezi realmy")
  2) tajemstvi vygenerovat primo na serveru do $HOME_DIR/secrets/*.env (0600), heslo Redisu
     v obou souborech stejne; heslo SMTP a tajnou hlavicku proxy (stejna jako v nginx) doplnit
  3) obrazy (jako $ACCOUNT):  deploy/container-build-ap-redis.sh && deploy/container-build-ap-relay.sh
     (obraz relay preklada jadro protokolu z ithaca-lib; mezistupen sestaveni pak: podman image prune)
  4) spravce konzole:  podman run --rm -it --userns keep-id:uid=1000,gid=1000 --env-file .../ap-relay.env \\
        -v $HOME_DIR/conf.d:/etc/ap-relay/conf.d:ro,Z -v $HOME_DIR/ipc:/ipc:z localhost/ap-relay:latest admin-create
  5) start:  systemctl enable --now ap-redis ap-relay@1
     (kontejnery jsou --rm: bez jednotek systemd po restartu stroje nenabehnou)
  6) nginx (pod uctem nginx, porty 8080/8443, firewalld 80->8080 a 443->8443) podle deploy/nginx-ap-relay-*.conf
     a relay-deploy.html kap. 7; konzole jen pres SSH tunel na 127.0.0.1:23100
NEXT
