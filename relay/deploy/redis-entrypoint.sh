#!/bin/sh
# @component relay_deploy
# @purpose Zapise ACL Redisu z promenne prostredi do tmpfs (heslo nikdy na disk ani do obrazu) a spusti Redis.
# @depends -
set -eu

: "${AP_RELAY_REDIS_PASSWORD:?chybi promenna AP_RELAY_REDIS_PASSWORD}"
umask 077
mkdir -p /run/ap-redis
# default vypnuty; relay smi data, ne spravu serveru; healthcheck smi jen ping.
cat > /run/ap-redis/users.acl <<ACL
user default off
user ap-relay on >${AP_RELAY_REDIS_PASSWORD} ~* resetchannels +@all -@admin -@dangerous
user healthcheck on >healthcheck nocommands +ping
ACL
unset AP_RELAY_REDIS_PASSWORD
exec redis-server /etc/ap-redis/redis.conf
