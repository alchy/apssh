#!/bin/sh
# @component relay_deploy
# @purpose Zapise ACL Redisu z promenne prostredi do tmpfs (heslo nikdy na disk ani do obrazu) a spusti Redis.
# @depends -
set -eu

: "${APSSH_RELAY_REDIS_PASSWORD:?chybi promenna APSSH_RELAY_REDIS_PASSWORD}"
umask 077
mkdir -p /run/apssh-redis
# default vypnuty; relay smi data, ne spravu serveru; healthcheck smi jen ping.
cat > /run/apssh-redis/users.acl <<ACL
user default off
user apssh-relay on >${APSSH_RELAY_REDIS_PASSWORD} ~* resetchannels +@all -@admin -@dangerous
user healthcheck on >healthcheck nocommands +ping
ACL
unset APSSH_RELAY_REDIS_PASSWORD
exec redis-server /etc/apssh-redis/redis.conf
