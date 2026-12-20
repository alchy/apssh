"""Prikazova radka relay: `serve` (beh uzlu), `admin-create` (zalozeni spravce) a `dns-record` (vypis Zero-TOFU DNS TXT zaznamu).

@component relay
@purpose Vstupni bod `python -m ap_relay serve|admin-create|dns-record -c conf.d`.
@depends -
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import sys
from pathlib import Path

from . import admin_accounts, totp
from .app import format_dns_txt_banner, redis_client, serve
from .clock import Clock
from .config import ENV_REDIS_PASSWORD, ENV_SERVICE_KEY, ENV_TOTP_KEY, ConfigError, load_config
from .core import CoreUnavailable, load_core
from .events import EventLog
from .secret_box import SecretBox


async def _admin_create(conf_dir: Path, replace: bool) -> int:
    config = load_config(conf_dir, required=(ENV_REDIS_PASSWORD, ENV_TOTP_KEY))
    core = load_core(None, config.node)          # jen koder logu; klic sluzby neni potreba
    redis = redis_client(config)
    clock = Clock()
    events = EventLog(core, clock, redis, node=config.node, retention_days=int(config["audit.retention_days"]))
    try:
        enrolment = await admin_accounts.create_admin(
            redis, SecretBox(config.secrets.totp_key), str(config["admin.name"]),
            str(config["admin.realm"]), clock.now(), replace=replace, events=events,
        )
    finally:
        await redis.aclose()
    if enrolment is None:
        print(f"spravce {config['admin.name']} uz existuje (novy jen s --replace)", file=sys.stderr)
        return 1
    # Tajemstvi se ukaze jen jednou - tady, na terminalu spravce.
    print(totp.qr_text(enrolment.uri))
    print(f"spravce: {enrolment.name}")
    print(f"tajemstvi pro rucni opsani: {enrolment.secret}")
    print("prihlaseni do konzole: dva kody z autentikatoru, po sobe jdouci")
    return 0


def _dns_record(conf_dir: Path) -> int:
    config = load_config(conf_dir, required=(ENV_SERVICE_KEY,))
    core = load_core(config.secrets.service_key, config.node)
    print(format_dns_txt_banner(str(config["public_host"]), core.service_public_key))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ap_relay", description="ap-relay")
    parser.add_argument("command", choices=("serve", "admin-create", "dns-record"))
    parser.add_argument("-c", "--conf", default="/etc/ap-relay/conf.d", help="slozka conf.d")
    parser.add_argument("--replace", action="store_true", help="admin-create: nahradit existujiciho")
    arguments = parser.parse_args(argv)
    try:
        if arguments.command == "serve":
            asyncio.run(serve(load_config(Path(arguments.conf))))
            return 0
        if arguments.command == "dns-record":
            return _dns_record(Path(arguments.conf))
        return asyncio.run(_admin_create(Path(arguments.conf), arguments.replace))
    except (ConfigError, CoreUnavailable) as error:
        print(f"ap-relay: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
