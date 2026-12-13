"""Spusteni sluzby: python -m apssh_app --profile <slozka> [--relay ...] [--realm ...].

Navratove kody jako program apssh: 0 hotovo, 2 spatne pouziti, 4 profil nejde otevrit (i Busy -
profil drzi jiny proces).
"""
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import os
import secrets
import sys
import webbrowser
from pathlib import Path

EXIT_USAGE = 2
EXIT_PROFILE = 4


def _import_apssh():
    """Balicek apssh: nainstalovany, jinak z deps/ithaca-lib/python vedle aplikace (vyvoj v repu)."""
    try:
        import apssh  # noqa: F401
    except ImportError:
        candidate = Path(__file__).resolve().parents[2] / "deps" / "ithaca-lib" / "python"
        if not (candidate / "apssh").is_dir():
            raise
        sys.path.insert(0, str(candidate))
        import apssh  # noqa: F401


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def parse_arguments(argv):
    parser = argparse.ArgumentParser(
        prog="python -m apssh_app",
        description="Místní služba apssh s webovým rozhraním. Drží profil zařízení a spojení s relay.")
    parser.add_argument("--profile", help="složka profilu (výchozí: ITHACA_CONFIG_DIR, jinak výchozí složka uživatele)")
    parser.add_argument("--relay", help="relay jméno[:port]; uloží se do profilu")
    parser.add_argument("--realm", help="realm; uloží se do profilu")
    parser.add_argument("--name", help="jméno tohoto zařízení (jen bez účtu); uloží se do profilu")
    parser.add_argument("--role", choices=("client", "server", "both"), help="role zařízení; uloží se do profilu")
    parser.add_argument("--listen", default="127.0.0.1", help="adresa rozhraní (výchozí 127.0.0.1)")
    parser.add_argument("--port", type=int, default=0, help="port rozhraní (výchozí 0 = volný port)")
    parser.add_argument("--allow-remote", action="store_true",
                        help="dovolí --listen na jiné než místní adrese (kontejner) – rozhraní pak ovládá každý s tokenem")
    parser.add_argument("--allowed-host", action="append", default=[], metavar="JMÉNO:PORT",
                        help="další povolená hodnota hlavičky Host (např. localhost:18080 při přesměrování portu)")
    parser.add_argument("--no-browser", action="store_true", help="neotevírat prohlížeč")
    parser.add_argument("--no-connect", action="store_true", help="po startu se nepřipojovat k relay")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
    arguments = parse_arguments(argv)
    if not _is_loopback(arguments.listen) and not arguments.allow_remote:
        print("chyba: --listen %s není místní adresa; naslouchání v síti povol výslovně přepínačem --allow-remote"
              % arguments.listen, file=sys.stderr)
        return EXIT_USAGE
    _import_apssh()
    import apssh

    from . import web
    from .service import Service

    transport = None
    test_root = os.environ.get("APSSH_TEST_ROOT_FILE", "")
    if test_root:
        # Jen pro testy: certifikat relay se overuje timto korenem misto uloziste systemu.
        print("varování: APSSH_TEST_ROOT_FILE – certifikát relay ověřuji testovacím kořenem %s" % test_root,
              file=sys.stderr)
        transport = {"test_root": Path(test_root).read_bytes(), "connect_timeout_ms": 5000, "open_timeout_ms": 8000}
    # Jen pro testy: hesla prikazu z mych zarizeni overuje testovaci overovac knihovny (prijme presne
    # tuto hodnotu), ne operacni system. Hodnota se nikam nevypisuje.
    access_test_password = os.environ.pop("APSSH_TEST_ACCESS_PASSWORD", None)
    if access_test_password is not None:
        print("varování: APSSH_TEST_ACCESS_PASSWORD – hesla příkazů z mých zařízení ověřuje TESTOVACÍ ověřovač, "
              "ne systém (jen pro testy)", file=sys.stderr)
    try:
        service = Service(arguments.profile, transport=transport, access_test_password=access_test_password)
    except apssh.ApsshError as error:
        if error.name == "Busy":
            print("chyba: profil má otevřený jiný proces (běží už apssh nad stejnou složkou?)", file=sys.stderr)
        else:
            print("chyba: profil nejde otevřít: %s (%s)" % (error.message, error.name), file=sys.stderr)
        return EXIT_PROFILE
    for key, value in (("relay", arguments.relay), ("realm", arguments.realm), ("name", arguments.name),
                       ("role", arguments.role)):
        if value is not None and value != service.device.status().settings.get(key):
            try:
                service.device.set_setting(key, value)
            except apssh.ApsshError as error:
                print("varování: nastavení %s se neuložilo: %s" % (key, error.message), file=sys.stderr)

    token = secrets.token_urlsafe(32)
    guard = web.Guard(token, arguments.allowed_host)
    if not _is_loopback(arguments.listen):
        print("POZOR: rozhraní naslouchá na %s – kdokoli, kdo se k adrese dostane a zná token, ovládá toto "
              "zařízení. Spojení je nešifrované HTTP; použij jen v kontejneru za přesměrováním na 127.0.0.1 "
              "nebo za TLS." % arguments.listen, file=sys.stderr)

    def on_ready(port: int) -> None:
        if arguments.allowed_host:          # kontejner: adresa, kterou pise uzivatel (port na hostiteli)
            url = "http://%s/#token=%s" % (arguments.allowed_host[0], token)
        else:
            shown = "127.0.0.1" if _is_loopback(arguments.listen) or arguments.listen in ("0.0.0.0", "::") else arguments.listen
            url = "http://%s:%d/#token=%s" % (shown, port, token)
        print("apssh: profil %s" % service.device.status().directory)
        print("apssh: rozhraní běží na %s" % url)
        print("apssh: odkaz nese token sezení – nesdílej ho. Konec: Ctrl+C.")
        if not arguments.no_browser:
            webbrowser.open(url)

    service.start(connect=not arguments.no_connect)
    try:
        asyncio.run(web.serve(service, guard, arguments.listen, arguments.port, on_ready))
    except KeyboardInterrupt:
        pass
    except OSError as error:
        print("chyba: rozhraní nejde spustit: %s" % error, file=sys.stderr)
        return EXIT_USAGE
    finally:
        service.close()
    print("apssh: konec")
    return 0


if __name__ == "__main__":
    sys.exit(main())
