#!/usr/bin/env python3
"""Kontrola a vypis verejneho X25519 klice sluzby relay a odpovidajiciho DNS TXT zaznamu.

Pouziva vyhradne standardni knihovnu Pythonu (funguje shodně z build-relay.sh i build-relay.ps1).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request


def service_key_fingerprint(service_key: bytes) -> bytes:
    if len(service_key) != 32:
        raise ValueError(f"service_key musi mit 32 bajtu, ma {len(service_key)}")
    return hashlib.sha256(b"ap-service/1\x00" + service_key).digest()


def format_fingerprint_display(fp: bytes) -> str:
    hex_upper = fp.hex().upper()
    groups = [hex_upper[i : i + 4] for i in range(0, 64, 4)]
    lines = [" ".join(groups[row : row + 4]) for row in range(0, 16, 4)]
    return "\n      ".join(lines)


def split_dns_zone(public_host: str) -> tuple[str, str, str]:
    host = public_host.strip().rstrip(".").lower()
    if ":" in host:
        host = host.split(":", 1)[0]
    parts = [p for p in host.split(".") if p]
    full_record = f"_ap.{host}"
    if len(parts) >= 3:
        zone = ".".join(parts[-2:])
        sub = ".".join(parts[:-2])
        relative_host = f"_ap.{sub}"
    elif len(parts) == 2:
        zone = host
        relative_host = "_ap"
    else:
        zone = host
        relative_host = f"_ap.{host}"
    return zone, relative_host, full_record


def expected_txt_value(service_key: bytes) -> tuple[str, str, str]:
    key_hex = service_key.hex()
    fp_bytes = service_key_fingerprint(service_key)
    fp_hex = fp_bytes.hex()
    txt = f"v=ap1; key={key_hex}; fp={fp_hex}"
    return key_hex, fp_hex, txt


def lookup_dns_txt(fqdn: str) -> list[str]:
    records: list[str] = []
    if shutil.which("dig"):
        proc = subprocess.run(
            ["dig", "+time=3", "+tries=1", "+short", "TXT", fqdn],
            capture_output=True,
            text=True,
            check=False,
        )
        for line in proc.stdout.splitlines():
            cleaned = line.strip().strip('"')
            if cleaned:
                records.append(cleaned)
        return records
    if shutil.which("nslookup"):
        proc = subprocess.run(
            ["nslookup", "-type=TXT", fqdn],
            capture_output=True,
            text=True,
            check=False,
        )
        for match in re.findall(r'"([^"]+)"', proc.stdout):
            if match.strip():
                records.append(match.strip())
    return records


def fetch_compat_service_key(host: str, timeout: float = 10.0) -> tuple[bytes, dict]:
    clean_host = host.strip().rstrip("/")
    if clean_host.startswith("https://") or clean_host.startswith("http://"):
        base_url = clean_host
    else:
        base_url = f"https://{clean_host}"
    url = f"{base_url}/ap/v1/compat?client_version=0.1.0"
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    raw = base64.b64decode(payload["service_key"])
    if len(raw) != 32:
        raise ValueError(f"Neplatna delka service_key z {url}: {len(raw)} B")
    return raw, payload


def render_dns_report(public_host: str, service_key: bytes, *, check_dns: bool = True) -> int:
    key_hex, fp_hex, expected_txt = expected_txt_value(service_key)
    fp_display = format_fingerprint_display(service_key_fingerprint(service_key))
    zone, relative_host, full_record = split_dns_zone(public_host)

    print("==============================================================================")
    print(f"[build] IDENTITA RELAY & ZERO-TOFU KLIC ({public_host})")
    print("==============================================================================")
    print(f"  Verejny X25519 service_key (64 hex): {key_hex}")
    print(f"  Verejny X25519 service_key (base64): {base64.b64encode(service_key).decode('ascii')}")
    print(f"  Otisk ap_fingerprint('service'):     {fp_hex}")
    print(f"  Citelny otisk (apssh status):\n      {fp_display}")
    print("------------------------------------------------------------------------------")

    dns_records = lookup_dns_txt(full_record) if check_dns else []
    matched = any((f"key={key_hex}" in rec.lower()) for rec in dns_records)

    if check_dns and matched:
        print(f"  [DNS TXT OK] Zaznam {full_record} v DNS existuje a odpovida klici relaye:")
        for rec in dns_records:
            print(f'    "{rec}"')
    else:
        if check_dns:
            if not dns_records:
                print(f"  [DNS TXT UPOZORNENI] Zaznam {full_record} v DNS CHYBI — nutne doplnit klic!")
            else:
                print(f"  [DNS TXT UPOZORNENI] Zaznam {full_record} v DNS NESOUHLASI s bezicim klicem — nutne zmenit klic!")
                print("  Aktualne nalezene hodnoty v DNS:")
                for rec in dns_records:
                    print(f'    "{rec}"')
            print("")
        print(f"  Do DNS zony {zone} pridejte / aktualizujte zaznam:")
        print("")
        print(f"    • Nazev (Host): {relative_host} (plne jmeno {full_record})")
        print("    • Typ:          TXT")
        print("    • TTL:          3600")
        print("    • Hodnota:")
        print(f'      "{expected_txt}"')
        print("")
        print(f"  Overeni po propagaci DNS: dig +short TXT {full_record}")
    print("==============================================================================")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Vypise a overi X25519 service_key relaye proti DNS TXT.")
    parser.add_argument("--host", required=True, help="Verejne jmeno relaye (napr. relay.example.org)")
    parser.add_argument("--service-key-hex", default="", help="Volitelny 64-hex verejny X25519 klic (jinak se nacte z /ap/v1/compat)")
    parser.add_argument("--no-dns-query", action="store_true", help="Pouze vytisknout zaznam bez dotazu do DNS")
    args = parser.parse_args(argv)

    if args.service_key_hex:
        service_key = bytes.fromhex(args.service_key_hex.strip())
    else:
        try:
            service_key, compat = fetch_compat_service_key(args.host)
            print(
                f"[build] /ap/v1/compat ({args.host}): relay_version={compat.get('relay_version')}, "
                f"minimum_client_version={compat.get('minimum_client_version')}, compatible={compat.get('compatible')}"
            )
        except (urllib.error.URLError, TimeoutError, ValueError, KeyError, OSError) as exc:
            print(f"[build] WARNING: Nelze nacist /ap/v1/compat z '{args.host}': {exc}", file=sys.stderr)
            return 1

    return render_dns_report(args.host, service_key, check_dns=not args.no_dns_query)


if __name__ == "__main__":
    sys.exit(main())
