"""Ziva zkouska celeho prubehu apssh proti bezicimu relay: dve zarizeni na jednom stroji.

Kroky (kazdy samostatne spusteny, stav mezi nimi v profilech na disku):
  register    zarizeni A: e-mail, odkaz z e-mailu a QR, kod z autentikatoru -> ucet
  device-add  zarizeni B: zadost, kod z autentikatoru, parovaci kod na obou, schvaleni na A
  connect     A -> B: connect, incoming_session, dve DeviceSession pres nohu relay, prenos, zavreni
  status      hello zarizeni a vypis stavu

Pouziti viz README.md v teze slozce. Jmeno relay a e-mail se zadavaji na prikazove radce
(nebo `APSSH_LIVE_RELAY` / `APSSH_LIVE_EMAIL`), do repozitare nepatri. Profily musi lezet mimo
repozitar. Skript jen vola `ap.core` a nosi bajty; logika protokolu je v knihovne.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import os
import platform
import sys
import time
from collections.abc import Awaitable, Callable
from pathlib import Path

import aiohttp
from ithaca import ap
import ithaca.ap.core
from live_device import LiveControl, LiveSession, Profile, Relay, describe_value

REPOSITORY = Path(__file__).resolve().parents[2]
MEBIBYTE = 1024 * 1024
CHUNK_BYTES = 256 * 1024
#: Jak dlouho cekat na cloveka (odkaz z e-mailu, kod z telefonu).
HUMAN_SECONDS = 30 * 60

Ask = Callable[[str], Awaitable[str]]


async def ask_keyboard(prompt: str) -> str:
    """Vstup z klavesnice; ridici spojeni mezitim bezi dal (ping)."""
    return (await asyncio.to_thread(input, prompt)).strip()


def profile_folder(text: str) -> Path:
    folder = Path(text).expanduser().resolve()
    if folder == REPOSITORY or REPOSITORY in folder.parents:
        raise SystemExit(f"profil {folder} je uvnitr repozitare - klice zarizeni do repozitare nepatri")
    return folder


def device_info(name: str, device_class: str, role: str) -> dict:
    return {"device_name": name, "device_class": device_class, "role": role,
            "os_account": "zkouska", "os_version": f"{platform.system()} {platform.release()}"[:64],
            "ap_version": "0.1.0"}


def size_value(text: str) -> int:
    units = {"k": 1024, "m": MEBIBYTE, "g": 1024 * MEBIBYTE}
    text = text.strip().lower().removesuffix("ib").removesuffix("b")
    if text and text[-1] in units:
        return int(float(text[:-1]) * units[text[-1]])
    return int(text)


def pattern(size: int, salt: int) -> bytes:
    block = hashlib.sha256(bytes([salt])).digest() * 128
    return (block * (size // len(block) + 1))[:size]


class Step:
    """Spolecne pro kroky: relay, HTTP klient, vystup a vstup."""

    def __init__(self, arguments, out, ask: Ask) -> None:
        self.arguments = arguments
        self.out = out
        self.ask = ask
        self.relay = Relay(arguments.relay, arguments.proxy_secret)

    async def control(self, http, profile: Profile, label: str) -> LiveControl:
        started = time.perf_counter()
        control = await LiveControl.open(http, self.relay, profile, label, self.out)
        hello = await control.wait_any("hello_completed", timeout=60)
        self.out(f"[{label}] hello za {1000 * (time.perf_counter() - started):.0f} ms: "
                 f"stav {hello['device_state']}, user_id {hello.get('user_id') or '-'}")
        return control

    async def code(self, label: str) -> str:
        return await self.ask(f"[{label}] Kod z autentikatoru (6 cislic): ")


async def failed(control: LiveControl, event) -> None:
    if event["event"] == "operation_failed":
        await control.close()
        raise SystemExit(f"[{control.label}] operace selhala: {describe_value(dict(event))}")


# == kroky ====================================================================


async def register(step: Step) -> None:
    arguments = step.arguments
    folder = profile_folder(arguments.profile)
    profile = Profile.create(folder, arguments.realm, device_info(arguments.name, arguments.device_class,
                                                                  arguments.role))
    step.out(f"profil A: {folder} (device_id {profile.device_id.hex()})")
    async with aiohttp.ClientSession() as http:
        device = await step.control(http, profile, "A")
        await device.do("start_registration", arguments.email)
        await failed(device, await device.wait_any("registration_created", "operation_failed"))
        step.out("")
        step.out(">>> Otevri odkaz z e-mailu, potvrd registraci a QR kod naskenuj do autentikatoru.")
        step.out(">>> (Mas-li uz autentikator k tomuto e-mailu, staci potvrdit.) Cekam na potvrzeni ...")
        await failed(device, await device.wait_any("registration_email_confirmed", "operation_failed",
                                                   timeout=HUMAN_SECONDS))
        for attempt in range(3):
            await device.do("confirm_registration", await step.code("A"))
            event = await device.wait_any("registration_completed", "operation_failed")
            if event["event"] == "registration_completed":
                break
            if event.get("error_code") != "bad_code" or attempt == 2:
                await failed(device, event)
            step.out("[A] spatny kod, zkus dalsi (az v dalsim okne 30 s)")
        step.out(f"[A] hotovo: ucet {event['user_id']}, profil ulozen")
        await device.close()


async def device_add(step: Step) -> None:
    arguments = step.arguments
    approver_profile = Profile.load(profile_folder(arguments.approver))
    if approver_profile.account() is None:
        raise SystemExit("schvalujici zarizeni nema ucet (nejdriv krok register)")
    folder = profile_folder(arguments.profile)
    profile = Profile.create(folder, approver_profile.realm,
                             device_info(arguments.name, arguments.device_class, arguments.role))
    step.out(f"profil B: {folder} (device_id {profile.device_id.hex()})")
    async with aiohttp.ClientSession() as http:
        approver = await step.control(http, approver_profile, "A")
        device = await step.control(http, profile, "B")
        await device.do("start_device_add", arguments.email)
        await failed(device, await device.wait_any("device_add_created", "operation_failed"))
        for attempt in range(3):
            await device.do("confirm_device_add", await step.code("B"))
            ready = await device.wait_any("device_add_code_ready", "operation_failed")
            if ready["event"] == "device_add_code_ready":
                break
            if ready.get("error_code") != "bad_code" or attempt == 2:
                await failed(device, ready)
            step.out("[B] spatny kod, zkus dalsi")
        requested = await approver.wait_any("device_add_requested", timeout=60)
        step.out("")
        for label, event in (("B (nove zarizeni)", ready), ("A (schvalujici)", requested)):
            step.out(f">>> Parovaci kod na {label}:")
            for row in ap.core.fingerprint_text(event["pairing_code"], "display").splitlines():
                step.out(f">>>     {row}")
        answer = await step.ask("Souhlasi oba kody? Schvalit pridani B? [a/n]: ")
        if answer.lower() not in ("a", "ano", "y", "yes"):
            await approver.do("reject_device_add", requested["pairing_id"])
            await approver.wait_any("device_add_decided")
            await approver.close()
            await device.close()
            raise SystemExit("pridani odmitnuto")
        await device.do("confirm_pairing_code")
        await approver.do("approve_device_add", requested["pairing_id"])
        await failed(approver, await approver.wait_any("device_add_decided", "operation_failed"))
        completed = await device.wait_any("device_add_completed", "operation_failed", timeout=60)
        await failed(device, completed)
        step.out(f"[B] hotovo: clen uctu {completed['user_id']}, profil ulozen")
        await asyncio.sleep(0.5)                  # seznam verze 2 dorazi i na A (device_list_changed)
        await approver.close()
        await device.close()


async def connect(step: Step) -> None:
    arguments = step.arguments
    caller_profile = Profile.load(profile_folder(arguments.caller))
    target_profile = Profile.load(profile_folder(arguments.target))
    size = arguments.size
    async with aiohttp.ClientSession() as http:
        caller = await step.control(http, caller_profile, "A")
        target = await step.control(http, target_profile, "B")
        started = time.perf_counter()
        await caller.do("connect", target_profile.device_id, arguments.application)
        accepted = await caller.wait_any("connect_accepted", "operation_failed")
        await failed(caller, accepted)
        incoming = await target.wait_any("incoming_session_received")
        step.out(f"connect -> incoming_session: {1000 * (time.perf_counter() - started):.0f} ms")
        opening = time.perf_counter()
        caller_leg = await LiveSession.open(http, step.relay, caller, accepted, "A", step.out)
        target_leg = await LiveSession.open(http, step.relay, target, incoming, "B", step.out)
        await caller_leg.until(lambda: caller_leg.last("session_opened") or caller_leg.last("session_failed"),
                               60, "session_opened")
        await target_leg.until(lambda: target_leg.last("session_opened") or target_leg.last("session_failed"),
                               60, "session_opened")
        if not (caller_leg.last("session_opened") and target_leg.last("session_opened")):
            raise SystemExit("relace se neotevrela (viz udalosti session_failed)")
        step.out(f"nohy a ap obal (handshake, overeni protejsku): {1000 * (time.perf_counter() - opening):.0f} ms")

        to_target, to_caller = pattern(size, 1), pattern(size, 2)

        async def push(leg: LiveSession, payload: bytes) -> None:
            for start in range(0, len(payload), CHUNK_BYTES):
                await leg.send(payload[start:start + CHUNK_BYTES])

        transfer = time.perf_counter()
        await asyncio.gather(push(caller_leg, to_target), push(target_leg, to_caller))
        await target_leg.until(lambda: len(target_leg.received) >= size, 600, f"prijeti {size} B na B")
        await caller_leg.until(lambda: len(caller_leg.received) >= size, 600, f"prijeti {size} B na A")
        for label, leg, expected in (("A -> B", target_leg, to_target), ("B -> A", caller_leg, to_caller)):
            seconds = max(leg.received_at - transfer, 1e-6)
            same = hashlib.sha256(leg.received).digest() == hashlib.sha256(expected).digest()
            step.out(f"{label}: {size} B za {seconds:.3f} s = {size / seconds / MEBIBYTE:.2f} MiB/s, "
                     f"obsah {'sedi' if same else 'NESEDI'}")
            if not same:
                raise SystemExit("prenesena data nesedi")
        step.out(f"na draze (sifra za tokenem): A {caller_leg.wire_bytes} B, B {target_leg.wire_bytes} B")

        await caller_leg.close()
        await target_leg.until(lambda: target_leg.last("session_closed") or target_leg.last("session_failed"),
                               30, "session_closed")
        closed = target_leg.last("session_closed")
        step.out(f"zavreni: B vidi reason={closed and closed['reason']} clean={closed and closed['clean']}")
        await target_leg.finished()
        await caller.close()
        await target.close()
        if not (closed and closed["clean"]):
            raise SystemExit("relace neskoncila radne (utnuti)")


async def status(step: Step) -> None:
    async with aiohttp.ClientSession() as http:
        for index, text in enumerate(step.arguments.profiles):
            profile = Profile.load(profile_folder(text))
            label = chr(ord("A") + index)
            step.out(f"[{label}] profil {profile.folder}: {profile.name}, device_id {profile.device_id.hex()}")
            control = await step.control(http, profile, label)
            state = control.client.state()
            step.out(f"[{label}] stav automatu: {describe_value(dict(state))}")
            account = profile.account()
            if account is not None:
                listing = ap.core.describe_device_list(account["signed_device_list"])
                step.out(f"[{label}] seznam zarizeni: {describe_value(dict(listing))}")
            try:
                devices = await control.wait_any("devices_status_received", timeout=3)
                step.out(f"[{label}] stav zarizeni uctu: {describe_value(dict(devices))}")
            except SystemExit:
                step.out(f"[{label}] stav zarizeni uctu: relay neposlal (neregistrovane zarizeni?)")
            await control.close()


# == prikazova radka ==========================================================


def parser() -> argparse.ArgumentParser:
    main = argparse.ArgumentParser(description="Ziva zkouska apssh proti bezicimu relay (viz README.md).")
    main.add_argument("--relay", default=os.environ.get("APSSH_LIVE_RELAY"),
                      help="jmeno relay (https) nebo cela adresa; jinak APSSH_LIVE_RELAY")
    main.add_argument("--proxy-secret", default=os.environ.get("APSSH_LIVE_PROXY_SECRET", ""),
                      help="jen relay bez nginx (mistni zkouska): hodnota X-Apssh-Proxy")
    commands = main.add_subparsers(dest="command", required=True)

    def device_options(command, default_name: str) -> None:
        command.add_argument("--profile", required=True, help="slozka profilu noveho zarizeni (mimo repozitar)")
        command.add_argument("--email", default=os.environ.get("APSSH_LIVE_EMAIL"),
                             help="e-mail uctu; jinak APSSH_LIVE_EMAIL")
        command.add_argument("--name", default=default_name, help="jmeno zarizeni")
        command.add_argument("--device-class", default="computer", choices=("computer", "phone", "tablet"))
        command.add_argument("--role", default="both", choices=("both", "client", "server"))

    command = commands.add_parser("register", help="krok 1: registrace zarizeni A")
    device_options(command, "zkouska-A")
    command.add_argument("--realm", default="ap")
    command = commands.add_parser("device-add", help="krok 2: pridani zarizeni B, schvali A")
    device_options(command, "zkouska-B")
    command.add_argument("--approver", required=True, help="slozka profilu A (schvaluje)")
    command = commands.add_parser("connect", help="krok 3: spojeni A -> B a prenos dat")
    command.add_argument("--caller", required=True, help="slozka profilu volajiciho (A)")
    command.add_argument("--target", required=True, help="slozka profilu cile (B)")
    command.add_argument("--size", type=size_value, default=MEBIBYTE, help="velikost kazdym smerem (napr. 1M, 64M)")
    command.add_argument("--application", default="ssh")
    command = commands.add_parser("status", help="krok 4: hello zarizeni a vypis stavu")
    command.add_argument("profiles", nargs="+", help="slozky profilu")
    return main


STEPS = {"register": register, "device-add": device_add, "connect": connect, "status": status}


async def run(argv: list[str], out=print, ask: Ask = ask_keyboard) -> None:
    arguments = parser().parse_args(argv)
    if not arguments.relay:
        raise SystemExit("chybi --relay (nebo APSSH_LIVE_RELAY)")
    if arguments.command in ("register", "device-add") and not arguments.email:
        raise SystemExit("chybi --email (nebo APSSH_LIVE_EMAIL)")
    started = time.perf_counter()
    await STEPS[arguments.command](Step(arguments, out, ask))
    out(f"krok {arguments.command} hotov za {time.perf_counter() - started:.1f} s")


if __name__ == "__main__":
    asyncio.run(run(sys.argv[1:]))
