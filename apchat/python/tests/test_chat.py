"""apchat proti malemu relay na 127.0.0.1 (apchat.ChatService nad zarizenimi s roli client).

@component apchat-python-tests
@purpose Test chatu: ziva zprava a doruceni, fronta pro offline zarizeni, Poznamky pres treti zarizeni, vypnuty a nikdy nezapnuty chat, restart a smazane uloziste, log bez obsahu, pritomnost, pise, hacky, asyncio a ramce proti zlatym vektorum.
@depends apchat-python
"""
from __future__ import annotations

import asyncio
import json
import os
import pathlib
import shutil
import tempfile
import threading
import unittest

import apchat  # pred ithaca.ap: oba balicky sdileji knihovnu apchat
from ithaca import ap
import device_relay
from apchat import chat as chat_module
from device_relay import DEVICE_ADD_TOTP, REGISTRATION_TOTP, TEST_ROOT_FILE
from test_device import Watch, wait_until

RELAY, ADDRESS = device_relay.start()
SERVICE_KEY_PIN = bytes.fromhex(device_relay.WORLD["service_key"])
TRANSPORT = {"test_root": TEST_ROOT_FILE.read_bytes(), "connect_timeout_ms": 5000, "open_timeout_ms": 8000}
RECONNECT = {"first_delay_ms": 100, "max_delay_ms": 400}
EMAIL = "tomas@example.test"
OPTIONS = {"poll_ms": 100, "retry_first_ms": 200, "retry_max_ms": 1000, "connect_timeout_ms": 10000}
LIMIT = 40.0   # pod zatezi (1 CPU, soubezne stavby) maji udalosti zpozdeni
FIXTURE = pathlib.Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "chat-frames.json"


class Node:
    """Zarizeni se sluzbou chatu, vlaknem udalosti zarizeni (run_chat) a seznamem udalosti chatu z hacku."""

    def __init__(self, device, enable: bool = True, **options):
        self.device = device
        self.options = dict(OPTIONS, **options)
        self.events: list = []
        self.chat = None
        self.stop = None
        self.thread = None
        self.start(enable)

    def start(self, enable: bool = True):
        self.chat = apchat.ChatService(self.device, **self.options)
        if enable:
            self.chat.set_enabled(True)
        self.chat.on("*", self.events.append)
        self.chat.start_hooks()
        self.chat.start()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=apchat.run_chat, args=(self.device, self.chat, self.stop), daemon=True)
        self.thread.start()

    def halt(self):
        if self.chat is None:
            return
        self.stop.set()
        self.thread.join()
        self.chat.free()
        self.chat = None

    def seen(self, name: str, **fields) -> list:
        return [event for event in list(self.events)
                if event.event == name and all(event.get(key) == value for key, value in fields.items())]

    def wait(self, name: str, **fields):
        wait_until(lambda: self.seen(name, **fields), "chat event %s %s" % (name, fields), LIMIT)
        return self.seen(name, **fields)[0]


class ChatFlow(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(prefix="apchat-", ignore_cleanup_errors=True)
        self.addCleanup(self.folder.cleanup)
        self.cleanups = []

    def tearDown(self):
        for close in reversed(self.cleanups):
            close()
        self.assertEqual(RELAY.failures, [])

    def profile(self, name: str) -> str:
        return os.path.join(self.folder.name, name)

    def open(self, name: str, label: str, plain: bool = False) -> ap.Device:
        # plain = apssh s roli client bez chatu (relaci chat potichu odmitne)
        extra = {"client_role_applications": []} if plain else {}
        device = apchat.open_device(
            self.profile(name),
            transport=TRANSPORT,
            reconnect=RECONNECT,
            primary_service_key_pin=SERVICE_KEY_PIN,
            **extra,
        )
        device.set_setting("name", label)
        device.set_setting("role", "client")   # jako program apchat
        device.set_setting("relay", ADDRESS)
        device.set_setting("realm", device_relay.WORLD["realm"])   # realm zkusebniho relay, ne vychozi realm apchat
        self.cleanups.append(device.free)
        return device

    def test_new_profile_registers_in_the_apchat_realm(self):
        device = apchat.open_device(
            self.profile("realm"),
            transport=TRANSPORT,
            reconnect=RECONNECT,
            primary_service_key_pin=SERVICE_KEY_PIN,
        )
        self.cleanups.append(device.free)
        self.assertEqual(device.status().settings.realm, apchat.CHAT_REALM)
        self.assertEqual(apchat.CHAT_REALM, "apchat")

    def node(self, device, enable: bool = True, **options) -> Node:
        node = Node(device, enable, **options)
        self.cleanups.append(node.halt)
        return node

    def account(self, *names, plain=()) -> list:
        """Ucet se zarizenimi `names` (prvni ho zalozi, dalsi pridava a schvaluje prvni); vsechna pripojena.
        Zarizeni v `plain` jsou apssh bez chatu (role client)."""
        first = self.open(names[0], names[0].upper())
        seen = Watch(first)
        first.connect()
        first.wait_connected(20000)
        first.register_account(EMAIL)
        seen.wait("registration_email_confirmed")
        first.complete_registration(REGISTRATION_TOTP)
        seen.wait("registration_completed")
        devices = [first]
        for name in names[1:]:
            device = self.open(name, name.upper(), plain=name in plain)
            other = Watch(device)
            device.connect()
            device.wait_connected(20000)
            device.request_device_add(EMAIL)
            other.wait("device_add_started")
            device.confirm_device_add(DEVICE_ADD_TOTP)
            other.wait("pairing_code_ready")
            request = seen.wait("device_add_requested")
            device.confirm_pairing_code()
            first.approve_device_add(request.pairing_id)
            other.wait("device_add_completed")
            devices.append(device)
        for device in devices:
            wait_until(lambda: len(device.devices()) == len(names), "the list has all devices")
            wait_until(lambda: all(record.status_known and record.online for record in device.devices()), "all devices online")
        return devices

    @staticmethod
    def notes_id(device) -> bytes:
        """Bez kontaktu jsou mezi vlastnimi zarizenimi jen Poznamky uctu."""
        return chat_module.conversation_id_self(device.status().user_id)

    def log_text(self, name: str) -> str:
        with open(os.path.join(self.profile(name), "ap.log"), encoding="utf-8", errors="replace") as log:
            return log.read()

    def test_live_message_offline_queue_restart_and_clean_log(self):
        pc, mac = self.account("pc", "mac")
        pc_id, mac_id = pc.status().device_id, mac.status().device_id
        cid = self.notes_id(pc)
        pc_node, mac_node = self.node(pc), self.node(mac)

        # Ziva zprava.
        sent = mac_node.chat.send(cid, "Ahoj")
        self.assertEqual((sent.seq, sent.own, sent.text), (1, True, "Ahoj"))
        added = pc_node.wait("message_added", text="Ahoj")
        self.assertEqual((added.own, added.origin_device_id, added.seq), (False, mac_id, 1))
        delivered = mac_node.wait("message_delivered", device_id=pc_id)
        self.assertEqual(delivered.through_seq, 1)
        last = mac_node.chat.history(cid)[-1]
        self.assertEqual((last.delivered_to, last.recipients), ([pc_id], 1))
        unread = {item.conversation_id: item.unread for item in pc_node.chat.conversations()}
        self.assertEqual(unread[cid], 1)
        pc_node.chat.mark_read(cid)
        self.assertTrue(all(item.unread == 0 for item in pc_node.chat.conversations()))

        # Fronta pro offline zarizeni.
        pc_node.halt()
        pc.disconnect()
        wait_until(lambda: not any(record.online for record in mac.devices() if not record.this_device), "pc is offline")
        for number in range(3):
            mac_node.chat.send(cid, "zprava %d" % number)
        self.assertEqual(mac_node.chat.history(cid)[-1].delivered_to, [])
        self.assertEqual([peer.pending for peer in mac_node.chat.peers()], [3])
        pc.connect()
        pc.wait_connected(20000)
        pc_node.start()
        wait_until(lambda: [m.seq for m in pc_node.chat.history(cid) if m.origin_device_id == mac_id] == [1, 2, 3, 4],
                   "pc has all messages in order")
        mac_node.wait("message_delivered", device_id=pc_id, through_seq=4)
        wait_until(lambda: [peer.pending for peer in mac_node.chat.peers()] == [0], "nothing pending")

        # Restart sluzby: historie zustala, dalsi zprava pokracuje v tomtez proudu.
        stream = sent.stream
        mac_node.halt()
        mac_node.start(enable=False)
        self.assertEqual(len(mac_node.chat.history(cid)), 4)
        again = mac_node.chat.send(cid, "po restartu")
        self.assertEqual((again.seq, again.stream), (5, stream))

        # Log bez obsahu zprav; slozka chatu bez otevreneho textu.
        for name in ("pc", "mac"):
            text = self.log_text(name)
            self.assertNotIn("Ahoj", text)
            self.assertIn('"event":"chat_session_opened"', text)
            for root, _, files in os.walk(os.path.join(self.profile(name), "apchat.store")):
                for file in files:
                    with open(os.path.join(root, file), "rb") as stored:
                        self.assertNotIn(b"Ahoj", stored.read())

    def test_deleted_store_gets_its_messages_back_with_a_new_stream(self):
        pc, mac = self.account("pc", "mac")
        mac_id = mac.status().device_id
        cid = self.notes_id(pc)
        pc_node, mac_node = self.node(pc), self.node(mac)
        first = mac_node.chat.send(cid, "jedna")
        mac_node.chat.send(cid, "dva")
        wait_until(lambda: len(pc_node.chat.history(cid)) == 2, "pc has both messages")
        mac_node.halt()
        shutil.rmtree(os.path.join(self.profile("mac"), "apchat.store"))
        mac_node.start()
        wait_until(lambda: len(mac_node.chat.history(cid)) == 2, "mac got its old messages back")
        self.assertTrue(all(message.own for message in mac_node.chat.history(cid)))
        fresh = mac_node.chat.send(cid, "tri")
        self.assertEqual(fresh.seq, 1)
        self.assertNotEqual(fresh.stream, first.stream)
        wait_until(lambda: [m.text for m in pc_node.chat.history(cid) if m.origin_device_id == mac_id] == ["jedna", "dva", "tri"],
                   "pc stored the message of the new stream")

    def test_notes_reach_a_third_device_through_another(self):
        a, b, c = self.account("a", "b", "c")
        a_id, b_id = a.status().device_id, b.status().device_id
        notes = chat_module.conversation_id_self(a.status().user_id)
        c.disconnect()
        wait_until(lambda: sum(1 for record in a.devices() if record.online) == 2, "c is offline")
        a_node, b_node = self.node(a), self.node(b)
        a_node.chat.send(notes, "n1")
        b_node.wait("message_added", text="n1")
        a_node.halt()
        a.disconnect()
        c.connect()
        c.wait_connected(20000)
        c_node = self.node(c)
        added = c_node.wait("message_added", text="n1")
        self.assertEqual(added.origin_device_id, a_id)
        a.connect()
        a.wait_connected(20000)
        a_node.start()
        wait_until(lambda: a_node.chat.history(notes)[-1].recipients == 2, "two recipients")
        self.assertIn(b_id, a_node.chat.history(notes)[-1].delivered_to)

    def test_disabled_and_never_enabled_chat(self):
        pc, mac = self.account("pc", "mac")
        cid = self.notes_id(pc)
        # Nikdy nezapnuty chat: slozka nevznikne, relace skonci `disabled` a nevisi.
        pc_node = self.node(pc, enable=False)
        self.assertFalse(os.path.exists(os.path.join(self.profile("pc"), "apchat.store")))
        mac_node = self.node(mac)
        mac_node.chat.send(cid, "nikdo")
        wait_until(lambda: '"reason":"disabled","by_peer":true' in self.log_text("mac"), "the session ended with disabled")
        self.assertFalse(os.path.exists(os.path.join(self.profile("pc"), "apchat.store")))
        self.assertEqual(mac_node.chat.history(cid)[-1].delivered_to, [])
        # Zapnuty a pak vypnuty: totez, historie pc zustava prazdna.
        pc_node.chat.set_enabled(True)
        pc_node.chat.set_enabled(False)
        self.assertEqual(pc_node.chat.history(cid), [])

    def test_presence_typing_hooks_and_asyncio(self):
        pc, mac = self.account("pc", "mac")
        mac_id = mac.status().device_id
        cid = self.notes_id(pc)
        pc_node, mac_node = self.node(pc), self.node(mac)
        mac_node.chat.send(cid, "start")
        pc_node.wait("message_added", text="start")

        mac_node.chat.set_presence("busy", "porada")
        pc_node.wait("presence_changed", device_id=mac_id)
        wait_until(lambda: [(p.state, p.note) for p in pc_node.chat.peers()] == [("busy", "porada")], "pc sees the presence")

        mac_node.chat.set_typing(cid, True)
        pc_node.wait("typing_changed", active=True)
        wait_until(lambda: pc_node.seen("typing_changed", active=False), "typing ends")   # odesilatel po 5 s, prijemce po 6 s; pod zatezi delsi mez

        mac_node.chat.set_visibility("hidden")
        mac_node.halt()
        mac_node.start()
        wait_until(lambda: [p.state for p in pc_node.chat.peers()] == ["unknown"], "presence forgotten")

        # Hacky: vyjimka nezastavi dalsi, on_error dostane udalost a vyjimku.
        errors = []
        pc_node.chat.on_error = lambda event, error: errors.append((event.event, str(error)))
        pc_node.chat.on("message_added", lambda event: (_ for _ in ()).throw(RuntimeError("hook")))
        mac_node.chat.send(cid, "hacky")
        pc_node.wait("message_added", text="hacky")
        wait_until(lambda: ("message_added", "hook") in errors, "on_error got the exception")
        with self.assertRaises(ValueError):
            pc_node.chat.on("neco", print)
        with self.assertRaises(RuntimeError):
            pc_node.chat.wait_events(0)
        freed = []

        def free_inside(event):
            try:
                pc_node.chat.free()
            except RuntimeError:
                freed.append(event.event)
        remove = pc_node.chat.on("message_added", free_inside)
        mac_node.chat.send(cid, "free")
        wait_until(lambda: freed, "free() inside a hook raised RuntimeError")
        remove()

        # asyncio nad vlastni sluzbou bez hacku.
        pc_node.halt()
        service = apchat.ChatService(pc, **OPTIONS)
        self.cleanups.append(service.free)
        service.start()
        stop = threading.Event()
        runner = threading.Thread(target=apchat.run_chat, args=(pc, service, stop), daemon=True)
        runner.start()
        self.cleanups.append(lambda: (stop.set(), runner.join()))

        async def collect():
            names = []
            async for event in service.events_async(200):
                names.append(event.event)
                if event.event == "message_added":
                    service.close()
            return names
        mac_node.chat.send(cid, "async")
        names = asyncio.run(asyncio.wait_for(collect(), LIMIT))
        self.assertIn("message_added", names)

    def test_delete_conversation_frees_it_and_peers_fill_it_again(self):
        pc, mac = self.account("pc", "mac")
        cid = self.notes_id(pc)
        pc_node, mac_node = self.node(pc), self.node(mac)
        mac_node.chat.send(cid, "jedna")
        pc_node.chat.send(cid, "dva")
        wait_until(lambda: len(pc_node.chat.history(cid)) == 2 and len(mac_node.chat.history(cid)) == 2, "both have both")
        pc_node.chat.delete_conversation(cid)
        # Konverzace s aktualnim protejskem se hned znovu zalozi a jeho i vlastni zpravy se vrati od nej.
        wait_until(lambda: sorted(m.text for m in pc_node.chat.history(cid)) == ["dva", "jedna"], "pc got the history back")
        with self.assertRaises(ap.ApError):
            pc_node.chat.delete_conversation(bytes(16))

    def test_second_service_on_one_profile_is_busy(self):
        pc = self.open("pc", "PC")
        node = self.node(pc)
        with self.assertRaises(ap.ApError) as raised:
            apchat.ChatService(pc, **OPTIONS)
        self.assertEqual(raised.exception.name, "Busy")
        node.halt()
        apchat.ChatService(pc, **OPTIONS).free()

    def test_device_free_closes_the_chat_waiting_in_another_thread(self):
        pc = self.open("pc", "PC")
        service = apchat.ChatService(pc, **OPTIONS)
        service.set_enabled(True)
        outcome = []

        def wait():
            try:
                service.wait_events(10000)
                outcome.append("events")
            except ap.ApError as error:
                outcome.append(error.name)
        waiter = threading.Thread(target=wait)
        waiter.start()
        wait_until(lambda: waiter.is_alive(), "the waiter runs")
        self.cleanups.remove(pc.free)
        pc.free()
        waiter.join(LIMIT)
        self.assertEqual(outcome, ["Io"])
        with self.assertRaises(ap.ApError):
            service.wait_events(0)
        service.free()

    def test_apssh_client_without_chat_is_not_a_recipient(self):
        pc, box = self.account("pc", "box", plain=("box",))
        cid = self.notes_id(pc)
        box_id = box.status().device_id
        node = self.node(pc, connect_timeout_ms=1500)
        # Role client ma i apssh: zpocatku ho sluzba povazuje za protejsek chatu a vytaci ho.
        self.assertEqual([peer.device_id for peer in node.chat.peers()], [box_id])
        node.chat.send(cid, "jen pro chat")
        # Dve vytoceni bez otevrene relace: neni to chat - nevytaci se, neni prijemce ani protejsek.
        wait_until(lambda: "chat_peer_not_chat" in self.log_text("pc"), "the peer is marked as not chat", 30.0)
        self.assertEqual(node.chat.peers(), [])
        last = node.chat.history(cid)[-1]
        self.assertEqual((last.recipients, last.delivered_to), (0, []))
        self.assertNotIn("jen pro chat", self.log_text("pc"))

    def test_one_device_does_not_take_all_session_slots(self):
        pc, mac = self.account("pc", "mac")
        pc_id = pc.status().device_id
        self.node(pc)
        opened, refused = [], 0
        for _ in range(4):
            try:
                session = mac.connect_to(pc_id, "chat", 5000)
                session.wait_open(5000)
                opened.append(session)
            except ap.ApError:
                refused += 1
        for session in opened:
            session.free()
        self.assertLessEqual(len(opened), 2)
        self.assertGreaterEqual(refused, 2)


class ChatFrames(unittest.TestCase):
    def test_frames_match_the_golden_vectors(self):
        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        for item in fixture["frames"]:
            frame = item["json"]
            for key in ("conversation_id", "origin_device_id", "stream", "device_id"):
                if key in frame:
                    frame[key] = bytes.fromhex(frame[key])
            for entry in (frame["have"] if isinstance(frame.get("have"), list) else []):
                entry["origin_device_id"] = bytes.fromhex(entry["origin_device_id"])
                entry["stream"] = bytes.fromhex(entry["stream"])
            body = chat_module.encode_frame(frame)
            self.assertEqual(body, bytes.fromhex(item["frame"])[2:], item["name"])
            self.assertEqual(chat_module.decode_frame(body), frame, item["name"])
        self.assertEqual(chat_module.conversation_id_contact(fixture["ids"]["user_id"], fixture["ids"]["other_user_id"]).hex(),
                         fixture["ids"]["contact_conversation_id"])
        self.assertEqual(chat_module.conversation_id_self(fixture["ids"]["user_id"]).hex(), fixture["ids"]["self_conversation_id"])
        with self.assertRaises(ap.FormatError):
            chat_module.decode_frame(b"\xff\x00")


if __name__ == "__main__":
    unittest.main()
