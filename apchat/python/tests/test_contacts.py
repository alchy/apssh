"""apchat: kontakty mezi ucty proti malemu relay na 127.0.0.1 (parovani, chat mezi ucty, izolace, drzene zpravy, nahrada zarizeni).

@component apchat-python-tests
@purpose Test aplikacni logiky kontaktu: obe strany parovani pres relay s hranami mezi ucty, schvaleni jen s aliasem a codes_match, chat dvou uctu se stavy doruceni, odebrany a blokovany nemuze navazat spojeni, nedorucene zpravy se po opetovnem parovani neposilaji samy, nahrada zarizeni na limitu.
@depends apchat-python
"""
from __future__ import annotations

import os
import tempfile
import threading
import time
import unittest

import apchat  # pred ithaca.ap: oba balicky sdileji knihovnu apchat
from ithaca import ap
import contact_relay
import device_relay
from device_relay import DEVICE_ADD_TOTP, REGISTRATION_TOTP, TEST_ROOT_FILE
from test_device import Watch, wait_until

RELAY, ADDRESS = contact_relay.start()
TRANSPORT = {"test_root": TEST_ROOT_FILE.read_bytes(), "connect_timeout_ms": 5000, "open_timeout_ms": 8000}
RECONNECT = {"first_delay_ms": 100, "max_delay_ms": 400}
OPTIONS = {"poll_ms": 100, "retry_first_ms": 200, "retry_max_ms": 1000, "connect_timeout_ms": 10000}
LIMIT = 40.0


class Node:
    """Zarizeni se sluzbou chatu a vlaknem udalosti zarizeni."""

    def __init__(self, device, **options):
        self.device = device
        self.chat = apchat.ChatService(device, **dict(OPTIONS, **options))
        self.chat.set_enabled(True)
        self.events: list = []
        self.chat.on("*", self.events.append)
        self.chat.start_hooks()
        self.chat.start()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=apchat.run_chat, args=(device, self.chat, self.stop), daemon=True)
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

    def contact(self, fp: str):
        return next((item for item in self.chat.contacts() if item["user_fp"] == fp), None)

    def texts(self, conversation_id: bytes) -> list:
        return [item["text"] for item in self.chat.history(conversation_id, 100)]


class ContactFlow(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(prefix="apchat-contacts-", ignore_cleanup_errors=True)
        self.addCleanup(self.folder.cleanup)
        self.cleanups = []
        self.counter = 0
        RELAY.replacements.clear()

    def tearDown(self):
        for close in reversed(self.cleanups):
            close()
        self.assertEqual(RELAY.failures, [])

    def open(self, name: str, label: str) -> ap.Device:
        device = apchat.open_device(os.path.join(self.folder.name, name), transport=TRANSPORT, reconnect=RECONNECT)
        device.set_setting("name", label)
        device.set_setting("role", "client")
        device.set_setting("relay", ADDRESS)
        device.set_setting("realm", device_relay.WORLD["realm"])
        self.cleanups.append(device.free)
        return device

    def account(self, email: str, *names) -> list:
        first = self.open(names[0], names[0].upper())
        seen = Watch(first)
        first.connect()
        first.wait_connected(20000)
        first.register_account(email)
        seen.wait("registration_email_confirmed")
        first.complete_registration(REGISTRATION_TOTP)
        seen.wait("registration_completed")
        devices = [first]
        for name in names[1:]:
            device = self.open(name, name.upper())
            other = Watch(device)
            device.connect()
            device.wait_connected(20000)
            device.request_device_add(email)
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
            wait_until(lambda: all(record.this_device or (record.status_known and record.online) for record in device.devices()), "all devices online")
        return devices

    def bounce(self, device):
        """Zarizeni se odpoji a pripoji: relay pak rozesle stav zarizeni uctu (vcetne replacement_expires_in)."""
        device.disconnect()
        time.sleep(0.5)
        device.connect()
        device.wait_connected(20000)

    def node(self, device, **options) -> Node:
        node = Node(device, **options)
        self.cleanups.append(node.halt)
        return node

    def two_nodes(self):
        (a_device,) = self.account("alena@example.test", "a1")
        (b_device,) = self.account("bob@example.test", "b1")
        return self.node(a_device, own_name="Alena"), self.node(b_device, own_name="Bob")

    def pair(self, a: Node, b: Node, a_alias="Bob", b_alias="Alena"):
        """A (zakladatel) zalozi QR, B zada kod; vraci (otisk A, otisk B)."""
        a.chat.create_invitation()
        wait_until(lambda: a.chat.invitation()["phase"] == "qr_shown", "the QR is shown", LIMIT)
        code = a.chat.invitation()["code_text"]
        b.chat.enter_invite_code(code)
        wait_until(lambda: b.chat.invitee()["phase"] == "awaiting_confirm", "B sees the invitation", LIMIT)
        self.assertEqual(b.chat.invitee()["suggested_name"], "Alena")
        b.chat.confirm_invite(b_alias)
        wait_until(lambda: a.chat.invitation()["phase"] == "request_pending", "A gets the request", LIMIT)
        view = a.chat.invitation()
        self.assertEqual(view["suggested_name"], "Bob")
        self.assertEqual(view["security_code"], b.chat.invitee()["security_code"])
        fp_b = view["peer_user_fp"]
        fp_a = b.chat.invitee()["peer_user_fp"]
        # Schvaleni bez aliasu nebo bez codes_match se odmitne a nic se nestane.
        for alias, match in (("", True), ("Bob", False)):
            with self.assertRaises(ap.ApError):
                a.chat.approve_invitation(alias, match)
        self.assertEqual(a.chat.invitation()["phase"], "request_pending")
        a.chat.approve_invitation(a_alias, True)
        wait_until(lambda: (a.contact(fp_b) or {}).get("state") == "active", "A has an active contact", LIMIT)
        wait_until(lambda: (b.contact(fp_a) or {}).get("state") == "active", "B is active after A speaks", LIMIT)
        return fp_a, fp_b

    # ---------------------------------------------------------------------------------------------

    def test_pairing_and_chat_between_accounts(self):
        a, b = self.two_nodes()
        fp_a, fp_b = self.pair(a, b)
        conversation = apchat.conversation_id_contact(fp_a, fp_b)
        self.assertEqual(conversation, apchat.conversation_id_contact(fp_b, fp_a))
        self.assertEqual(a.contact(fp_b)["conversation_id"], conversation)
        self.assertEqual(a.contact(fp_b)["alias"], "Bob")
        self.assertEqual(b.contact(fp_a)["alias"], "Alena")
        self.assertTrue(a.contact(fp_b)["verified"])
        self.assertEqual(a.contact(fp_b)["security_code"], b.contact(fp_a)["security_code"])
        # Hlasky a dialogy jsou na obou stranach hotove.
        self.assertEqual(a.chat.invitation()["phase"], "done")
        self.assertEqual(b.chat.invitee()["phase"], "done")
        # Zprava A -> B a zpet; doruceni = prvni potvrzeni od zarizeni kontaktu.
        sent = a.chat.send(conversation, "Ahoj Bobe")
        self.assertTrue(sent["own"])
        wait_until(lambda: "Ahoj Bobe" in b.texts(conversation), "B receives the message", LIMIT)
        wait_until(lambda: a.chat.history(conversation, 10)[0]["delivery"] == "delivered", "the message is delivered", LIMIT)
        b.chat.send(conversation, "Ahoj Alena")
        wait_until(lambda: "Ahoj Alena" in a.texts(conversation), "A receives the answer", LIMIT)
        # Kontakt nevidi pritomnost (viditelnost devices), s viditelnosti contacts ano.
        self.assertEqual([item["kind"] for item in a.chat.conversations() if item["archived"]], [])
        titles = {item["title"] for item in a.chat.conversations() if item["kind"] == "contact"}
        self.assertEqual(titles, {"Bob"})
        # Poznamky dal funguji.
        notes = [item for item in a.chat.conversations() if item["kind"] == "self"][0]
        a.chat.send(notes["conversation_id"], "poznamka")
        self.assertEqual(b.chat.contacts()[0]["state"], "active")

    def test_removed_and_blocked_contacts_cannot_connect(self):
        a, b = self.two_nodes()
        fp_a, fp_b = self.pair(a, b)
        conversation = apchat.conversation_id_contact(fp_a, fp_b)
        a.chat.send(conversation, "pred odebranim")
        wait_until(lambda: "pred odebranim" in b.texts(conversation), "the first message arrives", LIMIT)
        a.chat.remove_contact(fp_b)
        self.assertEqual(a.contact(fp_b)["state"], "removed")
        self.assertEqual(a.contact(fp_b)["alias"], "Bob")
        with self.assertRaises(ap.ApError):
            a.chat.send(conversation, "po odebrani")      # konverzace je archivovana
        # B (o odebrani nevi nic) posila dal; zpravy A nedojdou: hrana je pryc.
        b.chat.send(conversation, "B pise dal")
        time.sleep(4)
        self.assertNotIn("B pise dal", a.texts(conversation))
        self.assertEqual(b.contact(fp_a)["state"], "active")   # nic se neoznamuje
        # A kontakt zablokuje; B se pokusi znovu sparovat (A zalozi QR): A je varovan, B vidi jen cekani.
        a.chat.block_contact(fp_b)
        self.assertEqual(a.contact(fp_b)["state"], "blocked")
        b.chat.remove_contact(fp_a)
        a.chat.create_invitation()
        wait_until(lambda: a.chat.invitation()["phase"] == "qr_shown", "the QR is shown", LIMIT)
        b.chat.enter_invite_code(a.chat.invitation()["code_text"])
        wait_until(lambda: b.chat.invitee()["phase"] == "awaiting_confirm", "B sees the invitation", LIMIT)
        b.chat.confirm_invite("Alena znovu")
        message = a.wait("pairing_message", code="blocked_requester")
        self.assertTrue(message["inviter"])
        self.assertEqual(a.chat.invitation()["phase"], "ended")
        self.assertEqual(b.chat.invitee()["phase"], "waiting_approval")
        self.assertEqual([item for item in b.events if item.event == "pairing_message" and item["code"] == "invite_rejected"], [])
        # Odblokovani nic neobnovi.
        a.chat.unblock_contact(fp_b)
        self.assertEqual(a.contact(fp_b)["state"], "removed")

    def test_undelivered_messages_are_held_and_sent_only_on_request(self):
        a, b = self.two_nodes()
        fp_a, fp_b = self.pair(a, b)
        conversation = apchat.conversation_id_contact(fp_a, fp_b)
        a.chat.send(conversation, "dojde")
        wait_until(lambda: "dojde" in b.texts(conversation), "the first message arrives", LIMIT)
        # B je odpojen: dalsi zprava ceka.
        b.device.disconnect()
        wait_until(lambda: not any(record.online for record in a.device.devices() if not record.this_device) or True, "settle", 1)
        a.chat.send(conversation, "nedojde samo")
        entry = a.chat.history(conversation, 10)[-1]   # historie je od nejstarsi
        self.assertEqual(entry["text"], "nedojde samo")
        self.assertIn(entry["delivery"], ("waiting", "saved"))
        a.chat.remove_contact(fp_b)
        entry = a.chat.history(conversation, 10)[-1]
        self.assertTrue(entry["held"])
        self.assertTrue(a.contact(fp_b)["held"])
        # B se vrati, odebere A a znovu se sparuji: stejna konverzace, zprava nedojde sama.
        b.device.connect()
        b.device.wait_connected(20000)
        b.chat.remove_contact(fp_a)
        self.pair(a, b, "Bob podruhe", "Alena podruhe")
        self.assertEqual(a.contact(fp_b)["conversation_id"], conversation)
        self.assertEqual(a.contact(fp_b)["alias"], "Bob podruhe")
        a.chat.send(conversation, "nova zprava")
        wait_until(lambda: "nova zprava" in b.texts(conversation), "new messages flow after re-pairing", LIMIT)
        self.assertNotIn("nedojde samo", b.texts(conversation))
        held = [item for item in a.chat.history(conversation, 10) if item["text"] == "nedojde samo"][0]
        self.assertTrue(held["held"])
        self.assertNotEqual(held["delivery"], "delivered")
        a.chat.resend_undelivered(fp_b)
        wait_until(lambda: "nedojde samo" in b.texts(conversation), "the held message is sent on request", LIMIT)

    def test_visibility_contacts_shows_presence_to_contacts_only_when_chosen(self):
        a, b = self.two_nodes()
        fp_a, fp_b = self.pair(a, b)
        conversation = apchat.conversation_id_contact(fp_a, fp_b)
        a.chat.send(conversation, "oziveni")
        wait_until(lambda: a.contact(fp_b)["live"], "the session with the contact is open", LIMIT)
        a.chat.set_typing(conversation, True)
        time.sleep(1.5)
        self.assertEqual(b.seen("typing_changed"), [])   # viditelnost devices: kontakt nic nevidi
        a.chat.set_visibility("contacts")
        self.assertEqual(a.chat.settings()["visibility"], "contacts")
        a.chat.set_typing(conversation, False)
        a.chat.set_typing(conversation, True)
        b.wait("typing_changed")
        with self.assertRaises(ap.ApError):
            a.chat.set_visibility("everyone")

    def test_wipe_notes_on_a_single_device(self):
        a, _ = self.two_nodes()
        notes = [item for item in a.chat.conversations() if item["kind"] == "self"][0]
        identifier = notes["conversation_id"]
        a.chat.send(identifier, "tajna poznamka")
        self.assertEqual(a.texts(identifier), ["tajna poznamka"])
        a.chat.wipe_notes()
        self.assertEqual(a.texts(identifier), [])
        a.chat.send(identifier, "novy zacatek")
        self.assertEqual(a.texts(identifier), ["novy zacatek"])

    def test_replacement_of_a_device_at_the_limit(self):
        d1, d2 = self.account("celia@example.test", "c1", "c2")
        n1 = self.node(d1)
        n2 = self.node(d2)
        id_d1 = next(record.device_id for record in d1.devices() if record.this_device)
        id_d2 = next(record.device_id for record in d2.devices() if record.this_device)
        # Nahrada ceka (zbyva cas): d1 ji vidi jako pending_other, d2 ma kontakty zamcene.
        RELAY.replacements[id_d2] = 3600
        self.bounce(d2)
        wait_until(lambda: n1.chat.replacement()["state"] == "pending_other", "d1 sees the pending replacement", LIMIT)
        wait_until(lambda: n2.chat.replacement()["state"] == "pending_here", "d2 is the replacement", LIMIT)
        self.assertTrue(n2.chat.replacement()["contacts_locked"])
        with self.assertRaises(ap.ApError):
            n2.chat.create_invitation()
        n2.wait("pairing_message", code="replacement_locked")
        self.assertEqual(n1.chat.replacement()["replacement"], id_d2.hex())
        # Vyprsela nahrada: d1 podepise vyrazeni sama, nic nedela uzivatel.
        RELAY.replacements[id_d2] = 0
        self.bounce(d2)
        wait_until(lambda: all(record.device_id != id_d2 for record in d1.devices()), "d1 revoked the expired replacement on its own", LIMIT)
        self.assertEqual([record.device_id for record in d1.devices()], [id_d1])


    def test_finish_replacement_retires_the_chosen_original_device(self):
        d1, d2, d3 = self.account("dana@example.test", "e1", "e2", "e3")
        n1 = self.node(d1)
        id_d2 = next(record.device_id for record in d2.devices() if record.this_device)
        id_d3 = next(record.device_id for record in d3.devices() if record.this_device)
        RELAY.replacements[id_d2] = 3600
        self.bounce(d2)
        wait_until(lambda: n1.chat.replacement()["state"] == "pending_other", "d1 sees the pending replacement", LIMIT)
        # Odchazejicich zarizeni je vic (e1, e3): bez udani se nevi, ktere vyradit.
        with self.assertRaises(ap.ApError):
            n1.chat.finish_replacement()
        n1.chat.finish_replacement(id_d3)
        wait_until(lambda: all(record.device_id != id_d3 for record in d1.devices()), "the chosen original device is retired", LIMIT)


if __name__ == "__main__":
    unittest.main()
