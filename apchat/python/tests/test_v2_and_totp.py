"""Zive testy Python rozhrani apchat.v2 (ChatServiceV2) a apchat.totp (TotpVault).

@component apchat-python-tests
@purpose Overuje na zivych sdilenych knihovnach libapchat_v2 a libapchat_totp context managery ChatServiceV2 a TotpVault: E2EE zpravy, kontakty, QR pozvanky se shodnym 64-hex safety code, zapisniky, prilohy s EXIF stripem a zakazem SVG, Argon2id zalohu .apbackup, PIN + backoff TOTP trezoru, RFC 6238 kody, .aptotp a Multi-QR.
@depends apchat-python
"""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from apchat.totp import TotpBackoffError, TotpError, TotpLockedError, TotpVault
from apchat.v2 import ApchatV2Error, ChatServiceV2


def _make_jpeg_with_exif() -> bytes:
    exif_payload = b"Exif\x00\x00GPS_SECRET_50.0755_14.4378"
    app1_len = 2 + len(exif_payload)
    return (
        b"\xff\xd8"
        + b"\xff\xe1"
        + app1_len.to_bytes(2, "big")
        + exif_payload
        + b"\xff\xe0\x00\x07JFIF\x00"
        + b"\xff\xda\x00\x04\x01\x02\x11\x22\x33\x44\xff\xd9"
    )


class ChatServiceV2PythonTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="apchat-py-v2-", ignore_cleanup_errors=True)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_messages_contacts_invites_scratchpad_attachments_and_apbackup(self) -> None:
        key_a = ChatServiceV2.generate_master_key()
        key_b = ChatServiceV2.generate_master_key()
        self.assertEqual(len(key_a), 32)

        store_a = self.root / "alice_store"
        store_b = self.root / "bob_store"
        backup_path = self.root / "alice.apbackup"
        passphrase = "silna-heslova-fraze-pro-test-zalohy"

        with ChatServiceV2(store_dir=store_a, master_key=key_a, primary_relay="relay.example.test:443") as alice, \
             ChatServiceV2(store_dir=store_b, master_key=key_b, primary_relay="relay.example.test:443") as bob:

            # 1. Vlastni konverzace Poznamky + E2EE zpravy.
            alice_conv = alice.self_conversation_id
            sent = alice.send_text(alice_conv, "Ahoj z Python SDK v2!")
            self.assertEqual(sent["seq"], 1)
            self.assertEqual(sent["text"], "Ahoj z Python SDK v2!")

            hist = alice.history(alice_conv, limit=20)
            self.assertEqual(len(hist["messages"]), 1)
            self.assertEqual(hist["messages"][0]["text"], "Ahoj z Python SDK v2!")
            self.assertEqual(len(alice.conversations()), 1)
            alice.mark_read(alice_conv)

            # 2. QR pozvanka Alice <-> Bob: shodny 64-hex safety code na obou stranach + automaticke ulozeni kontaktu!
            inv = alice.create_invite("Alice")
            self.assertTrue(inv["code"])
            verified = bob.verify_invite(inv["code"], inv["box_a_hex"])
            self.assertTrue(verified["valid"])
            self.assertEqual(verified["name"], "Alice")
            self.assertEqual(len(verified["safety_code_hex"]), 64)

            accepted = bob.accept_invite(inv["code"], inv["box_a_hex"], "Bob")
            self.assertEqual(len(bob.contacts()), 1)
            self.assertEqual(bob.contacts()[0]["display_name"], "Alice")

            completed_a = alice.complete_invite(inv["handle"], accepted["box_b_hex"])
            self.assertEqual(completed_a["safety_code_hex"], accepted["safety_code_hex"])
            self.assertEqual(completed_a["safety_code_formatted"], accepted["safety_code_formatted"])
            self.assertEqual(len(alice.contacts()), 1)
            self.assertEqual(alice.contacts()[0]["display_name"], "Bob")

            # 3. Sdilene zapisniky (scratchpads) a pripominky (reminders).
            pad_id = "01" * 16
            alice.commit_scratchpad(alice_conv, pad_id, "Nakupni seznam", "Chleb a maslo ")
            pads = alice.scratchpads(alice_conv)
            self.assertEqual(len(pads), 1)
            self.assertEqual(pads[0]["title"], "Nakupni seznam")

            rem = alice.offer_reminder(alice_conv, 1800000000000, "Zavolat kolegovi", now_ms=1700000000000)
            self.assertEqual(rem["state"], "pending")
            self.assertEqual(len(alice.reminders(alice_conv)["reminders"]), 1)

            # 4. Prilohy: EXIF/GPS strip na JPEG a striktni odmitnuti SVG/HTML MIME!
            raw_jpeg = _make_jpeg_with_exif()
            self.assertIn(b"GPS_SECRET", raw_jpeg)
            att = alice.import_attachment(
                alice_conv,
                raw_jpeg,
                mime_hint="IMAGE/JPEG",
                filename="../../tajne/foto.jpg",
                caption="Ocistena fotka",
            )
            self.assertEqual(att["blob"]["filename"], "foto.jpg")
            self.assertEqual(att["blob"]["mime"], "image/jpeg")
            decrypted_jpeg = alice.read_blob(att["blob"]["blob_id"])
            self.assertNotIn(b"GPS_SECRET", decrypted_jpeg)
            self.assertTrue(decrypted_jpeg.startswith(b"\xff\xd8"))

            with self.assertRaises(ApchatV2Error):
                alice.import_attachment(alice_conv, b"<svg></svg>", mime_hint="IMAGE/SVG+XML", filename="bad.svg")

            # 5. Export Argon2id zalohy .apbackup (16 MiB pro rychly test).
            exp = alice.export_backup(
                backup_path,
                passphrase,
                include_blobs=True,
                kdf_mem_kib=16384,
                kdf_iterations=1,
                kdf_parallelism=1,
            )
            self.assertTrue(exp["exported"])
            self.assertTrue(backup_path.is_file())

        # 6. Obnova .apbackup na novem ulozisti pod novym master_key.
        restored_dir = self.root / "restored_store"
        new_key = ChatServiceV2.generate_master_key()
        with ChatServiceV2(store_dir=restored_dir, master_key=new_key) as restored:
            # Spatne heslo selze a nezanecha poskozenou DB.
            with self.assertRaises(ApchatV2Error):
                restored.import_backup(backup_path, "spatne-heslo-123456")

            imp = restored.import_backup(backup_path, passphrase)
            self.assertTrue(imp["imported"])
            self.assertEqual(imp["blobs_imported"], 1)
            restored_hist = restored.history(alice_conv, limit=20)
            self.assertGreaterEqual(len(restored_hist["messages"]), 2)
            self.assertEqual(restored.contacts()[0]["display_name"], "Bob")

    def test_profile_restart_persists_device_identity(self) -> None:
        key = ChatServiceV2.generate_master_key()
        store_dir = self.root / "persisted_store"
        prof_dir = self.root / "persisted_profile"

        with ChatServiceV2(
            store_dir=store_dir,
            master_key=key,
            profile_dir=prof_dir,
            primary_relay="relay.example.test:443",
        ) as first:
            gw1 = first.gateway_status()
            self.assertTrue(gw1["has_transport"])
            self.assertEqual(gw1["relay"], "relay.example.test:443")
            dev_id_1 = gw1["self_device_id"]
            self.assertEqual(len(dev_id_1), 64)
            self.assertIsInstance(first.devices(), list)

        with ChatServiceV2(
            store_dir=store_dir,
            master_key=key,
            profile_dir=prof_dir,
            primary_relay="relay.example.test:443",
        ) as second:
            gw2 = second.gateway_status()
            self.assertEqual(gw2["self_device_id"], dev_id_1)


class TotpVaultPythonTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="apchat-py-totp-", ignore_cleanup_errors=True)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_pin_lifecycle_rfc6238_aptotp_and_multi_qr(self) -> None:
        vault_a_path = self.root / "vault_a.totp"
        vault_b_path = self.root / "vault_b.totp"
        vault_c_path = self.root / "vault_c.totp"

        # RFC 6238 SHA1 testovaci tajemstvi ("12345678901234567890" = GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ).
        rfc_uri = (
            "otpauth://totp/ExampleTest:alice@example.test"
            "?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=ExampleTest&algorithm=SHA1&digits=8&period=30"
        )
        six_digit_uri = (
            "otpauth://totp/RelayTest:bob@example.test"
            "?secret=JBSWY3DPEHPK3PXP&issuer=RelayTest"
        )

        with TotpVault(vault_a_path) as vault:
            self.assertFalse(vault.exists())
            self.assertFalse(vault.is_unlocked())

            # Operace nad zamcenym trezorem vyhodi TotpLockedError / TotpError.
            with self.assertRaises(TotpError):
                vault.list_codes()

            vault.create_pin("123456")
            self.assertTrue(vault.exists())
            self.assertTrue(vault.is_unlocked())

            meta1 = vault.add_uri(rfc_uri)
            self.assertEqual(meta1["issuer"], "ExampleTest")
            self.assertNotIn("secret", meta1)

            meta2 = vault.add_uri(six_digit_uri)
            self.assertEqual(meta2["account"], "bob@example.test")

            # RFC 6238 vektor pro T = 59 s -> 94287082.
            at_59 = {item["issuer"]: item["code"] for item in vault.list_codes(now_sec=59)}
            self.assertEqual(at_59["ExampleTest"], "94287082")

            # Zive overeni 6mistneho kodu v aktualnim casovem okne.
            live_6 = [item for item in vault.list_codes() if item["id"] == meta2["id"]][0]["code"]
            self.assertEqual(len(live_6), 6)
            self.assertTrue(vault.verify_code(live_6, entry_id=meta2["id"]))
            self.assertFalse(vault.verify_code("000000" if live_6 != "000000" else "999999", entry_id=meta2["id"]))

            # Export .aptotp a Multi-QR.
            phrase = TotpVault.generate_passphrase()
            self.assertGreaterEqual(len(phrase), 24)
            aptotp_blob = vault.export_aptotp(phrase)
            # 50 B AAD hlavicka + 4096*k zarovnany plaintext + 16 B AES-256-GCM tag
            self.assertGreaterEqual(len(aptotp_blob), 4096 + 66)
            self.assertEqual((len(aptotp_blob) - 66) % 4096, 0)

            qr_bundle = vault.export_multi_qr("654321")
            self.assertGreaterEqual(len(qr_bundle["frames"]), 1)
            self.assertEqual(len(qr_bundle["qr_key_hex"]), 64)

            # Uzamceni a odemknuti + kontrola backoffu po chybnem PINu.
            vault.lock()
            self.assertFalse(vault.is_unlocked())
            with self.assertRaises(TotpError):
                vault.unlock("999999", now_ms=1_000_000)
            with self.assertRaises(TotpBackoffError):
                vault.unlock("123456", now_ms=1_000_100)
            vault.unlock("123456", now_ms=1_010_000)
            self.assertTrue(vault.is_unlocked())

        # Import .aptotp do druheho trezoru.
        with TotpVault(vault_b_path) as vb:
            vb.create_pin("654321")
            stats = vb.import_aptotp(aptotp_blob, phrase)
            self.assertEqual(stats["added"], 2)
            self.assertEqual(len(vb.list_codes(now_sec=59)), 2)

        # Import Multi-QR do tretiho trezoru + reset().
        with TotpVault(vault_c_path) as vc:
            vc.create_pin("777888")
            qr_stats = vc.import_multi_qr(qr_bundle["frames"], qr_bundle["qr_key_hex"], "654321")
            self.assertEqual(qr_stats["added"], 2)
            vc.reset()
            self.assertFalse(vc.exists())
            self.assertFalse(vc.is_unlocked())


if __name__ == "__main__":
    unittest.main()
