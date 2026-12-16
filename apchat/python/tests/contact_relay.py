"""Maly relay testu apchat s uvodem do kontaktu (pozvanky, hrany mezi ucty) a nahradou zarizeni.

@component apchat-python-tests
@purpose Rozsireni testovaciho relay knihovny (DeviceRelay) o prikazy invite_create / cancel / fetch / accept / reject / done / status, contact_remove a contact_list podle relay/ap_relay/contacts.py a o pole replacement_expires_in ve stavu zarizeni; vse v pameti.
@depends ap-python, ap-python-tests
"""
from __future__ import annotations

import os

import ithaca.ap.server as server
from ithaca.ap.errors import InvalidArgumentError
from device_relay import DeviceRelay, now_ms   # vlozi do cesty tls_test_server
import tls_test_server  # noqa: E402


class ContactRelay(DeviceRelay):
    def __init__(self):
        super().__init__()
        self.invites = {}           # handle -> {...}
        self.live = {}              # user_id -> handle (jedine zive QR na ucet)
        self.invite_seconds = 300
        self.approval_seconds = 300
        self.replacements = {}      # device_id -> sekundy (replacement_expires_in ve stavu zarizeni)
        self.contact_commands = []  # jmena prikazu o kontaktech v poradi (pro testy)

    def _tell_status(self, account: dict) -> None:
        devices = [{"device_id": device_id, "online": device_id in self.online, "device_info": self.seen[device_id],
                    "recent_addresses": [{"address": "127.0.0.1", "seen_at": now_ms() // 1000}],
                    **({"replacement_expires_in": self.replacements[device_id]} if device_id in self.replacements else {})}
                   for device_id in account["devices"] if device_id in self.seen]
        for member in self._members(account["user_id"]):
            member.notify({"type": "devices_status", "devices": devices})

    def _remaining(self, record: dict, key: str, window: int) -> int:
        return max(0, int(record[key] + window - now_ms() / 1000))

    def _handle(self, connection, command) -> None:
        name = command.command
        if not (name.startswith("invite_") or name.startswith("contact_")):
            try:
                return super()._handle(connection, command)
            except InvalidArgumentError as error:   # zarizeni se mezitim odpojilo (v testech nahrady zamerne): neni chyba relay
                if "connection is closed" not in str(error):
                    raise
                return None
        self.contact_commands.append(name)
        automaton = connection.automaton
        user_id = command.user_id
        now = now_ms() / 1000

        def done(status="ok", **fields):
            automaton.complete(command.id, server.result(status, **fields), now_ms())

        if name == "contact_list":
            contacts = [{"user_id": next(iter(edge - {user_id})), "since": 1700000000} for edge in self.edges if user_id in edge]
            return done(contacts=contacts)
        if name == "contact_remove":
            other = command.contact_user_id
            self.edges.discard(frozenset((user_id, other)))
            return done()
        handle = bytes(command.handle)
        record = self.invites.get(handle)
        if name == "invite_create":
            if record is not None:
                return done("invite_invalid")
            old = self.live.pop(user_id, None)
            if old is not None and old in self.invites and self.invites[old]["state"] == "live":
                old_record = self.invites[old]
                old_record["state"] = "cancelled"
                old_record["connection"].notify({"type": "invite_cancelled", "handle": old})
            self.invites[handle] = {"user_id": user_id, "box_a": bytes(command.box), "state": "live", "created": now,
                                    "connection": connection}
            self.live[user_id] = handle
            return done(expires_in=self.invite_seconds)
        if name == "invite_cancel":
            if record is not None and record["user_id"] == user_id and record["state"] == "live":
                record["state"] = "cancelled"
            return done()
        if name == "invite_fetch":
            if record is None or record["state"] != "live" or record["user_id"] == user_id or \
                    now > record["created"] + self.invite_seconds:
                return done("invite_invalid")
            return done(box=record["box_a"])
        if name == "invite_accept":
            if record is None or record["state"] != "live" or record["user_id"] == user_id or \
                    now > record["created"] + self.invite_seconds:
                return done("invite_invalid")
            owner = record["connection"]
            if not owner.online:
                return done("peer_offline")
            record.update(state="accepted", accepted=now, requester=user_id, requester_connection=connection)
            if self.live.get(record["user_id"]) == handle:
                del self.live[record["user_id"]]
            owner.notify({"type": "invite_request", "handle": handle, "box": bytes(command.box), "expires_in": self.approval_seconds})
            return done(expires_in=self.approval_seconds)
        if name in ("invite_done", "invite_reject"):
            if record is None or record["user_id"] != user_id or record["state"] != "accepted":
                return done("invite_invalid")
            requester = record["requester_connection"]
            if now > record["accepted"] + self.approval_seconds:
                record["state"] = "expired"
                requester.notify({"type": "invite_result", "handle": handle, "outcome": "expired"})
                return done("invite_expired")
            if name == "invite_done":
                record["state"] = "done"
                self.edges.add(frozenset((user_id, record["requester"])))
                outcome = "done"
            else:
                record["state"] = "rejected"
                outcome = "rejected"
            requester.notify({"type": "invite_result", "handle": handle, "outcome": outcome})
            return done()
        if name == "invite_status":
            if record is None or record.get("requester") != user_id:
                return done("invite_invalid")
            if record["state"] == "accepted":
                if now > record["accepted"] + self.approval_seconds:
                    return done(invite_state="expired")
                return done(invite_state="waiting", expires_in=self._remaining(record, "accepted", self.approval_seconds))
            return done(invite_state=record["state"])
        raise AssertionError("unexpected command " + name)


def start() -> tuple:
    relay = ContactRelay()
    ports = tls_test_server.start_in_thread(relay)
    return relay, "127.0.0.1:%d" % ports["good"]
