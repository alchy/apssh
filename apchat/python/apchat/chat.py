"""Chat apchat: sluzba nad ap.Device, historie, pritomnost a hacky.

@component apchat-python
@purpose Trida ChatService (relace "chat", konverzace podle uctu, historie, pritomnost, udalosti a hacky v Pythonu), run_chat a pomocne funkce ramcu nad funkcemi apchat_* C API.
@depends -

Zadna logika protokolu: kazda metoda je jedno volani C API. Udalosti cte jediny ctenar: bud hacky
(start_hooks), nebo wait_events / events_async. Text zprav se nikdy nespousti jako prikaz.
"""
from __future__ import annotations

import asyncio
import threading
import traceback

from ithaca.ap._native import call_bytes, call_json, check, data, json_argument, text
from ithaca.ap.core import _Handle
from ithaca.ap.errors import ApError

from ._native import ffi, lib

CHAT_APPLICATION = "chat"
CHAT_REALM = "apchat"   # realm, ve kterem se zarizeni apchat registruje (vlastni ucty, oddelene od apssh)
EVENT_NAMES = ("message_added", "message_delivered", "presence_changed", "typing_changed",
               "peer_link_changed", "conversation_changed", "storage_failed", "events_dropped",
               "contact_changed", "pairing_changed", "pairing_message", "replacement_changed")


def _fp(value) -> str:
    """Otisk uzivatelskeho klice jako 64 hex malymi: bytes (z vystupu knihovny) i str."""
    return value.hex() if isinstance(value, (bytes, bytearray)) else value


class ChatService(_Handle):
    """Chat tohoto zarizeni. free() ji zavre; Device.free() ji zavre take (dalsi volani pak vyhodi ApError)."""

    _free = staticmethod(lib.apchat_free)

    def __init__(self, device, **options):
        out = ffi.new("apchat_service**")
        check(lib.apchat_open(device.pointer, *json_argument(options), out))
        super().__init__(out[0])
        self._device = device
        self._hooks: dict[str, list] = {}
        self._hooks_lock = threading.Lock()
        self._hook_thread = None
        self._hook_stop = threading.Event()
        self.on_error = None            # f(event, exception); jinak traceback na stderr

    def free(self) -> None:
        if self._hook_thread is threading.current_thread():
            raise RuntimeError("call free() outside a chat hook")
        self.stop_hooks()
        super().free()

    def start(self) -> None:
        check(lib.apchat_start(self.pointer))

    def close(self) -> None:
        check(lib.apchat_close(self.pointer))

    def settings(self):
        return call_json(lib.apchat_settings, self.pointer)

    def set_enabled(self, enabled: bool) -> None:
        check(lib.apchat_set_enabled(self.pointer, 1 if enabled else 0))

    def set_visibility(self, visibility: str) -> None:
        check(lib.apchat_set_visibility(self.pointer, text(visibility)))

    def set_presence(self, state: str, note: str = "") -> None:
        check(lib.apchat_set_presence(self.pointer, text(state), text(note)))

    def accept(self, session_id: bytes) -> None:
        check(lib.apchat_accept(self.pointer, *data(session_id)))

    def wake(self) -> None:
        check(lib.apchat_wake(self.pointer))

    def handle_device_event(self, event) -> bool:
        """True = udalost patrila chatu (spotrebovana)."""
        handled = ffi.new("int32_t*")
        check(lib.apchat_handle_device_event(self.pointer, *json_argument(event), handled))
        return bool(handled[0])

    def conversations(self) -> list:
        return call_json(lib.apchat_conversations, self.pointer)

    def history(self, conversation_id: bytes, limit: int = 50, before=None) -> list:
        """before: zprava (Record) nebo slovnik se sent_at_ms, origin_device_id, stream, seq."""
        query = {"limit": limit}
        if before is not None:
            query["before"] = {key: before[key] for key in ("sent_at_ms", "origin_device_id", "stream", "seq")}
        return call_json(lib.apchat_history, self.pointer, *data(conversation_id), *json_argument(query))

    def send(self, conversation_id: bytes, message: str):
        return call_json(lib.apchat_send, self.pointer, *data(conversation_id), text(message))

    def mark_read(self, conversation_id: bytes) -> None:
        check(lib.apchat_mark_read(self.pointer, *data(conversation_id)))

    def delete_conversation(self, conversation_id: bytes) -> None:
        """Smaze mistni kopii konverzace (uvolni misto); zpravy autoru z aktualniho seznamu se znovu stahnou."""
        check(lib.apchat_delete_conversation(self.pointer, *data(conversation_id)))

    def set_typing(self, conversation_id: bytes, active: bool) -> None:
        check(lib.apchat_set_typing(self.pointer, *data(conversation_id), 1 if active else 0))

    # ---- Kontakty (docs/contacts.md) ----

    def invitation(self) -> dict:
        """Dialog strany A: phase, code_text, expires_in, suggested_name, security_code, can_approve, message ..."""
        return call_json(lib.apchat_invitation, self.pointer)

    def create_invitation(self) -> None:
        check(lib.apchat_invitation_create(self.pointer))

    def close_invitation(self) -> None:
        check(lib.apchat_invitation_close(self.pointer))

    def approve_invitation(self, alias: str, codes_match: bool, confirm_key_change: bool = False) -> None:
        """Schvaleni: alias povinny a codes_match musi byt True (jinak ApError INVALID_ARGUMENT)."""
        check(lib.apchat_invitation_approve(self.pointer, text(alias), 1 if codes_match else 0, 1 if confirm_key_change else 0))

    def reject_invitation(self) -> None:
        check(lib.apchat_invitation_reject(self.pointer))

    def invitee(self) -> dict:
        """Dialog strany B: phase, suggested_name, security_code, expires_in, message ..."""
        return call_json(lib.apchat_invitee, self.pointer)

    def enter_invite_code(self, code: str) -> None:
        check(lib.apchat_invite_enter(self.pointer, text(code)))

    def confirm_invite(self, alias: str, confirm_key_change: bool = False) -> None:
        check(lib.apchat_invite_confirm(self.pointer, text(alias), 1 if confirm_key_change else 0))

    def cancel_invite(self) -> None:
        check(lib.apchat_invite_cancel(self.pointer))

    def contacts(self) -> list:
        return call_json(lib.apchat_contacts, self.pointer)

    def remove_contact(self, user_fp) -> None:
        check(lib.apchat_contact_remove(self.pointer, text(_fp(user_fp))))

    def block_contact(self, user_fp) -> None:
        check(lib.apchat_contact_block(self.pointer, text(_fp(user_fp))))

    def unblock_contact(self, user_fp) -> None:
        check(lib.apchat_contact_unblock(self.pointer, text(_fp(user_fp))))

    def set_contact_alias(self, user_fp, alias: str) -> None:
        check(lib.apchat_contact_set_alias(self.pointer, text(_fp(user_fp)), text(alias)))

    def resend_undelivered(self, user_fp) -> None:
        """Odesle zpravy drzene po odebrani kontaktu (samy se neposilaji)."""
        check(lib.apchat_contact_resend(self.pointer, text(_fp(user_fp))))

    def wipe_notes(self) -> None:
        check(lib.apchat_wipe_notes(self.pointer))

    def replacement(self) -> dict:
        return call_json(lib.apchat_replacement, self.pointer)

    def finish_replacement(self, original_device_id: bytes | None = None) -> None:
        if original_device_id is None:
            check(lib.apchat_replacement_finish(self.pointer, ffi.NULL, 0))
        else:
            check(lib.apchat_replacement_finish(self.pointer, *data(original_device_id)))

    def peers(self) -> list:
        return call_json(lib.apchat_peers, self.pointer)

    def wait_events(self, timeout_ms: int = 0) -> list:
        """Po close() vyda zbytek fronty, pak ApError (IO)."""
        thread = self._hook_thread
        if thread is not None and thread is not threading.current_thread():
            raise RuntimeError("chat hooks are running: events go to the hooks")
        return call_json(lib.apchat_wait_events, self.pointer, timeout_ms)

    async def events_async(self, timeout_ms: int = 1000):
        """async for event in chat.events_async(): ...  Skonci po close()."""
        while True:
            try:
                events = await asyncio.to_thread(self.wait_events, timeout_ms)
            except ApError:
                return
            for event in events:
                yield event

    def on(self, name: str, callback):
        """callback(event) pro udalost `name` (EVENT_NAMES) nebo "*". Vraci funkci pro odregistrovani."""
        if name != "*" and name not in EVENT_NAMES:
            raise ValueError("unknown chat event: " + name)
        with self._hooks_lock:
            self._hooks.setdefault(name, []).append(callback)

        def remove():
            with self._hooks_lock:
                if callback in self._hooks.get(name, []):
                    self._hooks[name].remove(callback)
        return remove

    def start_hooks(self) -> None:
        if self._hook_thread is not None:
            return
        self._hook_stop.clear()
        self._hook_thread = threading.Thread(target=self._dispatch, name="apchat-hooks", daemon=True)
        self._hook_thread.start()

    def stop_hooks(self) -> None:
        thread = self._hook_thread
        if thread is None:
            return
        self._hook_stop.set()
        if thread is not threading.current_thread():
            thread.join()
            self._hook_thread = None

    def _dispatch(self) -> None:
        try:
            while not self._hook_stop.is_set():
                try:
                    events = call_json(lib.apchat_wait_events, self.pointer, 200)
                except (ApError, ValueError):     # sluzba zavrena nebo uvolnena
                    return
                for event in events:
                    with self._hooks_lock:
                        callbacks = list(self._hooks.get(event.event, ())) + list(self._hooks.get("*", ()))
                    for callback in callbacks:
                        try:
                            callback(event)
                        except Exception as error:
                            if self.on_error is not None:
                                self.on_error(event, error)
                            else:
                                traceback.print_exception(error)
        finally:
            if self._hook_stop.is_set() and self._hook_thread is threading.current_thread():
                self._hook_thread = None


def run_chat(device, chat: ChatService, stop: threading.Event, on_device_event=None, timeout_ms: int = 200) -> None:
    """Smycka udalosti zarizeni pro skripty: chat dostane sve udalosti, ostatni on_device_event.
    Zarizeni smi mit jedineho ctenare udalosti."""
    while not stop.is_set():
        for event in device.wait_events(timeout_ms):
            if not chat.handle_device_event(event) and on_device_event is not None:
                on_device_event(event)


def conversation_id_self(user_id: str) -> bytes:
    """Id Poznamek uctu user_id."""
    return call_bytes(lib.apchat_conversation_id, text("self"), text(user_id), ffi.NULL)


def conversation_id_contact(user_fp, other_user_fp) -> bytes:
    """Id konverzace dvou uctu podle otisku jejich uzivatelskych klicu (64 hex malymi; poradi nehraje roli)."""
    return call_bytes(lib.apchat_conversation_id, text("contact"), text(_fp(user_fp)), text(_fp(other_user_fp)))


def message_catalog() -> list:
    """Hlasky z tabulky 3.4 (docs/contacts.md): [{"code", "en", "cs"}]."""
    return call_json(lib.apchat_message_catalog)


def encode_frame(frame: dict) -> bytes:
    return call_bytes(lib.apchat_frame_encode, *json_argument(frame))


def decode_frame(body: bytes):
    return call_json(lib.apchat_frame_decode, *data(body))
