"""Testy oddelenych realmu aplikaci: vlastni ucty, zadne prohlizeni ani spojeni mezi realmy.

@component relay_tests
@purpose Realm `apssh` a realm `apchat` se stejnym e-mailem jsou dva oddelene ucty; chat mezi zarizenimi realmu `apchat` jde bez vyjimek, role `client` se ridi seznamem realmu.
@depends relay
"""
from __future__ import annotations

import pytest
from ithaca import ap

import ithaca.ap.errors
from fake_device import Identity

from ap_relay.config import Secrets, build_config

from conftest import EMAIL, _relay_environment

RAW = {
    "public_host": "relay.example.org",
    "admin.realm": "apssh",
    "realm.apssh.slots_total": 16,
    "realm.apchat.slots_total": 16,
    "realm.apchat.client_role_applications": ["chat"],
}


async def _pair(relay, realm: str, application_role: str = "client"):
    """Ucet v realmu s PC (both) a druhym zarizenim s danou roli; vrat (pc, druhe, user_id)."""
    pc, user_id, secret = await relay.register(Identity("pc-" + realm, "PC"), realm=realm)
    await pc.pump()
    pc.inbox.clear()
    other = await relay.add_device(Identity("other-" + realm, "Other", role=application_role), secret, pc, realm=realm)
    other.inbox.clear()
    pc.inbox.clear()
    return pc, other, user_id


async def test_same_email_gives_two_separate_accounts():
    async for relay in _relay_environment(RAW):
        ssh_pc, ssh_other, ssh_user = await _pair(relay, "apssh")
        chat_pc, chat_other, chat_user = await _pair(relay, "apchat")
        assert ssh_user != chat_user                           # dva ucty, ne jeden
        # seznam zarizeni kazdeho uctu obsahuje jen jeho vlastni zarizeni
        ssh_ids = {ssh_pc.identity.device_id, ssh_other.identity.device_id}
        chat_ids = {chat_pc.identity.device_id, chat_other.identity.device_id}
        assert not ssh_ids & chat_ids
        assert await relay.ctx.store.get_device(ssh_pc.identity.device_id) is not None


async def test_device_of_other_realm_cannot_be_targeted():
    async for relay in _relay_environment(RAW):
        ssh_pc, _ssh_other, _u = await _pair(relay, "apssh", application_role="both")
        chat_pc, chat_other, _v = await _pair(relay, "apchat")
        # zarizeni uctu apssh cizi zarizeni v seznamu nema: odmitne uz zarizeni (knihovna), nic neodejde k relay
        for target in (chat_pc, chat_other):
            for application in ("apssh", "chat"):
                with pytest.raises(ap.errors.InvalidArgumentError):
                    await ssh_pc.do("connect", target.identity.device_id, application)
        with pytest.raises(ap.errors.InvalidArgumentError):
            await chat_pc.do("connect", ssh_pc.identity.device_id, "apssh")
        # relay: zadna relace nevznikla a zarizeni jsou v ruznych uctech
        assert "session_open" not in " ".join(relay.events())
        records = [await relay.ctx.store.get_device(device.identity.device_id) for device in (ssh_pc, chat_pc)]
        assert records[0]["realm"] != records[1]["realm"] and records[0]["user_id"] != records[1]["user_id"]
        for device in (chat_pc, chat_other, ssh_pc):
            await device.pump()
            assert not [e for e in device.inbox if e.get("type") == "incoming_session"]


async def test_chat_between_apchat_devices_and_client_role_per_realm():
    async for relay in _relay_environment(RAW):
        chat_pc, chat_other, _u = await _pair(relay, "apchat")        # druhe zarizeni ma roli client
        await chat_pc.do("connect", chat_other.identity.device_id, "chat")
        assert (await chat_pc.wait("connect_accepted"))["session_id"]
        # jina aplikace na roli client v realmu apchat nejde
        await chat_pc.do("connect", chat_other.identity.device_id, "apssh")
        assert (await chat_pc.wait("operation_failed"))["error_code"] == "not_allowed"
        # realm apssh nema seznam: role client neprijima nic, ani chat
        ssh_pc, ssh_other, _v = await _pair(relay, "apssh")
        await ssh_pc.do("connect", ssh_other.identity.device_id, "chat")
        assert (await ssh_pc.wait("operation_failed"))["error_code"] == "not_allowed"
        await ssh_pc.do("connect", ssh_other.identity.device_id, "apssh")
        assert (await ssh_pc.wait("operation_failed"))["error_code"] == "not_allowed"


def test_realm_list_overrides_global_and_validates():
    base = {"public_host": "relay.example.org", "admin.realm": "a", "realm.a.slots_total": 1, "realm.b.slots_total": 1}
    config = build_config({**base, "connect.client_role_applications": ["x"],
                           "realm.a.client_role_applications": ["chat"]}, Secrets())
    assert config.client_role_applications_for("a") == {"chat", "direct"}
    assert config.client_role_applications_for("b") == {"x", "direct"}      # bez vlastniho seznamu plati globalni
    assert config.client_role_applications_for("none") == {"x", "direct"}
    empty = build_config({**base, "connect.client_role_applications": ["x"],
                          "realm.a.client_role_applications": []}, Secrets())
    assert empty.client_role_applications_for("a") == frozenset()           # prazdny seznam = nic
    import pytest
    from ap_relay.config import ConfigError
    for wrong in (["direct"], ["Bad"], "chat"):
        with pytest.raises(ConfigError):
            build_config({**base, "realm.a.client_role_applications": wrong}, Secrets())
