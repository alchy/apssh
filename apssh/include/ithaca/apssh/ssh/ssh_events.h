// @component apssh_ssh
// @purpose   Katalog udalosti logu aplikace apssh (SSH, prihlaseni, povoleni, kanaly) nad koderem knihovny (events::EventSpec).
// @depends   core, log, ap_events
// @thread    any
//
// Udalosti SSH a vzdaleneho pristupu patri aplikaci, ne protokolu ap: knihovna je nezna. Zapisuji
// se stejnymi pravidly jako katalog protokolu (kompaktni JSON {"event":...}, typy poli, vycty)
// na kanal "apssh.session". Popis: docs/apssh_ssh.md (Log).
#pragma once

#include <ithaca/ap/events/event.h>
#include <ithaca/core/result.h>
#include <ithaca/log/log.h>

#include <cstdint>
#include <initializer_list>

namespace ithaca::apssh::ssh {

// Udalost katalogu aplikace.
enum class EventId : uint8_t {
    SshStarted,                   // session_id, role (client | server)
    SshAuthenticationRequested,   // session_id, peer_device_id, request (none | keyboard_interactive)
    SshAuthenticated,             // session_id, peer_device_id, method (password | grant)
    SshAuthenticationFailed,      // session_id, peer_device_id, reason, attempts_left
    AccessGranted,                // peer_device_id
    AccessEnded,                  // peer_device_id, reason (caller_request | local_revoke | account_revoked)
    AccessBlocked,                // peer_device_id, blocked_until (sekundy od epochy)
    ChannelOpened,                // session_id, channel, channel_type
    ExecStarted,                  // session_id, channel
    ExecFinished,                 // session_id, channel, exit_status
    ChannelClosed,                // session_id, channel
};

// Kanal loggeru vsech udalosti katalogu aplikace.
inline constexpr const char* kEventChannel = "apssh.session";

// Popis udalosti (staticka tabulka). Vlakno: libovolne, RT-SAFE.
const ap::events::EventSpec& eventSpec(EventId id) noexcept;

// Zapise udalost do loggeru (cesta bez orezu). Chyby jako ap::events::writeEvent (InvalidArgument).
Status writeEvent(log::Logger& logger, EventId id, std::initializer_list<ap::events::Field> fields);

}  // namespace ithaca::apssh::ssh
