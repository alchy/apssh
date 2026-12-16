// @component apchat
// @purpose   Deterministicky log aplikace apchat (kanal "apchat"): pet udalosti relaci a uloziste v pevnem tvaru JSON, nikdy text zprav, poznamka ani id konverzace.
// @depends   log
// @thread    any
//
// Radek = {"event": jmeno, pole v pevnem poradi}. Jmena a pole: docs/api.md, kap. Log. Knihovna ma
// vlastni katalog udalosti protokolu (kanaly ap.*); udalosti chatu patri aplikaci.
#pragma once

#include <ithaca/log/log.h>

#include <nlohmann/json.hpp>

#include <cstdint>
#include <initializer_list>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace apchat {

inline constexpr const char* kLogChannel = "apchat";

enum class LogEvent : uint8_t { SessionOpened, SessionClosed, SessionRefused, FrameRefused, StoreFailed, PeerNotChat, Pairing, ContactState, ContactRefused, Replacement };

// "chat_session_opened", ...; uroven: INFO, INFO, INFO, WARNING, ERROR, INFO ("chat_peer_not_chat"), INFO ("chat_pairing": role, step, reason),
// INFO ("chat_contact_state": from, to), WARNING ("chat_contact_refused": reason), INFO ("chat_replacement": step).
// Zadny uchyt, kod, otisk, alias ani text zpravy (docs/contacts.md kap. 12).
const char* logEventName(LogEvent event) noexcept;

using LogField = std::pair<std::string_view, nlohmann::ordered_json>;

// Bajty jako hex malymi pismeny (id zarizeni).
std::string logHex(std::span<const uint8_t> bytes);

// Zapise udalost; logger nullptr = nic. Vyjimky nepousti.
void writeLog(ithaca::log::Logger* logger, LogEvent event, std::initializer_list<LogField> fields) noexcept;

}  // namespace apchat
