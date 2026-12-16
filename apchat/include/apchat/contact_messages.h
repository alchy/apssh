// @component apchat
// @purpose   Katalog hlasek parovani kontaktu a zamceni vymeny zarizeni: kod, anglicky text (primarni) a ceska verze; presne podle tabulky docs/contacts.md kap. 3.4.
// @depends   -
// @thread    any
//
// Hlasky bez jmen, kodu a textu od protejsku (ty se do hlasek nikdy nevkladaji). Text pro uzivatele dava aplikace z kodu; cesky
// text je prekladem stejneho kodu (jako ostatni cesky text apchat: util::i18n v programu, TEXTS v okne).
#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

namespace apchat {

enum class Msg : uint8_t {
    CodeTypo,           // B: kontrolni soucet kodu nesedi (mistni chyba)
    InviteInvalid,      // B: neplatna / prosla / zrusena / pouzita / podvrzena pozvanka (jedina hlaska, nic dalsiho se neprozradi)
    PeerOffline,        // B: druhe zarizeni neni dostupne, QR dal plati
    InviteRejected,     // B: A pozvanku odmitl
    FiveMinutes,        // A i B: schvaleni po lhute (5 minut)
    ApprovalExpired,    // A: lhuta na schvaleni uplynula, zadost zanikla
    Corrupted,          // A: box_b nejde rozsifrovat / seznam nesedi
    BlockedRequester,   // A: zadost od zablokovaneho clovek (zahozena bez odpovedi)
    BlockedLocal,       // B: nacetl QR zablokovaneho cloveka
    AlreadyContact,
    OwnAccount,
    DeviceOverlap,
    ForeignRealm,
    KeyChanged,         // klic uz pripnuteho kontaktu je jiny: obnova jen novym parovanim a vyslovnym potvrzenim
    ContactLimit,
    Throttled,
    NotAvailable,       // relay (realm) kontakty nenabizi
    QrExpired,
    QrReplaced,
    ContactAdded,
    ReplacementLocked,  // vymena zarizeni na limitu neni dokoncena: kontakty zamcene
    NoAccount,
    Busy,               // uz bezi jine parovani
};

enum class Language : uint8_t { En, Cs };
std::optional<Language> parseLanguage(std::string_view name) noexcept;   // "en" | "cs"

// "code_typo", "invite_invalid", ... Vlakno: libovolne, RT-SAFE.
const char*      messageCode(Msg message) noexcept;
std::string_view messageText(Msg message, Language language) noexcept;

// Pro tabulku cs v programu (util::i18n::add(en, cs)).
struct MessageTexts {
    std::string_view english;
    std::string_view czech;
};
const MessageTexts& messageTexts(Msg message) noexcept;
inline constexpr size_t kMessageCount = static_cast<size_t>(Msg::Busy) + 1;

}  // namespace apchat
