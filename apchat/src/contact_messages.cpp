// @component apchat
// @purpose   Katalog hlasek parovani kontaktu (kod, anglicky a cesky text).
// @depends   -
// @thread    any
#include <apchat/contact_messages.h>

namespace apchat {
namespace {

struct Entry {
    const char* code;
    MessageTexts texts;
};

// Poradi = poradi vyctu Msg.
constexpr Entry kCatalog[] = {
    {"code_typo", {"The code was copied wrongly.", "Kód je opsán špatně."}},
    {"invite_invalid", {"The invitation is not valid or has already been used.", "Pozvánka neplatí nebo už byla použita."}},
    {"peer_offline", {"The other device is not available now, try again.", "Druhé zařízení teď není dostupné, zkuste to znovu."}},
    {"invite_rejected", {"The invitation was rejected.", "Pozvánka odmítnuta."}},
    {"five_minutes",
     {"For security reasons the pairing confirmation is valid for five minutes only. The pairing must be done again.",
      "Potvrzení párování je z bezpečnostních důvodů platné jen pět minut. Párování je nutné udělat znovu."}},
    {"approval_expired", {"The time limit has expired, the request is gone.", "Lhůta vypršela, žádost zanikla."}},
    {"corrupted", {"The invitation was damaged or misused, create a new one.", "Pozvánka byla poškozena nebo zneužita, vytvořte novou."}},
    {"blocked_requester",
     {"This person is blocked. Unblock them and create the QR code again.", "Tento člověk je blokován, odblokujte ho a vytvořte QR znovu."}},
    {"blocked_local", {"This person is blocked. Unblock them first.", "Tento člověk je blokován, nejdřív ho odblokujte."}},
    {"already_contact", {"You already have this contact.", "Tento kontakt už máte."}},
    {"own_account", {"This is your own account.", "To je váš vlastní účet."}},
    {"device_overlap",
     {"A device of this account already belongs to your account or to another contact.",
      "Zařízení tohoto účtu už patří do vašeho účtu nebo jinému kontaktu."}},
    {"foreign_realm", {"This account belongs to another application.", "Tento účet patří jiné aplikaci."}},
    {"key_changed",
     {"The key of this contact has changed. Confirm the exchange only after comparing the full security code.",
      "Klíč tohoto kontaktu se změnil. Výměnu potvrďte až po porovnání celého kódu bezpečnosti."}},
    {"contact_limit", {"The contact limit has been reached.", "Dosažen limit kontaktů."}},
    {"throttled", {"Too many attempts, try again later.", "Příliš mnoho pokusů, zkuste to později."}},
    {"not_available", {"Contacts are not available on this relay.", "Kontakty tento relay nenabízí."}},
    {"qr_expired", {"The QR code has expired.", "QR kód vypršel."}},
    {"qr_replaced", {"The QR code was replaced by a newer one.", "QR kód nahradil novější."}},
    {"contact_added", {"The contact was added.", "Kontakt byl přidán."}},
    {"replacement_locked",
     {"Contacts are locked until the replacement of the device is finished.", "Kontakty jsou zamčené do dokončení výměny zařízení."}},
    {"no_account", {"This device has no account yet.", "Toto zařízení zatím nemá účet."}},
    {"busy", {"Another pairing is already running.", "Už běží jiné párování."}},
};

static_assert(sizeof(kCatalog) / sizeof(kCatalog[0]) == kMessageCount, "the message catalog must match the Msg enum");

const Entry& entryOf(Msg message) noexcept { return kCatalog[static_cast<size_t>(message)]; }

}  // namespace

std::optional<Language> parseLanguage(std::string_view name) noexcept {
    if (name == "en") return Language::En;
    if (name == "cs") return Language::Cs;
    return std::nullopt;
}

const char* messageCode(Msg message) noexcept { return entryOf(message).code; }

std::string_view messageText(Msg message, Language language) noexcept {
    return language == Language::Cs ? entryOf(message).texts.czech : entryOf(message).texts.english;
}

const MessageTexts& messageTexts(Msg message) noexcept { return entryOf(message).texts; }

}  // namespace apchat
