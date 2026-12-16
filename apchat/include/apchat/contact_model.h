// @component apchat
// @purpose   Model kontaktu mezi ucty: stavy, zaznam kontaktu (pin klice a seznamu, alias, znacky), znacky blokace, kontrola aliasu, kod bezpecnosti a otisky jako text.
// @depends   core, ap_secure, crypto
// @thread    any
//
// Bez I/O a bez vlaken. Zaznamy se ukladaji do sifrovaneho stavu uloziste (docs/protocol.md kap. 10, docs/contacts.md kap. 2).
#pragma once

#include <apchat/chat_frames.h>
#include <ithaca/ap/secure/fingerprint.h>
#include <ithaca/crypto/p256.h>

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace apchat {

using Fingerprint = secure::Fingerprint;   // otisk uzivatelskeho klice (SHA-256 s rolí ap-user/1), 32 B
using InviteHandleBytes = std::array<uint8_t, 8>;

inline constexpr size_t kMaxAliasBytes = 64;
inline constexpr size_t kMaxContacts   = 4096;   // zaznamu kontaktu a znacek blokace ve stavu

// pending_out: B poslal zadost; pending_in: A cekne na schvaleni (nikdy se neuklada); active; key_changed: pripnuty klic
// uz neplati, relace a odesilani stoji; removed: odebrany (zaznam drzi jen alias a otisk, aby historie zustala u jmena);
// blocked: odebrany + znacka blokace.
enum class ContactState : uint8_t { PendingOut, PendingIn, Active, KeyChanged, Removed, Blocked };
const char*                  contactStateName(ContactState state) noexcept;
std::optional<ContactState>  parseContactState(std::string_view name) noexcept;

struct ContactRecord {
    Fingerprint            user_fp{};                 // klic zaznamu
    crypto::P256PublicKey  user_public_key{};         // pripnuty klic; u removed / blocked / key_changed nuly
    bool                   has_key = false;
    std::string            user_id;                   // z podepsaneho seznamu (smerovaci udaj pro relay)
    std::string            realm;
    std::vector<uint8_t>   signed_device_list;        // posledni prijaty seznam [list_bytes, podpis]; u removed prazdny
    uint64_t               list_received_at = 0;      // s od epochy (stari seznamu se ukazuje)
    bool                   verified = false;          // kody bezpecnosti porovnany pri parovani
    ContactState           state = ContactState::Active;
    std::string            alias;                     // mistni jmeno (obe strany si jmenuji protejsek)
    std::string            suggested_name;            // jmeno, ktere si zadal protejsek (jen navrh, nedoveryhodny text)
    bool                   has_handle = false;        // pending_out: uchyt pozvanky (pro invite_status po restartu)
    InviteHandleBytes      handle{};
    bool                   relay_done = false;        // pending_out: relay potvrdil schvaleni, ceka se na relaci od A
    DeviceId               origin_device{};           // pro slouceni mezi vlastnimi zarizenimi (kap. 9; zatim jedno zarizeni)
    uint64_t               counter = 0;
    bool operator==(const ContactRecord&) const = default;
};

// Znacka blokace podle otisku (a user_id); prezije smazani zaznamu.
struct BlockMark {
    Fingerprint user_fp{};
    std::string user_id;
    bool operator==(const BlockMark&) const = default;
};

struct ContactData {
    std::vector<ContactRecord> contacts;
    std::vector<BlockMark>     blocks;
    bool operator==(const ContactData&) const = default;
};

// Otisk jako 64 hex malymi a zpet (kap. 1: clen konverzace contact).
std::string                  fingerprintKey(const Fingerprint& fingerprint);
std::optional<Fingerprint>   parseFingerprintKey(std::string_view text);

// Alias: platne UTF-8, 1..64 B po orezani mezer, bez ridicich znaku (U+0000-U+001F, U+007F). Vraci orezany alias, nebo nullopt.
std::optional<std::string>   normalizeAlias(std::string_view alias);

// Kod bezpecnosti dvojice (kap. 5): min(fpA,fpB)[0..16] || max(fpA,fpB)[0..16]; 64 hex velkymi, 16 skupin po 4 (ctyri radky).
Fingerprint                  securityCode(const Fingerprint& mine, const Fingerprint& theirs);
std::string                  securityCodeText(const Fingerprint& mine, const Fingerprint& theirs);

// Zaznam kontaktu podle otisku, nebo nullptr.
const ContactRecord* findContact(const ContactData& data, const Fingerprint& fingerprint);
ContactRecord*       findContact(ContactData& data, const Fingerprint& fingerprint);
const ContactRecord* findContactByUserId(const ContactData& data, std::string_view user_id);
bool                 isBlocked(const ContactData& data, const Fingerprint& fingerprint, std::string_view user_id);

// Zarizeni z podepsaneho seznamu kontaktu (bez overeni podpisu - seznam uz prosel registrem). Prazdne, kdyz nejde rozebrat.
std::vector<DeviceId> devicesOfList(const std::vector<uint8_t>& signed_device_list);

}  // namespace apchat
