// @component apchat
// @purpose   Model kontaktu: jmena stavu, otisky jako text, kontrola aliasu, kod bezpecnosti dvojice, hledani zaznamu a znacek.
// @depends   ap_secure, ap_identity, ap_codec
// @thread    any
#include <apchat/contact_model.h>

#include <ithaca/ap/codec/text.h>
#include <ithaca/ap/identity/contact_invite.h>
#include <ithaca/ap/identity/device_list.h>

#include <algorithm>

namespace apchat {

const char* contactStateName(ContactState state) noexcept {
    switch (state) {
        case ContactState::PendingOut: return "pending_out";
        case ContactState::PendingIn: return "pending_in";
        case ContactState::Active: return "active";
        case ContactState::KeyChanged: return "key_changed";
        case ContactState::Removed: return "removed";
        case ContactState::Blocked: return "blocked";
    }
    return "active";
}

std::optional<ContactState> parseContactState(std::string_view name) noexcept {
    for (const ContactState state : {ContactState::PendingOut, ContactState::PendingIn, ContactState::Active, ContactState::KeyChanged,
                                     ContactState::Removed, ContactState::Blocked}) {
        if (name == contactStateName(state)) return state;
    }
    return std::nullopt;
}

std::string fingerprintKey(const Fingerprint& fingerprint) { return codec::toHexLower(fingerprint); }

std::optional<Fingerprint> parseFingerprintKey(std::string_view text) {
    if (!isFingerprintHex(text)) return std::nullopt;
    const Result<std::vector<uint8_t>> bytes = codec::fromHex(text);
    if (!bytes.ok() || bytes.value().size() != 32) return std::nullopt;
    Fingerprint out{};
    std::copy(bytes.value().begin(), bytes.value().end(), out.begin());
    return out;
}

std::optional<std::string> normalizeAlias(std::string_view alias) {
    if (!codec::isValidUtf8(alias)) return std::nullopt;
    const auto is_space = [](char c) { return c == ' ' || c == '\t'; };
    while (!alias.empty() && is_space(alias.front())) alias.remove_prefix(1);
    while (!alias.empty() && is_space(alias.back())) alias.remove_suffix(1);
    if (alias.empty() || alias.size() > kMaxAliasBytes) return std::nullopt;
    if (!isAllowedText(alias, true)) return std::nullopt;   // zadne ridici znaky (ani \n, \t uvnitr)
    return std::string(alias);
}

Fingerprint securityCode(const Fingerprint& mine, const Fingerprint& theirs) { return identity::inviteSecurityCode(mine, theirs); }

std::string securityCodeText(const Fingerprint& mine, const Fingerprint& theirs) {
    return identity::inviteSecurityCodeDisplay(identity::inviteSecurityCode(mine, theirs));
}

const ContactRecord* findContact(const ContactData& data, const Fingerprint& fingerprint) {
    for (const ContactRecord& record : data.contacts) {
        if (record.user_fp == fingerprint) return &record;
    }
    return nullptr;
}

ContactRecord* findContact(ContactData& data, const Fingerprint& fingerprint) {
    return const_cast<ContactRecord*>(findContact(static_cast<const ContactData&>(data), fingerprint));
}

const ContactRecord* findContactByUserId(const ContactData& data, std::string_view user_id) {
    if (user_id.empty()) return nullptr;
    for (const ContactRecord& record : data.contacts) {
        if (record.user_id == user_id) return &record;
    }
    return nullptr;
}

bool isBlocked(const ContactData& data, const Fingerprint& fingerprint, std::string_view user_id) {
    return std::any_of(data.blocks.begin(), data.blocks.end(), [&](const BlockMark& mark) {
        return mark.user_fp == fingerprint || (!user_id.empty() && mark.user_id == user_id);
    });
}

std::vector<DeviceId> devicesOfList(const std::vector<uint8_t>& signed_device_list) {
    std::vector<DeviceId> out;
    if (signed_device_list.empty()) return out;
    const Result<identity::SignedDeviceList> envelope = identity::decodeSignedDeviceList(signed_device_list);
    if (!envelope.ok()) return out;
    const Result<identity::DeviceList> list = identity::parseDeviceList(envelope.value().list_bytes);
    if (!list.ok()) return out;
    for (const identity::DeviceEntry& entry : list.value().devices) out.push_back(entry.device_id);
    return out;
}

}  // namespace apchat
