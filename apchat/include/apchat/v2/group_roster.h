// @component apchat_modules
// @purpose   Sans-I/O GroupRosterKeeper (group_roster.1): max 32 clenu, retezeni prev_hash, overeni admin_sig a autorizace gossipu dle roster_ver.
// @depends   core, crypto, ap_codec, apchat_protocol_v2
// @thread    any
#pragma once

#include <apchat/v2/frames.h>
#include <apchat/v2/module.h>
#include <ithaca/ap/codec/cbor.h>
#include <ithaca/core/result.h>
#include <ithaca/crypto/device_keys.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/p256.h>

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace apchat::v2 {

inline constexpr size_t kMaxGroupMembers   = 32;
inline constexpr size_t kMaxGroupNameBytes = 128;
inline constexpr size_t kMaxTrackedGroups  = 256;

enum class GroupRole : uint8_t { Member, Admin };

const char*              groupRoleName(GroupRole role) noexcept;
std::optional<GroupRole> parseGroupRole(std::string_view name) noexcept;

struct GroupMember {
    UserFp                user_fp{};
    crypto::P256PublicKey signing_public_key{};
    GroupRole             role = GroupRole::Member;
    bool operator==(const GroupMember&) const = default;
};

struct GroupRosterPayload {
    ConversationId           group_id{};
    uint64_t                 version = 0;         // >= 1
    crypto::Sha256Digest     prev_hash{};         // 32 nul pro version == 1
    std::string              name;                // 1..128 B UTF-8
    std::vector<GroupMember> members;             // 1..32, serazene a unikatni dle user_fp
    UserFp                   admin_user_fp{};     // admin, ktery tuto verzi podepsal
    crypto::P256Signature    admin_sig{};         // 64 B ECDSA-P256 nad rosterHash
    bool operator==(const GroupRosterPayload&) const = default;
};

// Deterministicky SHA-256 hash kanonickeho CBOR rosteru (bez admin_sig) s domenovym prefixem.
Result<crypto::Sha256Digest> rosterHash(const GroupRosterPayload& roster);

// Podpis a overeni rosteru.
Status signGroupRoster(GroupRosterPayload& roster, crypto::DeviceKeys& admin_keys);
Status signGroupRosterWithPrivateKey(GroupRosterPayload& roster, ByteView admin_private_key);
Status verifyGroupRosterSignature(const GroupRosterPayload& roster, ByteView admin_public_key);

// CBOR kodovani/dekodovani payloadu `group_roster.1`.
Result<codec::CborValue>   encodeGroupRosterPayload(const GroupRosterPayload& roster);
Result<GroupRosterPayload> decodeGroupRosterPayload(const codec::CborValue& payload);

// Sans-I/O spravce verzi group_roster a autorizace clenu pri skupinovem gossipu.
class GroupRosterKeeper final : public IChatModule {
public:
    std::string_view capability() const noexcept override { return "group.1"; }
    bool             handlesKind(std::string_view kind) const noexcept override { return kind == "group_roster.1"; }
    Status           onEnvelope(const VerifiedEnvelope& env, ModuleContext& ctx) override;

    // Overi retezeni prev_hash, strop 32 clenu, roli admina z predchozi verze a admin_sig, pote ulozi.
    Status applyRoster(const GroupRosterPayload& roster);

    // Aktualni (nejvyssi) verze rosteru skupiny, nebo nullptr.
    const GroupRosterPayload* currentRoster(const ConversationId& group_id) const noexcept;
    // Konkretni historicka verze rosteru skupiny, nebo nullptr.
    const GroupRosterPayload* rosterAt(const ConversationId& group_id, uint64_t version) const noexcept;

    // Kontrola pro skupinovy gossip: byl `sender_user_fp` aktivnim clenem v dane verzi `roster_ver`?
    bool isSenderAuthorized(const ConversationId& group_id, uint64_t roster_ver,
                            const UserFp& sender_user_fp) const noexcept;
    // Vrati verejny klic odesilatele v dane verzi `roster_ver` (nebo nullopt, pokud neni clenem).
    std::optional<crypto::P256PublicKey> senderPublicKey(const ConversationId& group_id, uint64_t roster_ver,
                                                         const UserFp& sender_user_fp) const noexcept;

private:
    struct GroupHistory {
        uint64_t                              latest_version = 0;
        crypto::Sha256Digest                  latest_hash{};
        std::map<uint64_t, GroupRosterPayload> versions;
    };

    std::map<ConversationId, GroupHistory> groups_;
};

}  // namespace apchat::v2
