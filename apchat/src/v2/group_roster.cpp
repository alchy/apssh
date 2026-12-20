// @component apchat_modules
// @purpose   Implementace GroupRosterKeeper (group_roster.1): validace, retezeni prev_hash, admin_sig a kontrola gossipu.
// @depends   core, crypto, ap_codec, ap_secure
// @thread    any
#include <apchat/v2/group_roster.h>

#include <ithaca/ap/codec/text.h>
#include <ithaca/ap/secure/fingerprint.h>

#include <algorithm>
#include <cstring>

namespace apchat::v2 {
namespace {

using codec::CborValue;

bool isAllZero(const crypto::Sha256Digest& d) noexcept {
    for (const uint8_t b : d) {
        if (b != 0) return false;
    }
    return true;
}

const GroupMember* findMember(const GroupRosterPayload& roster, const UserFp& fp) noexcept {
    for (const auto& m : roster.members) {
        if (m.user_fp == fp) return &m;
    }
    return nullptr;
}

Status validateRosterStructure(const GroupRosterPayload& r) {
    if (r.version < 1 || r.version > kMaxSeqV2) {
        return makeError(ErrorCode::InvalidArgument, "group_roster: invalid version");
    }
    if (r.name.empty() || r.name.size() > kMaxGroupNameBytes || !codec::isValidUtf8(r.name) ||
        !isAllowedTextV2(r.name, true)) {
        return makeError(ErrorCode::InvalidArgument, "group_roster: invalid group name");
    }
    if (r.members.empty() || r.members.size() > kMaxGroupMembers) {
        return makeError(ErrorCode::InvalidArgument, "group_roster: members count out of range (1..32)");
    }
    bool has_admin = false;
    for (size_t i = 0; i < r.members.size(); ++i) {
        if (i > 0 && !(r.members[i - 1].user_fp < r.members[i].user_fp)) {
            return makeError(ErrorCode::InvalidArgument, "group_roster: members not strictly sorted/unique");
        }
        auto pub_ok = crypto::p256ParsePublicKey(r.members[i].signing_public_key);
        if (!pub_ok.ok()) {
            return makeError(ErrorCode::InvalidArgument, "group_roster: invalid member public key");
        }
        // Vazba user_fp == userKeyFingerprint(signing_public_key) a unikatnost klicu.
        auto expected_fp = ithaca::ap::secure::userKeyFingerprint(r.members[i].signing_public_key);
        if (!expected_fp.ok()) return expected_fp.error();
        if (expected_fp.value() != r.members[i].user_fp) {
            return makeError(ErrorCode::VerificationFailed, "group_roster: user_fp does not match userKeyFingerprint(pub)");
        }
        for (size_t j = 0; j < i; ++j) {
            if (r.members[j].signing_public_key == r.members[i].signing_public_key) {
                return makeError(ErrorCode::InvalidArgument, "group_roster: duplicate member public key");
            }
        }
        if (r.members[i].role == GroupRole::Admin) has_admin = true;
    }
    if (!has_admin) {
        return makeError(ErrorCode::InvalidArgument, "group_roster: at least one admin required");
    }
    return okStatus();
}

CborValue buildUnsignedRosterCbor(const GroupRosterPayload& r) {
    CborValue arr = CborValue::array();
    for (const auto& m : r.members) {
        CborValue item = CborValue::map();
        item.set("user_fp", CborValue::bytes(m.user_fp));
        item.set("pub", CborValue::bytes(m.signing_public_key));
        item.set("role", CborValue::text(groupRoleName(m.role)));
        arr.append(std::move(item));
    }
    CborValue map = CborValue::map();
    map.set("group_id", CborValue::bytes(r.group_id));
    map.set("version", CborValue::unsignedInteger(r.version));
    map.set("prev_hash", CborValue::bytes(r.prev_hash));
    map.set("name", CborValue::text(r.name));
    map.set("members", std::move(arr));
    map.set("admin_user_fp", CborValue::bytes(r.admin_user_fp));
    return map;
}

}  // namespace

const char* groupRoleName(GroupRole role) noexcept {
    return role == GroupRole::Admin ? "admin" : "member";
}

std::optional<GroupRole> parseGroupRole(std::string_view name) noexcept {
    if (name == "member") return GroupRole::Member;
    if (name == "admin") return GroupRole::Admin;
    return std::nullopt;
}

Result<crypto::Sha256Digest> rosterHash(const GroupRosterPayload& roster) {
    if (const Status st = validateRosterStructure(roster); !st.ok()) return st;
    const std::vector<uint8_t> cbor = codec::encodeCbor(buildUnsignedRosterCbor(roster));
    static constexpr uint8_t kDomain[] = {'a','p','c','h','a','t','-','r','o','s','t','e','r','-','v','2','\0'};
    std::vector<uint8_t> buf;
    buf.reserve(sizeof(kDomain) + cbor.size());
    buf.insert(buf.end(), std::begin(kDomain), std::end(kDomain));
    buf.insert(buf.end(), cbor.begin(), cbor.end());
    return crypto::sha256(buf);
}

Status signGroupRoster(GroupRosterPayload& roster, crypto::DeviceKeys& admin_keys) {
    auto hash = rosterHash(roster);
    if (!hash.ok()) return hash.error();
    auto sig = admin_keys.sign(hash.value());
    if (!sig.ok()) return sig.error();
    roster.admin_sig = sig.value();
    return okStatus();
}

Status signGroupRosterWithPrivateKey(GroupRosterPayload& roster, ByteView admin_private_key) {
    auto hash = rosterHash(roster);
    if (!hash.ok()) return hash.error();
    auto sig = crypto::p256Sign(admin_private_key, hash.value());
    if (!sig.ok()) return sig.error();
    roster.admin_sig = sig.value();
    return okStatus();
}

Status verifyGroupRosterSignature(const GroupRosterPayload& roster, ByteView admin_public_key) {
    auto hash = rosterHash(roster);
    if (!hash.ok()) return hash.error();
    return crypto::p256Verify(admin_public_key, hash.value(), roster.admin_sig);
}

Result<CborValue> encodeGroupRosterPayload(const GroupRosterPayload& roster) {
    if (const Status st = validateRosterStructure(roster); !st.ok()) return st;
    CborValue map = buildUnsignedRosterCbor(roster);
    map.set("admin_sig", CborValue::bytes(roster.admin_sig));
    return map;
}

Result<GroupRosterPayload> decodeGroupRosterPayload(const CborValue& payload) {
    if (!payload.isMap() ||
        !payload.hasExactKeys({"group_id", "version", "prev_hash", "name", "members", "admin_user_fp", "admin_sig"})) {
        return makeError(ErrorCode::Format, "group_roster: invalid payload keys");
    }
    const auto* gid_v = payload.find("group_id");
    const auto* ver_v = payload.find("version");
    const auto* prev_v = payload.find("prev_hash");
    const auto* name_v = payload.find("name");
    const auto* mems_v = payload.find("members");
    const auto* adm_v = payload.find("admin_user_fp");
    const auto* sig_v = payload.find("admin_sig");

    if (!gid_v->isBytesOfSize(16) || !ver_v->isUnsigned() || !prev_v->isBytesOfSize(32) || !name_v->isText() ||
        !mems_v->isArray() || !adm_v->isBytesOfSize(32) || !sig_v->isBytesOfSize(64)) {
        return makeError(ErrorCode::Format, "group_roster: invalid field types");
    }
    if (mems_v->size() == 0 || mems_v->size() > kMaxGroupMembers) {
        return makeError(ErrorCode::Format, "group_roster: members count out of range (1..32)");
    }

    GroupRosterPayload r;
    std::memcpy(r.group_id.data(), gid_v->asBytes().data(), 16);
    r.version = ver_v->asUnsigned();
    std::memcpy(r.prev_hash.data(), prev_v->asBytes().data(), 32);
    r.name = std::string(name_v->asText());
    std::memcpy(r.admin_user_fp.data(), adm_v->asBytes().data(), 32);
    std::memcpy(r.admin_sig.data(), sig_v->asBytes().data(), 64);
    r.members.reserve(mems_v->size());

    for (size_t i = 0; i < mems_v->size(); ++i) {
        const CborValue& item = mems_v->at(i);
        if (!item.isMap() || !item.hasExactKeys({"user_fp", "pub", "role"})) {
            return makeError(ErrorCode::Format, "group_roster: invalid member keys");
        }
        const auto* fp_v = item.find("user_fp");
        const auto* pub_v = item.find("pub");
        const auto* role_v = item.find("role");
        if (!fp_v->isBytesOfSize(32) || !pub_v->isBytesOfSize(65) || !role_v->isText()) {
            return makeError(ErrorCode::Format, "group_roster: invalid member fields");
        }
        const auto role = parseGroupRole(role_v->asText());
        if (!role) return makeError(ErrorCode::Format, "group_roster: unknown role");

        GroupMember m;
        std::memcpy(m.user_fp.data(), fp_v->asBytes().data(), 32);
        std::memcpy(m.signing_public_key.data(), pub_v->asBytes().data(), 65);
        m.role = *role;
        r.members.push_back(m);
    }

    if (const Status st = validateRosterStructure(r); !st.ok()) {
        return makeError(ErrorCode::Format, st.message);
    }
    return r;
}

Status GroupRosterKeeper::applyRoster(const GroupRosterPayload& roster) {
    if (const Status st = validateRosterStructure(roster); !st.ok()) return st;

    auto hash_res = rosterHash(roster);
    if (!hash_res.ok()) return hash_res.error();

    auto it = groups_.find(roster.group_id);
    if (it == groups_.end()) {
        if (groups_.size() >= kMaxTrackedGroups) {
            return makeError(ErrorCode::Busy, "group_roster: tracked groups quota exceeded (256)");
        }
        // Vznik skupiny: musi byt verze 1, prev_hash == 0, admin musi byt v seznamu s roli Admin.
        if (roster.version != 1) {
            return makeError(ErrorCode::InvalidArgument, "group_roster: initial version must be 1");
        }
        if (!isAllZero(roster.prev_hash)) {
            return makeError(ErrorCode::VerificationFailed, "group_roster: initial prev_hash must be zero");
        }
        const GroupMember* founder = findMember(roster, roster.admin_user_fp);
        if (founder == nullptr || founder->role != GroupRole::Admin) {
            return makeError(ErrorCode::VerificationFailed, "group_roster: founder is not admin");
        }
        if (const Status sig_st = verifyGroupRosterSignature(roster, founder->signing_public_key); !sig_st.ok()) {
            return sig_st;
        }
        GroupHistory hist;
        hist.latest_version = 1;
        hist.latest_hash = hash_res.value();
        hist.versions.emplace(1, roster);
        groups_.emplace(roster.group_id, std::move(hist));
        return okStatus();
    }

    GroupHistory& hist = it->second;
    // Navazujici verze musi presne pokracovat o +1 a navazovat pres prev_hash.
    if (roster.version != hist.latest_version + 1) {
        return makeError(ErrorCode::InvalidArgument, "group_roster: non-sequential version");
    }
    if (roster.prev_hash != hist.latest_hash) {
        return makeError(ErrorCode::VerificationFailed, "group_roster: prev_hash mismatch");
    }

    // Podepisujici musi byt adminem v PREDCHOZI verzi a podpis overujeme proti klici z PREDCHOZI verze.
    const GroupRosterPayload& prev = hist.versions.at(hist.latest_version);
    const GroupMember* prev_admin = findMember(prev, roster.admin_user_fp);
    if (prev_admin == nullptr || prev_admin->role != GroupRole::Admin) {
        return makeError(ErrorCode::VerificationFailed, "group_roster: signer was not admin in previous version");
    }
    if (const Status sig_st = verifyGroupRosterSignature(roster, prev_admin->signing_public_key); !sig_st.ok()) {
        return sig_st;
    }

    hist.latest_version = roster.version;
    hist.latest_hash = hash_res.value();
    hist.versions.emplace(roster.version, roster);
    return okStatus();
}

Status GroupRosterKeeper::onEnvelope(const VerifiedEnvelope& env, ModuleContext& ctx) {
    if (env.envelope.roster_ver < 1) {
        return makeError(ErrorCode::VerificationFailed, "group_roster: envelope roster_ver must be >= 1");
    }
    if (isAllZero(env.sender_user_fp)) {
        return makeError(ErrorCode::VerificationFailed, "group_roster: unauthenticated sender_user_fp");
    }
    auto decoded = decodeGroupRosterPayload(env.payload);
    if (!decoded.ok()) return decoded.error();
    if (decoded.value().group_id != env.envelope.conversation_id) {
        return makeError(ErrorCode::VerificationFailed, "group_roster: group_id does not match conversation_id");
    }
    const GroupRosterPayload* cur = currentRoster(decoded.value().group_id);
    if (cur == nullptr) {
        if (env.envelope.roster_ver != 1 || decoded.value().version != 1) {
            return makeError(ErrorCode::VerificationFailed, "group_roster: initial envelope must have roster_ver == 1");
        }
        if (findMember(decoded.value(), env.sender_user_fp) == nullptr) {
            return makeError(ErrorCode::VerificationFailed, "group_roster: initial sender is not a member of roster");
        }
        if (!isAllZero(ctx.self_user_fp) && findMember(decoded.value(), ctx.self_user_fp) == nullptr) {
            return makeError(ErrorCode::VerificationFailed, "group_roster: initial roster does not include self");
        }
    } else {
        if (env.envelope.roster_ver != cur->version + 1 || decoded.value().version != cur->version + 1) {
            return makeError(ErrorCode::VerificationFailed, "group_roster: envelope roster_ver out of sequence");
        }
        if (!isSenderAuthorized(decoded.value().group_id, cur->version, env.sender_user_fp)) {
            return makeError(ErrorCode::VerificationFailed,
                             "group_roster: sender is not an authorized member of previous roster version");
        }
    }
    if (const Status st = applyRoster(decoded.value()); !st.ok()) return st;
    ctx.emit("group_roster.1", "roster_updated", env.envelope.conversation_id, decoded.value().name);
    return okStatus();
}

const GroupRosterPayload* GroupRosterKeeper::currentRoster(const ConversationId& group_id) const noexcept {
    const auto it = groups_.find(group_id);
    if (it == groups_.end() || it->second.latest_version == 0) return nullptr;
    const auto vit = it->second.versions.find(it->second.latest_version);
    return vit == it->second.versions.end() ? nullptr : &vit->second;
}

const GroupRosterPayload* GroupRosterKeeper::rosterAt(const ConversationId& group_id, uint64_t version) const noexcept {
    const auto it = groups_.find(group_id);
    if (it == groups_.end()) return nullptr;
    const auto vit = it->second.versions.find(version);
    return vit == it->second.versions.end() ? nullptr : &vit->second;
}

bool GroupRosterKeeper::isSenderAuthorized(const ConversationId& group_id, uint64_t roster_ver,
                                           const UserFp& sender_user_fp) const noexcept {
    return senderPublicKey(group_id, roster_ver, sender_user_fp).has_value();
}

std::optional<crypto::P256PublicKey> GroupRosterKeeper::senderPublicKey(const ConversationId& group_id,
                                                                        uint64_t roster_ver,
                                                                        const UserFp& sender_user_fp) const noexcept {
    // Ochrana proti downgrade gossipu: prijimaji se jen zpravy pro aktualni latest_version
    // od aktivnich clenu v aktualni verzi rosteru.
    const auto it = groups_.find(group_id);
    if (it == groups_.end() || it->second.latest_version == 0 || roster_ver != it->second.latest_version) {
        return std::nullopt;
    }
    const auto vit = it->second.versions.find(it->second.latest_version);
    if (vit == it->second.versions.end()) return std::nullopt;
    const GroupMember* m = findMember(vit->second, sender_user_fp);
    if (m == nullptr) return std::nullopt;
    return m->signing_public_key;
}

}  // namespace apchat::v2
