// @component apchat-tests
// @purpose   Unit testy GroupRosterKeeper: vznik skupiny, pridani/odebrani clena, prev_hash, strop 32 clenu, ne-admin podpis, gossip a userKeyFingerprint.
// @depends   core, crypto, ap_codec, ap_secure, apchat_modules
// @thread    test
#include <apchat/v2/group_roster.h>

#include <ithaca/ap/secure/fingerprint.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/p256.h>

#include <doctest.h>

#include <algorithm>

using namespace apchat::v2;

namespace {

struct TestUser {
    UserFp                    fp{};
    ithaca::crypto::P256KeyPair kp;

    static TestUser create() {
        auto kp = ithaca::crypto::p256GenerateKeyPair();
        REQUIRE(kp.ok());
        auto h = ithaca::ap::secure::userKeyFingerprint(kp.value().public_key);
        REQUIRE(h.ok());
        return TestUser{h.value(), std::move(kp.value())};
    }

    GroupMember asMember(GroupRole role) const {
        return GroupMember{fp, kp.public_key, role};
    }
};

void sortMembers(std::vector<GroupMember>& members) {
    std::sort(members.begin(), members.end(),
              [](const GroupMember& a, const GroupMember& b) { return a.user_fp < b.user_fp; });
}

}  // namespace

TEST_CASE("group_roster: vznik, pridani/odebrani clena, prev_hash, zamitnuti ne-admina a gossip odvolaneho") {
    const TestUser admin = TestUser::create();
    const TestUser bob   = TestUser::create();
    const TestUser carol = TestUser::create();

    ConversationId gid{};
    gid.fill(0x5A);

    GroupRosterKeeper keeper;

    // 1. Vznik skupiny (verze 1): admin + bob.
    GroupRosterPayload r1;
    r1.group_id = gid;
    r1.version = 1;
    r1.prev_hash.fill(0);
    r1.name = "Rodina";
    r1.members = {admin.asMember(GroupRole::Admin), bob.asMember(GroupRole::Member)};
    sortMembers(r1.members);
    r1.admin_user_fp = admin.fp;
    REQUIRE(signGroupRosterWithPrivateKey(r1, admin.kp.private_key.view()).ok());

    // Round-trip CBOR.
    auto cbor1 = encodeGroupRosterPayload(r1);
    REQUIRE(cbor1.ok());
    auto dec1 = decodeGroupRosterPayload(cbor1.value());
    REQUIRE(dec1.ok());
    CHECK(dec1.value() == r1);

    REQUIRE(keeper.applyRoster(r1).ok());
    CHECK(keeper.isSenderAuthorized(gid, 1, admin.fp));
    CHECK(keeper.isSenderAuthorized(gid, 1, bob.fp));
    CHECK(!keeper.isSenderAuthorized(gid, 1, carol.fp));

    auto h1 = rosterHash(r1);
    REQUIRE(h1.ok());

    // 2. Pokus ne-admina (bob) podepsat verzi 2 -> musi selhat!
    GroupRosterPayload bad_r2 = r1;
    bad_r2.version = 2;
    bad_r2.prev_hash = h1.value();
    bad_r2.members.push_back(carol.asMember(GroupRole::Member));
    sortMembers(bad_r2.members);
    bad_r2.admin_user_fp = bob.fp;
    REQUIRE(signGroupRosterWithPrivateKey(bad_r2, bob.kp.private_key.view()).ok());
    CHECK(!keeper.applyRoster(bad_r2).ok());

    // 3. Pokus se spatnym prev_hash -> musi selhat!
    GroupRosterPayload bad_hash = bad_r2;
    bad_hash.admin_user_fp = admin.fp;
    bad_hash.prev_hash[0] ^= 0xFF;
    REQUIRE(signGroupRosterWithPrivateKey(bad_hash, admin.kp.private_key.view()).ok());
    CHECK(!keeper.applyRoster(bad_hash).ok());

    // 4. Platna verze 2: admin prida Carol a odebere Boba.
    GroupRosterPayload r2;
    r2.group_id = gid;
    r2.version = 2;
    r2.prev_hash = h1.value();
    r2.name = "Rodina 2";
    r2.members = {admin.asMember(GroupRole::Admin), carol.asMember(GroupRole::Member)};
    sortMembers(r2.members);
    r2.admin_user_fp = admin.fp;
    REQUIRE(signGroupRosterWithPrivateKey(r2, admin.kp.private_key.view()).ok());
    REQUIRE(keeper.applyRoster(r2).ok());

    // Gossip kontrola: ve verzi 2 je Bob odvolany (nesmi posilat), Carol je opravnena.
    CHECK(keeper.isSenderAuthorized(gid, 2, admin.fp));
    CHECK(keeper.isSenderAuthorized(gid, 2, carol.fp));
    CHECK(!keeper.isSenderAuthorized(gid, 2, bob.fp));
    // Ochrana proti downgrade gossipu: odvolany Bob nesmi posilat pod starsim roster_ver = 1!
    CHECK(!keeper.isSenderAuthorized(gid, 1, bob.fp));
    CHECK(!keeper.isSenderAuthorized(gid, 1, admin.fp));
    // Historicka verze 1 zustava citelna pres rosterAt() pro audit.
    CHECK(keeper.rosterAt(gid, 1) != nullptr);
    // Neexistujici verze 3 je zamitnuta.
    CHECK(!keeper.isSenderAuthorized(gid, 3, admin.fp));
}

TEST_CASE("group_roster: vazba user_fp == userKeyFingerprint(pub), odmitnuti suroveho sha256(pub) a onEnvelope roster_ver kontrola") {
    const TestUser admin = TestUser::create();
    const TestUser bob   = TestUser::create();
    ConversationId gid{};
    gid.fill(0x77);

    // 1. Spatny user_fp (vcetne suroveho sha256(pub) misto domene oddeleneho userKeyFingerprint(pub)) musi selhat.
    GroupRosterPayload raw_sha_fp;
    raw_sha_fp.group_id = gid;
    raw_sha_fp.version = 1;
    raw_sha_fp.name = "RawShaFp";
    GroupMember raw_m = admin.asMember(GroupRole::Admin);
    raw_m.user_fp = ithaca::crypto::sha256(admin.kp.public_key).take();
    raw_sha_fp.members = {raw_m};
    raw_sha_fp.admin_user_fp = raw_m.user_fp;
    CHECK(!rosterHash(raw_sha_fp).ok());

    GroupRosterPayload bad_fp;
    bad_fp.group_id = gid;
    bad_fp.version = 1;
    bad_fp.name = "BadFp";
    GroupMember bad_m = admin.asMember(GroupRole::Admin);
    bad_m.user_fp[0] ^= 0x01;
    bad_fp.members = {bad_m};
    bad_fp.admin_user_fp = bad_m.user_fp;
    CHECK(!rosterHash(bad_fp).ok());

    // 2. onEnvelope musi vyzadovat roster_ver >= 1 (pro v1 presne 1).
    GroupRosterPayload r1;
    r1.group_id = gid;
    r1.version = 1;
    r1.name = "EnvGroup";
    r1.members = {admin.asMember(GroupRole::Admin), bob.asMember(GroupRole::Member)};
    sortMembers(r1.members);
    r1.admin_user_fp = admin.fp;
    REQUIRE(signGroupRosterWithPrivateKey(r1, admin.kp.private_key.view()).ok());
    auto cbor1 = encodeGroupRosterPayload(r1);
    REQUIRE(cbor1.ok());

    GroupRosterKeeper keeper;
    ModuleContext ctx{};

    VerifiedEnvelope env_bad;
    env_bad.envelope.conversation_id = gid;
    env_bad.envelope.kind = "group_roster.1";
    env_bad.envelope.roster_ver = 0;   // zakazano!
    env_bad.payload = cbor1.value();
    CHECK(!keeper.onEnvelope(env_bad, ctx).ok());

    VerifiedEnvelope env_ok = env_bad;
    env_ok.envelope.roster_ver = 1;
    CHECK(keeper.onEnvelope(env_ok, ctx).ok());
    CHECK(ctx.emitted_events.size() == 1);
}

TEST_CASE("group_roster: strop 32 clenu") {
    ConversationId gid{};
    gid.fill(0x99);

    std::vector<TestUser> users;
    users.reserve(33);
    for (int i = 0; i < 33; ++i) users.push_back(TestUser::create());

    GroupRosterPayload r_ok;
    r_ok.group_id = gid;
    r_ok.version = 1;
    r_ok.name = "Max32";
    for (size_t i = 0; i < 32; ++i) {
        r_ok.members.push_back(users[i].asMember(i == 0 ? GroupRole::Admin : GroupRole::Member));
    }
    sortMembers(r_ok.members);
    r_ok.admin_user_fp = users[0].fp;
    REQUIRE(signGroupRosterWithPrivateKey(r_ok, users[0].kp.private_key.view()).ok());

    GroupRosterKeeper keeper;
    CHECK(keeper.applyRoster(r_ok).ok());

    // 33 clenu musi byt odmitnuto.
    GroupRosterPayload r_too_many = r_ok;
    r_too_many.members.push_back(users[32].asMember(GroupRole::Member));
    sortMembers(r_too_many.members);
    CHECK(!rosterHash(r_too_many).ok());
    CHECK(!keeper.applyRoster(r_too_many).ok());
}
