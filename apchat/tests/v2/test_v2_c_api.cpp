// @component apchat-tests
// @purpose   Unit testy stabilniho C ABI v2 (apchat_c_v2.h): open, open_with_keys, p256_der_to_raw64, wake callback, dispatch_intent, drain_events, snapshot (vcetne gateway/devices), JSON limity a per-handle last_error_json.
// @depends   ap_c, crypto, apchat_c_v2
// @thread    test
#include <apchat/v2/apchat_c_v2.h>
#include <ithaca/crypto/p256.h>
#include <ithaca/crypto/platform_device_keys.h>
#include <ithaca/crypto/platform_secret_store.h>
#include <ithaca/crypto/software_device_keys.h>

#include <doctest.h>
#include <nlohmann/json.hpp>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;
using Json = nlohmann::json;

namespace {

std::atomic<uint64_t> g_capi_tmp_seq{1};

struct TempDir {
    fs::path path;
    TempDir() {
        const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        const uint64_t id = g_capi_tmp_seq.fetch_add(1, std::memory_order_relaxed);
        path = fs::temp_directory_path() / ("apchat_v2_capi_test_" + std::to_string(now) + "_" + std::to_string(id));
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

Json parseBuf(const ap_buffer& buf) {
    REQUIRE(buf.data != nullptr);
    REQUIRE(buf.size > 0);
    return Json::parse(reinterpret_cast<const char*>(buf.data),
                       reinterpret_cast<const char*>(buf.data) + buf.size);
}

void wakeCounterCb(void* ctx) {
    auto* counter = static_cast<std::atomic<int>*>(ctx);
    counter->fetch_add(1, std::memory_order_relaxed);
}

}  // namespace

TEST_CASE("v2_c_api: cely tok open -> wake -> send_text -> drain -> snapshot -> blob_import_fd -> read_at -> NULL kontroly") {
    CHECK(apchat_v2_api_version() == APCHAT_V2_API_VERSION);
    CHECK(APCHAT_V2_API_VERSION == 20000);

    // (NULL, 10) musi vzdy vratit AP_INVALID_ARGUMENT.
    apchat_v2_service* bad_svc = nullptr;
    CHECK(apchat_v2_open(nullptr, 10, &bad_svc) == AP_INVALID_ARGUMENT);
    CHECK(bad_svc == nullptr);

    TempDir tmp;
    const Json cfg{
        {"store_dir", tmp.path.string()},
        {"master_key_hex", "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"},
    };
    const std::string cfg_str = cfg.dump();

    apchat_v2_service* svc = nullptr;
    REQUIRE(apchat_v2_open(cfg_str.data(), cfg_str.size(), &svc) == AP_OK);
    REQUIRE(svc != nullptr);
    REQUIRE(apchat_v2_start(svc) == AP_OK);

    // NULL kontroly nad otevrenou sluzbou.
    ap_buffer buf{nullptr, 0};
    CHECK(apchat_v2_snapshot(svc, "conversations", nullptr, 10, &buf) == AP_INVALID_ARGUMENT);
    CHECK(apchat_v2_dispatch_intent(svc, "send_text", nullptr, 10, &buf) == AP_INVALID_ARGUMENT);

    // Registrace wake callbacku.
    std::atomic<int> wake_hits{0};
    REQUIRE(apchat_v2_set_wake_callback(svc, &wakeCounterCb, &wake_hits) == AP_OK);

    // Odeslani textu pres dispatch_intent.
    const std::string conv_id_hex = "00112233445566778899aabbccddeeff";
    const std::string send_params = Json{
        {"conversation_id", conv_id_hex},
        {"text", "Ahoj pres C ABI v2!"},
    }.dump();

    REQUIRE(apchat_v2_dispatch_intent(svc, "send_text", send_params.data(), send_params.size(), &buf) == AP_OK);
    const Json sent_j = parseBuf(buf);
    apchat_v2_buffer_free(&buf);
    CHECK(sent_j["seq"].get<uint64_t>() == 1);
    CHECK(sent_j["text"].get<std::string>() == "Ahoj pres C ABI v2!");
    CHECK(wake_hits.load() >= 1);

    // Drain events.
    REQUIRE(apchat_v2_drain_events(svc, &buf) == AP_OK);
    const Json evs = parseBuf(buf);
    apchat_v2_buffer_free(&buf);
    REQUIRE(evs.is_array());
    bool found_msg_event = false;
    for (const auto& ev : evs) {
        if (ev["event"] == "message_added" && ev["text"] == "Ahoj pres C ABI v2!") {
            found_msg_event = true;
        }
    }
    CHECK(found_msg_event);

    // Snapshot("history").
    const std::string hist_params = Json{
        {"conversation_id", conv_id_hex},
        {"limit", 20},
    }.dump();
    REQUIRE(apchat_v2_snapshot(svc, "history", hist_params.data(), hist_params.size(), &buf) == AP_OK);
    const Json hist = parseBuf(buf);
    apchat_v2_buffer_free(&buf);
    REQUIRE(hist["messages"].is_array());
    REQUIRE(hist["messages"].size() == 1);
    CHECK(hist["messages"][0]["text"].get<std::string>() == "Ahoj pres C ABI v2!");

    // Streamovany blob_import_fd pres realny docasny FD (> 48 KiB pro vice chunku).
    const fs::path payload_path = tmp.path / "stream_input.bin";
    std::vector<uint8_t> payload_bytes(70000);
    for (size_t i = 0; i < payload_bytes.size(); ++i) {
        payload_bytes[i] = static_cast<uint8_t>((i * 31 + 7) & 0xFFu);
    }
    {
        FILE* f = std::fopen(payload_path.string().c_str(), "wb");
        REQUIRE(f != nullptr);
        REQUIRE(std::fwrite(payload_bytes.data(), 1, payload_bytes.size(), f) == payload_bytes.size());
        std::fclose(f);
    }

#if defined(_WIN32)
    const int fd = ::_open(payload_path.string().c_str(), _O_RDONLY | _O_BINARY);
#else
    const int fd = ::open(payload_path.string().c_str(), O_RDONLY);
#endif
    REQUIRE(fd >= 0);

    const int import_rc = apchat_v2_blob_import_fd(svc, fd, conv_id_hex.c_str(),
                                                   "application/octet-stream", "../binarka.dat", "Priloha z FD", &buf);
#if defined(_WIN32)
    ::_close(fd);
#else
    ::close(fd);
#endif
    REQUIRE(import_rc == AP_OK);
    const Json imported = parseBuf(buf);
    apchat_v2_buffer_free(&buf);
    CHECK(imported["blob"]["size_bytes"].get<uint64_t>() == payload_bytes.size());
    CHECK(imported["blob"]["filename"].get<std::string>() == "binarka.dat");
    const std::string blob_id_hex = imported["blob"]["blob_id"].get<std::string>();

    // Random-access cteni pres blob_reader.
    apchat_v2_blob_reader* reader = nullptr;
    REQUIRE(apchat_v2_blob_reader_open(svc, blob_id_hex.c_str(), &reader) == AP_OK);
    REQUIRE(reader != nullptr);

    size_t got = 0;
    CHECK(apchat_v2_blob_reader_read_at(reader, 0, nullptr, 10, &got) == AP_INVALID_ARGUMENT);

    // Cteni pres hranici 48 KiB bloku (offset 49000, delka 512).
    std::vector<uint8_t> slice(512);
    REQUIRE(apchat_v2_blob_reader_read_at(reader, 49000, slice.data(), slice.size(), &got) == AP_OK);
    CHECK(got == slice.size());
    CHECK(std::memcmp(slice.data(), payload_bytes.data() + 49000, slice.size()) == 0);

    apchat_v2_blob_reader_close(reader);

    // Neplatny typ pole v JSON (nlohmann::json::type_error) musi vratit AP_INVALID_ARGUMENT.
    const std::string bad_hist = Json{{"conversation_id", conv_id_hex}, {"limit", "spatny_typ"}}.dump();
    CHECK(apchat_v2_snapshot(svc, "history", bad_hist.data(), bad_hist.size(), &buf) == AP_INVALID_ARGUMENT);
    CHECK(buf.data == nullptr);

    // Mobilni lifecycle + close/free.
    CHECK(apchat_v2_on_background(svc) == AP_OK);
    CHECK(apchat_v2_on_foreground(svc) == AP_OK);
    CHECK(apchat_v2_on_network_changed(svc) == AP_OK);
    CHECK(apchat_v2_on_push_wake(svc, 10000) == AP_OK);

    CHECK(apchat_v2_close(svc) == AP_OK);
    apchat_v2_free(svc);
}

TEST_CASE("v2_c_api: Faze A3 - kontakty block/delete, custom_attr_defs, scratchpad_revisions, blob_progress, reminders, invite, call_state, dropped_events, handle import") {
    TempDir tmp;
    const Json cfg{
        {"store_dir", tmp.path.string()},
        {"master_key_hex", "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"},
        {"max_queued_events", 2},
    };
    const std::string cfg_str = cfg.dump();

    apchat_v2_service* svc = nullptr;
    REQUIRE(apchat_v2_open(cfg_str.data(), cfg_str.size(), &svc) == AP_OK);
    REQUIRE(apchat_v2_start(svc) == AP_OK);

    ap_buffer buf{nullptr, 0};

    // 1. blob_reader_open musi overit existenci blobu uz pri open().
    apchat_v2_blob_reader* missing_reader = nullptr;
    const std::string fake_blob_hex = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    CHECK(apchat_v2_blob_reader_open(svc, fake_blob_hex.c_str(), &missing_reader) == AP_NOT_FOUND);
    CHECK(missing_reader == nullptr);

    // 2. blob_import_handle na ne-Windows vraci AP_UNSUPPORTED.
    const std::string conv_id_hex = "aabbccddeeff00112233445566778899";
#if !defined(_WIN32)
    CHECK(apchat_v2_blob_import_handle(svc, nullptr, conv_id_hex.c_str(),
                                       "application/octet-stream", "test.bin", "", &buf) == AP_UNSUPPORTED);
    CHECK(buf.data == nullptr);
#endif

    // 3. Kontakty: upsert -> custom_attr_defs -> block_contact -> delete_contact.
    const std::string peer_fp = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    {
        const std::string p = Json{
            {"user_fp", peer_fp},
            {"display_name", "Alice"},
            {"notify_online", true},
        }.dump();
        REQUIRE(apchat_v2_dispatch_intent(svc, "upsert_contact", p.data(), p.size(), nullptr) == AP_OK);
    }
    {
        const std::string p = Json{
            {"attr_key", "phone"},
            {"label", "Telefon"},
            {"value_type", "text"},
            {"sort_order", 1},
        }.dump();
        REQUIRE(apchat_v2_dispatch_intent(svc, "define_custom_attr", p.data(), p.size(), nullptr) == AP_OK);
    }
    REQUIRE(apchat_v2_snapshot(svc, "custom_attr_defs", nullptr, 0, &buf) == AP_OK);
    {
        const Json defs = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        REQUIRE(defs.is_array());
        REQUIRE(defs.size() == 1);
        CHECK(defs[0]["attr_key"].get<std::string>() == "phone");
    }
    {
        const std::string p = Json{{"user_fp", peer_fp}, {"blocked", true}}.dump();
        REQUIRE(apchat_v2_dispatch_intent(svc, "block_contact", p.data(), p.size(), nullptr) == AP_OK);
    }
    REQUIRE(apchat_v2_snapshot(svc, "contacts", nullptr, 0, &buf) == AP_OK);
    {
        const Json contacts = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        REQUIRE(contacts.size() == 1);
        CHECK(contacts[0]["blocked"].get<bool>() == true);
    }
    {
        const std::string p = Json{{"user_fp", peer_fp}}.dump();
        REQUIRE(apchat_v2_dispatch_intent(svc, "delete_contact", p.data(), p.size(), nullptr) == AP_OK);
    }
    REQUIRE(apchat_v2_snapshot(svc, "contacts", nullptr, 0, &buf) == AP_OK);
    {
        const Json contacts = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        CHECK(contacts.empty());
    }

    // 4. Scratchpad revisions snapshot.
    const std::string pad_id_hex = "102030405060708090a0b0c0d0e0f001";
    for (int i = 1; i <= 2; ++i) {
        const std::string p = Json{
            {"conversation_id", conv_id_hex},
            {"pad_id", pad_id_hex},
            {"title", "Poznamky"},
            {"body", "Revize " + std::to_string(i)},
        }.dump();
        REQUIRE(apchat_v2_dispatch_intent(svc, "scratchpad_commit", p.data(), p.size(), nullptr) == AP_OK);
    }
    {
        const std::string p = Json{{"conversation_id", conv_id_hex}, {"pad_id", pad_id_hex}}.dump();
        REQUIRE(apchat_v2_snapshot(svc, "scratchpad_revisions", p.data(), p.size(), &buf) == AP_OK);
        const Json revs = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        REQUIRE(revs.is_array());
        CHECK(revs.size() == 2);
    }

    // 5. blob_progress snapshot pro neznamy blob vraci found=false.
    {
        const std::string p = Json{{"blob_id", fake_blob_hex}}.dump();
        REQUIRE(apchat_v2_snapshot(svc, "blob_progress", p.data(), p.size(), &buf) == AP_OK);
        const Json prog = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        CHECK(prog["found"].get<bool>() == false);
    }

    // 6. Snapshot("self") vraci dropped_events > 0 (fronta ma limit 2, vygenerovali jsme vice udalosti bez drainu).
    REQUIRE(apchat_v2_snapshot(svc, "self", nullptr, 0, &buf) == AP_OK);
    const Json self_j = parseBuf(buf);
    apchat_v2_buffer_free(&buf);
    CHECK(self_j["dropped_events"].get<uint64_t>() > 0);
    const std::string self_conv_id = self_j["self_conversation_id"].get<std::string>();
    REQUIRE(self_conv_id.size() == 32);

    // 7. Reminders: offer -> accept -> tick -> snooze -> snapshot("reminders") -> ack.
    std::string reminder_id_hex;
    {
        const std::string p = Json{
            {"conversation_id", self_conv_id},
            {"fire_at_ms", 100000},
            {"text", "Vypit caj"},
            {"now_ms", 50000},
        }.dump();
        REQUIRE(apchat_v2_dispatch_intent(svc, "reminder_offer", p.data(), p.size(), &buf) == AP_OK);
        const Json r = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        CHECK(r["state"].get<std::string>() == "pending");
        reminder_id_hex = r["reminder_id"].get<std::string>();
        REQUIRE(reminder_id_hex.size() == 32);
    }
    {
        const std::string p = Json{
            {"conversation_id", self_conv_id},
            {"reminder_id", reminder_id_hex},
            {"now_ms", 51000},
        }.dump();
        REQUIRE(apchat_v2_dispatch_intent(svc, "reminder_accept", p.data(), p.size(), &buf) == AP_OK);
        const Json r = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        CHECK(r["state"].get<std::string>() == "accepted");
    }
    {
        const std::string p = Json{{"now_ms", 100000}}.dump();
        REQUIRE(apchat_v2_dispatch_intent(svc, "reminder_tick", p.data(), p.size(), &buf) == AP_OK);
        const Json t = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        CHECK(t["ringing_count"].get<size_t>() == 1);
        CHECK(t["next_active_reminder"]["state"].get<std::string>() == "ringing");
    }
    {
        const std::string p = Json{
            {"conversation_id", self_conv_id},
            {"reminder_id", reminder_id_hex},
            {"now_ms", 100000},
            {"snooze_ms", 60000},
        }.dump();
        REQUIRE(apchat_v2_dispatch_intent(svc, "reminder_snooze", p.data(), p.size(), &buf) == AP_OK);
        const Json sn = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        CHECK(sn["snoozed"].get<bool>() == true);
        CHECK(sn["next_active_reminder"]["state"].get<std::string>() == "accepted");
        CHECK(sn["next_active_reminder"]["fire_at_ms"].get<uint64_t>() == 160000);
    }
    {
        const std::string p = Json{{"conversation_id", self_conv_id}}.dump();
        REQUIRE(apchat_v2_snapshot(svc, "reminders", p.data(), p.size(), &buf) == AP_OK);
        const Json snap = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        REQUIRE(snap["reminders"].size() == 1);
        CHECK(snap["next_active_reminder"]["reminder_id"].get<std::string>() == reminder_id_hex);
    }
    {
        const std::string p = Json{
            {"conversation_id", self_conv_id},
            {"reminder_id", reminder_id_hex},
            {"now_ms", 160000},
        }.dump();
        REQUIRE(apchat_v2_dispatch_intent(svc, "reminder_ack", p.data(), p.size(), &buf) == AP_OK);
        const Json r = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        CHECK(r["state"].get<std::string>() == "acknowledged");
    }

    // 8. Invite: invite_create -> 41zn. Crockford Base32 + box_a -> invite_verify + safety_code 64-hex.
    {
        const std::string p = Json{{"name", "Jan"}}.dump();
        REQUIRE(apchat_v2_dispatch_intent(svc, "invite_create", p.data(), p.size(), &buf) == AP_OK);
        const Json inv = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        const std::string code      = inv["code"].get<std::string>();
        const std::string box_a_hex = inv["box_a_hex"].get<std::string>();
        size_t alnum_count = 0;
        for (char c : code) {
            if (c != '-' && c != ' ') ++alnum_count;
        }
        CHECK(alnum_count == 41);
        CHECK(!box_a_hex.empty());

        const std::string vp = Json{{"code", code}, {"box_a_hex", box_a_hex}}.dump();
        REQUIRE(apchat_v2_dispatch_intent(svc, "invite_verify", vp.data(), vp.size(), &buf) == AP_OK);
        const Json ver = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        CHECK(ver["valid"].get<bool>() == true);
        CHECK(ver["name"].get<std::string>() == "Jan");
        CHECK(ver["safety_code_hex"].get<std::string>().size() == 64);
    }

    // 9. H-05: VoIP hovory jsou ciste odlozeny do v1.1 (APCHAT_V2_ERR_UNSUPPORTED + error_domain="call", subcode="deferred_v1_1").
    REQUIRE(apchat_v2_snapshot(svc, "call_state", nullptr, 0, &buf) == AP_OK);
    {
        const Json cs = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        CHECK(cs["state"].get<std::string>() == "idle");
        CHECK(cs["call_id"].is_null());
    }
    {
        const std::string p = Json{
            {"conversation_id", conv_id_hex},
            {"audio_profile", "music_opus_hq"},
            {"video_enabled", true},
        }.dump();
        CHECK(apchat_v2_dispatch_intent(svc, "call_start", p.data(), p.size(), &buf) == APCHAT_V2_ERR_UNSUPPORTED);
        CHECK(buf.data == nullptr);

        ap_buffer err_buf{nullptr, 0};
        REQUIRE(apchat_v2_last_error_json(&err_buf) == AP_OK);
        const Json err_j = parseBuf(err_buf);
        apchat_v2_buffer_free(&err_buf);
        CHECK(err_j["error_domain"].get<std::string>() == "call");
        CHECK(err_j["subcode"].get<std::string>() == "deferred_v1_1");

        CHECK(apchat_v2_call_start(svc, p.data(), p.size(), &buf) == APCHAT_V2_ERR_UNSUPPORTED);
        CHECK(apchat_v2_call_accept(svc, p.data(), p.size(), &buf) == APCHAT_V2_ERR_UNSUPPORTED);
        CHECK(apchat_v2_call_mode(svc, p.data(), p.size(), &buf) == APCHAT_V2_ERR_UNSUPPORTED);
        CHECK(apchat_v2_call_hangup(svc, nullptr, 0, &buf) == APCHAT_V2_ERR_UNSUPPORTED);
        CHECK(apchat_v2_dispatch_intent(svc, "call_hangup", nullptr, 0, &buf) == APCHAT_V2_ERR_UNSUPPORTED);
    }
    REQUIRE(apchat_v2_snapshot(svc, "call_state", nullptr, 0, &buf) == AP_OK);
    {
        const Json cs = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        CHECK(cs["state"].get<std::string>() == "idle");
    }

    // 10. Zavrena sluzba musi odmitnout blob_reader_open.
    CHECK(apchat_v2_close(svc) == AP_OK);
    CHECK(apchat_v2_blob_reader_open(svc, fake_blob_hex.c_str(), &missing_reader) == AP_IO);
    apchat_v2_free(svc);
}

namespace {

struct MockHwKeysCtx {
    std::unique_ptr<ithaca::crypto::SoftwareDeviceKeys> keys;
    std::atomic<int>                                    delete_calls{0};
    std::atomic<int>                                    destroy_calls{0};
};

int32_t mockSigningPub(void* ud, uint8_t* out_pub, size_t out_cap) {
    if (out_cap < 65) return AP_INVALID_ARGUMENT;
    auto* ctx = static_cast<MockHwKeysCtx*>(ud);
    const auto pub = ctx->keys->signingPublicKey();
    std::memcpy(out_pub, pub.data(), 65);
    return AP_OK;
}

int32_t mockAgreePub(void* ud, uint8_t* out_pub, size_t out_cap) {
    if (out_cap < 65) return AP_INVALID_ARGUMENT;
    auto* ctx = static_cast<MockHwKeysCtx*>(ud);
    const auto pub = ctx->keys->keyAgreementPublicKey();
    std::memcpy(out_pub, pub.data(), 65);
    return AP_OK;
}

int32_t mockSign(void* ud, const uint8_t* msg, size_t msg_len, uint8_t* out_sig, size_t out_cap) {
    if (out_cap < 64) return AP_INVALID_ARGUMENT;
    auto* ctx = static_cast<MockHwKeysCtx*>(ud);
    auto sig = ctx->keys->sign(ithaca::crypto::ByteView(msg, msg_len));
    if (!sig.ok()) return AP_INTERNAL;
    std::memcpy(out_sig, sig.value().data(), 64);
    return AP_OK;
}

int32_t mockAgree(void* ud, const uint8_t* peer_pub, size_t peer_len, uint8_t* out_shared, size_t out_cap) {
    if (peer_len != 65 || out_cap < 32) return AP_INVALID_ARGUMENT;
    auto* ctx = static_cast<MockHwKeysCtx*>(ud);
    auto sh = ctx->keys->agree(ithaca::crypto::ByteView(peer_pub, peer_len));
    if (!sh.ok()) return AP_INTERNAL;
    std::memcpy(out_shared, sh.value().data(), 32);
    return AP_OK;
}

int32_t mockDeleteKeys(void* ud) {
    auto* ctx = static_cast<MockHwKeysCtx*>(ud);
    ctx->delete_calls.fetch_add(1, std::memory_order_relaxed);
    return AP_OK;
}

void mockDestroy(void* ud) {
    auto* ctx = static_cast<MockHwKeysCtx*>(ud);
    ctx->destroy_calls.fetch_add(1, std::memory_order_relaxed);
}

std::vector<uint8_t> raw64ToDer(const ithaca::crypto::P256Signature& sig) {
    auto encodeInt = [](std::span<const uint8_t> s) {
        size_t start = 0;
        while (start + 1 < s.size() && s[start] == 0) ++start;
        std::vector<uint8_t> v;
        v.push_back(0x02);
        const bool need_pad = (s[start] & 0x80u) != 0;
        const size_t len = (s.size() - start) + (need_pad ? 1 : 0);
        v.push_back(static_cast<uint8_t>(len));
        if (need_pad) v.push_back(0x00);
        v.insert(v.end(), s.begin() + static_cast<std::ptrdiff_t>(start), s.end());
        return v;
    };
    const auto r_der = encodeInt(std::span<const uint8_t>(sig.data(), 32));
    const auto s_der = encodeInt(std::span<const uint8_t>(sig.data() + 32, 32));
    std::vector<uint8_t> seq;
    seq.push_back(0x30);
    seq.push_back(static_cast<uint8_t>(r_der.size() + s_der.size()));
    seq.insert(seq.end(), r_der.begin(), r_der.end());
    seq.insert(seq.end(), s_der.begin(), s_der.end());
    return seq;
}

}  // namespace

TEST_CASE("v2_c_api: REV-CRIT-09 apchat_v2_open_with_keys, apchat_v2_p256_der_to_raw64, gateway/devices snapshot a JSON limity") {
    // 1. apchat_v2_p256_der_to_raw64
    auto kp = ithaca::crypto::p256GenerateKeyPair();
    REQUIRE(kp.ok());
    const uint8_t msg[] = {'t', 'e', 's', 't'};
    auto raw_sig = ithaca::crypto::p256Sign(kp.value().private_key.view(), msg);
    REQUIRE(raw_sig.ok());
    const auto der = raw64ToDer(raw_sig.value());

    ap_buffer raw_out{nullptr, 0};
    REQUIRE(apchat_v2_p256_der_to_raw64(der.data(), der.size(), &raw_out) == AP_OK);
    REQUIRE(raw_out.size == 64);
    ithaca::crypto::P256Signature conv_sig{};
    std::memcpy(conv_sig.data(), raw_out.data, 64);
    apchat_v2_buffer_free(&raw_out);
    CHECK(ithaca::crypto::p256Verify(kp.value().public_key, msg, conv_sig).ok());
    CHECK(apchat_v2_p256_der_to_raw64(nullptr, 10, &raw_out) == AP_INVALID_ARGUMENT);

    // 2. apchat_v2_open_with_keys: pri selhani open NESMI zavolat destroy(user_data)!
    MockHwKeysCtx hw;
    hw.keys = ithaca::crypto::SoftwareDeviceKeys::generate().take();

    ap_device_keys_callbacks cbs{};
    cbs.user_data            = &hw;
    cbs.signing_public_key   = &mockSigningPub;
    cbs.agreement_public_key = &mockAgreePub;
    cbs.sign                 = &mockSign;
    cbs.agree                = &mockAgree;
    cbs.delete_keys          = &mockDeleteKeys;
    cbs.destroy              = &mockDestroy;

    apchat_v2_service* failed_svc = nullptr;
    const std::string bad_cfg = "{invalid-json";
    CHECK(apchat_v2_open_with_keys(bad_cfg.data(), bad_cfg.size(), &cbs, &failed_svc) == AP_INVALID_ARGUMENT);
    CHECK(failed_svc == nullptr);
    CHECK(hw.destroy_calls.load() == 0);  // NIKDY nevolat destroy pri chybe open!

    // Chybny master_key_hex (selhani uvnitr open po validaci callbacku) -> take NESMI zavolat destroy!
    const std::string bad_mk_cfg = Json{{"store_dir", "/tmp"}, {"master_key_hex", "1234"}}.dump();
    CHECK(apchat_v2_open_with_keys(bad_mk_cfg.data(), bad_mk_cfg.size(), &cbs, &failed_svc) == AP_INVALID_ARGUMENT);
    CHECK(hw.destroy_calls.load() == 0);

    // 3. Uspesny apchat_v2_open_with_keys + zivy IthacaTransportAdapter (profile_dir) + gateway/devices snapshot + wipe + destroy pri free.
    TempDir store_dir;
    TempDir prof_dir;
    const std::string ok_cfg = Json{
        {"store_dir", store_dir.path.string()},
        {"profile_dir", prof_dir.path.string()},
        {"primary_relay", "relay.example.test:443"},
        {"master_key_hex", std::string(64, 'a')},
    }.dump();

    apchat_v2_service* svc = nullptr;
    REQUIRE(apchat_v2_open_with_keys(ok_cfg.data(), ok_cfg.size(), &cbs, &svc) == AP_OK);
    REQUIRE(svc != nullptr);
    CHECK(hw.destroy_calls.load() == 0);

    ap_buffer buf{nullptr, 0};
    REQUIRE(apchat_v2_snapshot(svc, "gateway", nullptr, 0, &buf) == AP_OK);
    const Json gw = parseBuf(buf);
    apchat_v2_buffer_free(&buf);
    CHECK(gw["has_transport"].get<bool>() == true);
    CHECK(gw["relay"].get<std::string>() == "relay.example.test:443");
    CHECK(gw["self_device_id"].get<std::string>().size() == 64);

    REQUIRE(apchat_v2_snapshot(svc, "devices", nullptr, 0, &buf) == AP_OK);
    const Json devs = parseBuf(buf);
    apchat_v2_buffer_free(&buf);
    CHECK(devs.is_array());

    // JSON limity: velikost > 262144 B a hloubka > 32 musi selhat PRED Json::parse!
    const std::string huge_json(262145, ' ');
    CHECK(apchat_v2_dispatch_intent(svc, "send_text", huge_json.data(), huge_json.size(), &buf) == AP_INVALID_ARGUMENT);

    std::string deep_json;
    for (int i = 0; i < 40; ++i) deep_json += "{\"a\":";
    deep_json += "1";
    for (int i = 0; i < 40; ++i) deep_json += "}";
    CHECK(apchat_v2_dispatch_intent(svc, "send_text", deep_json.data(), deep_json.size(), &buf) == AP_INVALID_ARGUMENT);

    // wipe_device zavola hw_keys->delete_keys, a apchat_v2_free zavola hw_keys->destroy presne jednou!
    REQUIRE(apchat_v2_wipe_device(svc) == AP_OK);
    CHECK(hw.delete_calls.load() == 1);
    CHECK(hw.destroy_calls.load() == 0);
    apchat_v2_free(svc);
    CHECK(hw.destroy_calls.load() == 1);
}

TEST_CASE("v2_c_api: C-03 kanonicke invite URI, H-12 zakaz key_verified bypassu, H-01/H-16/M-31/M-49 gateway_configure & status_json") {
    TempDir dir_a, prof_a;
    TempDir dir_b, prof_b;

    const std::string cfg_a = Json{
        {"store_dir", dir_a.path.string()},
        {"profile_dir", prof_a.path.string()},
        {"master_key_hex", std::string(64, '1')},
        {"allow_software_keys_for_tests", true},
        {"primary_relay", "relay.autumnpartials.test:443"},
    }.dump();
    const std::string cfg_b = Json{
        {"store_dir", dir_b.path.string()},
        {"profile_dir", prof_b.path.string()},
        {"master_key_hex", std::string(64, '2')},
        {"allow_software_keys_for_tests", true},
        {"primary_relay", "relay.autumnpartials.test:443"},
    }.dump();

    apchat_v2_service* svc_a = nullptr;
    apchat_v2_service* svc_b = nullptr;
    REQUIRE(apchat_v2_open(cfg_a.data(), cfg_a.size(), &svc_a) == AP_OK);
    REQUIRE(apchat_v2_open(cfg_b.data(), cfg_b.size(), &svc_b) == AP_OK);

    // 1. C-03: apchat_v2_invite_create -> apchat_v2_invite_parse -> apchat_v2_invite_accept (plne URI!) -> apchat_v2_invite_complete.
    ap_buffer buf{nullptr, 0};
    REQUIRE(apchat_v2_invite_create(svc_a, "Alice", &buf) == AP_OK);
    const Json created = parseBuf(buf);
    apchat_v2_buffer_free(&buf);

    const std::string uri        = created["uri"].get<std::string>();
    const std::string code       = created["code"].get<std::string>();
    const std::string handle_hex = created["handle_hex"].get<std::string>();
    const std::string box_a_hex  = created["box_a_hex"].get<std::string>();
    CHECK(uri.rfind("apchat://invite/v2/", 0) == 0);
    CHECK(uri.size() == 19 + 41);

    REQUIRE(apchat_v2_invite_parse(uri.c_str(), &buf) == AP_OK);
    const Json parsed_uri = parseBuf(buf);
    apchat_v2_buffer_free(&buf);
    CHECK(parsed_uri["valid"].get<bool>() == true);
    CHECK(parsed_uri["uri"].get<std::string>() == uri);
    CHECK(parsed_uri["handle_hex"].get<std::string>() == handle_hex);

    // Bare 41-char code s pomlckami vrati identicke kanonicke URI, kdezto spatne schema selze se strukturovanou chybou.
    REQUIRE(apchat_v2_invite_parse(code.c_str(), &buf) == AP_OK);
    const Json parsed_bare = parseBuf(buf);
    apchat_v2_buffer_free(&buf);
    CHECK(parsed_bare["uri"].get<std::string>() == uri);

    CHECK(apchat_v2_invite_parse("https://evil.example/invite", &buf) == AP_FORMAT);
    ap_buffer err_buf{nullptr, 0};
    REQUIRE(apchat_v2_last_error_json(&err_buf) == AP_OK);
    const Json parse_err = parseBuf(err_buf);
    apchat_v2_buffer_free(&err_buf);
    CHECK(parse_err["error_domain"].get<std::string>() == "invite");

    REQUIRE(apchat_v2_invite_accept(svc_b, uri.c_str(), box_a_hex.c_str(), "Bob", &buf) == AP_OK);
    const Json accepted = parseBuf(buf);
    apchat_v2_buffer_free(&buf);
    const std::string box_b_hex  = accepted["box_b_hex"].get<std::string>();
    const std::string safety_bob = accepted["safety_code"].get<std::string>();

    REQUIRE(apchat_v2_invite_complete(svc_a, handle_hex.c_str(), box_b_hex.c_str(), &buf) == AP_OK);
    const Json completed_a = parseBuf(buf);
    apchat_v2_buffer_free(&buf);
    const std::string bob_fp     = completed_a["user_fp"].get<std::string>();
    const std::string safety_ali = completed_a["safety_code"].get<std::string>();
    CHECK(safety_ali == safety_bob);

    // 2. H-12: Pokus podstrcit "key_verified": true pres apchat_v2_upsert_contact MUSI byt vynucen na false!
    const std::string spoof_fp = std::string(64, 'e');
    const std::string spoof_contact = Json{
        {"user_fp", spoof_fp},
        {"display_name", "Mallory"},
        {"key_verified", true},
    }.dump();
    REQUIRE(apchat_v2_upsert_contact(svc_a, spoof_contact.data(), spoof_contact.size()) == AP_OK);

    // Pokus overit safety_code na nesparovanem kontaktu Mallory (bez kryptografickeho SignedDeviceList) MUSI selhat!
    CHECK(apchat_v2_verify_contact_safety_code(svc_a, spoof_fp.c_str(), "") != AP_OK);

    REQUIRE(apchat_v2_snapshot(svc_a, "contacts", nullptr, 0, &buf) == AP_OK);
    {
        const Json contacts = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        bool saw_mallory_unverified = false;
        bool saw_bob_unverified     = false;
        for (const auto& c : contacts) {
            if (c["user_fp"] == spoof_fp) {
                CHECK(c["key_verified"].get<bool>() == false);
                saw_mallory_unverified = true;
            }
            if (c["user_fp"] == bob_fp) {
                // Pred explicitnim potvrzenim safety_code zustava i sparovany kontakt key_verified == false!
                CHECK(c["key_verified"].get<bool>() == false);
                saw_bob_unverified = true;
            }
        }
        CHECK(saw_mallory_unverified);
        CHECK(saw_bob_unverified);
    }

    // Spatny bezpecnostni kod MUSI selhat fail-closed!
    CHECK(apchat_v2_verify_contact_safety_code(svc_a, bob_fp.c_str(), std::string(64, '0').c_str()) == AP_VERIFICATION_FAILED);

    // Spravny bezpecnostni kod po kryptografickem sparovani povysi Boba na key_verified == true,
    // a nasledny upsert_contact(display_name="Bob Kamarad") nesmi zrusit jiz overeny stav stejneho klice!
    REQUIRE(apchat_v2_verify_contact_safety_code(svc_a, bob_fp.c_str(), safety_ali.c_str()) == AP_OK);
    const std::string rename_bob = Json{
        {"user_fp", bob_fp},
        {"display_name", "Bob Kamarad"},
        {"key_verified", false},
    }.dump();
    REQUIRE(apchat_v2_upsert_contact(svc_a, rename_bob.data(), rename_bob.size()) == AP_OK);

    REQUIRE(apchat_v2_snapshot(svc_a, "contacts", nullptr, 0, &buf) == AP_OK);
    {
        const Json contacts = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        bool found_verified_bob = false;
        for (const auto& c : contacts) {
            if (c["user_fp"] == bob_fp) {
                CHECK(c["display_name"].get<std::string>() == "Bob Kamarad");
                CHECK(c["key_verified"].get<bool>() == true);
                found_verified_bob = true;
            }
        }
        CHECK(found_verified_bob);
    }

    // 3. H-01 / H-16 / M-31 / M-49: apchat_v2_gateway_configure (prazdny DNS TXT pin i rucni 64-hex Pokrocile pin + secondary_relay) + apchat_v2_status_json + apchat_v2_list_account_devices.
    const std::string gw_dns_cfg = Json{
        {"primary_relay", "chat.example.org:443"},
        {"primary_service_key_hex", ""},
        {"secondary_relay", "backup.example.org:443"},
    }.dump();
    REQUIRE(apchat_v2_gateway_configure(svc_a, gw_dns_cfg.data(), gw_dns_cfg.size(), &buf) == AP_OK);
    {
        const Json st = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        CHECK(st["relay"].get<std::string>() == "chat.example.org:443");
        CHECK(st["secondary_relay"].get<std::string>() == "backup.example.org:443");
        CHECK(st.contains("gateway_state"));
        CHECK(st.contains("primary_pin_mismatch"));
    }

    const std::string manual_pin = std::string(64, 'b');
    const std::string gw_manual_cfg = Json{
        {"primary_relay", "chat.example.org:443"},
        {"primary_service_key_hex", manual_pin},
    }.dump();
    REQUIRE(apchat_v2_gateway_configure(svc_a, gw_manual_cfg.data(), gw_manual_cfg.size(), &buf) == AP_OK);
    apchat_v2_buffer_free(&buf);

    REQUIRE(apchat_v2_status_json(svc_a, &buf) == AP_OK);
    {
        const Json st = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        CHECK(st["has_transport"].get<bool>() == true);
        CHECK(st["primary_service_key_hex"].get<std::string>() == manual_pin);
    }

    REQUIRE(apchat_v2_list_account_devices(svc_a, &buf) == AP_OK);
    {
        const Json devs = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        CHECK(devs.is_array());
    }

    apchat_v2_close(svc_a);
    apchat_v2_close(svc_b);
    apchat_v2_free(svc_a);
    apchat_v2_free(svc_b);
}

TEST_CASE("v2_c_api: C-07 PlatformDeviceKeys + PlatformSecretStore bez plaintext klicu a 100% uklid OS Keychain po wipe_device") {
    TempDir store_dir;
    TempDir prof_dir;

    const std::string store_path = store_dir.path.string();
    const std::string prof_path  = prof_dir.path.string();

    const auto store_id = ithaca::crypto::PlatformDeviceKeys::profileIdFromDirectory(store_path);
    const auto prof_id  = ithaca::crypto::PlatformDeviceKeys::profileIdFromDirectory(prof_path);
    REQUIRE(store_id.ok());
    REQUIRE(prof_id.ok());
    const std::string secret_account = "store-master-key:" + store_id.value();

    // Striktne garantovany RAII uklid OS Keychain polozek i v pripade selhani libovolneho assertu!
    struct KeychainCleanupGuard {
        std::string store_path;
        std::string secret_account;
        std::string prof_path;
        std::string prof_id;
        ~KeychainCleanupGuard() {
            (void)ithaca::crypto::PlatformSecretStore::deleteSecret(
                "com.autumnpartials.apchat", secret_account, store_path);
            ithaca::crypto::PlatformDeviceKeys::Options opts;
            opts.service_name          = "com.autumnpartials.apchat";
            opts.account_or_profile_id = prof_id;
            opts.metadata_dir          = prof_path;
            (void)ithaca::crypto::PlatformDeviceKeys::deleteKeys(opts);
        }
    } guard{store_path, secret_account, prof_path, prof_id.value()};

    // Vynechan master_key_hex a allow_software_keys_for_tests == false (vychozi produkcni chovani!).
    const std::string prod_cfg = Json{
        {"store_dir", store_path},
        {"profile_dir", prof_path},
    }.dump();

    std::string first_device_id;
    std::string self_conv_id;

    // 1. Prvni otevreni vytvori master_key v PlatformSecretStore a DeviceKeys v PlatformDeviceKeys.
    {
        apchat_v2_service* svc = nullptr;
        const int rc = apchat_v2_open(prod_cfg.data(), prod_cfg.size(), &svc);
        REQUIRE(rc == AP_OK);
        REQUIRE(svc != nullptr);

        ap_buffer buf{nullptr, 0};
        REQUIRE(apchat_v2_snapshot(svc, "self", nullptr, 0, &buf) == AP_OK);
        const Json self_j = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        first_device_id = self_j["device_id"].get<std::string>();
        self_conv_id    = self_j["self_conversation_id"].get<std::string>();
        REQUIRE(first_device_id.size() == 64);

        const std::string send_p = Json{
            {"conversation_id", self_conv_id},
            {"text", "Chraneno OS Keychainem"},
        }.dump();
        REQUIRE(apchat_v2_dispatch_intent(svc, "send_text", send_p.data(), send_p.size(), nullptr) == AP_OK);

        // Na disku NESMI existovat plaintext apchat_v2.device_keys ani master_key soubor!
        CHECK_FALSE(fs::exists(prof_dir.path / "apchat_v2.device_keys"));
        CHECK_FALSE(fs::exists(prof_dir.path / "ap.device_keys"));

        REQUIRE(apchat_v2_close(svc) == AP_OK);
        apchat_v2_free(svc);
    }

    // 2. Druhe otevreni nacte stejny master_key a stejne DeviceKeys z OS Keychainu!
    {
        apchat_v2_service* svc = nullptr;
        REQUIRE(apchat_v2_open(prod_cfg.data(), prod_cfg.size(), &svc) == AP_OK);

        ap_buffer buf{nullptr, 0};
        REQUIRE(apchat_v2_snapshot(svc, "self", nullptr, 0, &buf) == AP_OK);
        const Json self_j = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        CHECK(self_j["device_id"].get<std::string>() == first_device_id);

        const std::string hist_p = Json{{"conversation_id", self_conv_id}, {"limit", 10}}.dump();
        REQUIRE(apchat_v2_snapshot(svc, "history", hist_p.data(), hist_p.size(), &buf) == AP_OK);
        const Json hist = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        REQUIRE(hist["messages"].size() == 1);
        CHECK(hist["messages"][0]["text"].get<std::string>() == "Chraneno OS Keychainem");

        // 3. apchat_v2_wipe_device skartuje DB, bloby, profil a NAKONEC smaze oba zaznamy z OS Keychainu!
        REQUIRE(apchat_v2_wipe_device(svc) == AP_OK);
        apchat_v2_free(svc);
    }

    // Overeni, ze v OS Keychainu nezustal ani master_key, ani DeviceKeys!
    auto sec_after = ithaca::crypto::PlatformSecretStore::loadSecret(
        "com.autumnpartials.apchat", secret_account, store_path);
    CHECK_FALSE(sec_after.ok());
    CHECK(sec_after.error().code == ithaca::ErrorCode::NotFound);

    ithaca::crypto::PlatformDeviceKeys::Options probe_opts;
    probe_opts.service_name          = "com.autumnpartials.apchat";
    probe_opts.account_or_profile_id = prof_id.value();
    probe_opts.metadata_dir          = prof_path;
    probe_opts.create_if_missing     = false;
    probe_opts.allow_software_fallback = false;
    auto dk_after = ithaca::crypto::PlatformDeviceKeys::open(probe_opts);
    CHECK_FALSE(dk_after.ok());
    CHECK(dk_after.error().code == ithaca::ErrorCode::NotFound);
}
