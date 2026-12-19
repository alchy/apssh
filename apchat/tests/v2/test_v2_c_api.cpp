// @component apchat-tests
// @purpose   Unit testy stabilniho C ABI v2 (apchat_c_v2.h): open, wake callback, dispatch_intent, drain_events, snapshot, streamovany blob_import_fd, blob_reader_read_at a (NULL, size>0) -> AP_INVALID_ARGUMENT.
// @depends   ap_c, apchat_c_v2
// @thread    test
#include <apchat/v2/apchat_c_v2.h>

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

    // 9. CallEngine: snapshot("call_state") -> call_start -> call_hangup.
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
        REQUIRE(apchat_v2_dispatch_intent(svc, "call_start", p.data(), p.size(), &buf) == AP_OK);
        const Json cs = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        CHECK(cs["state"].get<std::string>() == "outgoing_ringing");
        CHECK(cs["audio_profile"].get<std::string>() == "music_opus_hq");
        CHECK(cs["video_enabled"].get<bool>() == true);
        CHECK(cs["call_id"].get<std::string>().size() == 32);
    }
    REQUIRE(apchat_v2_dispatch_intent(svc, "call_hangup", nullptr, 0, &buf) == AP_OK);
    {
        const Json cs = parseBuf(buf);
        apchat_v2_buffer_free(&buf);
        CHECK(cs["state"].get<std::string>() == "ended");
    }

    // 10. Zavrena sluzba musi odmitnout blob_reader_open.
    CHECK(apchat_v2_close(svc) == AP_OK);
    CHECK(apchat_v2_blob_reader_open(svc, fake_blob_hex.c_str(), &missing_reader) == AP_IO);
    apchat_v2_free(svc);
}
