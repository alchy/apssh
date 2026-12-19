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
