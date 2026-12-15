// @component apchat-tests
// @purpose   Pomocnici testu apchat: docasna slozka, nacteni zlatych vektoru z tests/fixtures, hex.
// @depends   io, apssh_codec
//
// Testy nepisou mimo docasnou slozku; vektory se jen ctou.
#pragma once

#include <doctest.h>

#include <ithaca/apssh/codec/text.h>
#include <ithaca/io/json_file.h>
#include <ithaca/io/native_vfs.h>

#include <array>
#include <atomic>
#include <concepts>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <span>
#include <string>
#include <system_error>
#include <vector>

#if defined(_WIN32)
#  include <process.h>
#else
#  include <unistd.h>
#endif

namespace test_support {

// Slozka <temp>/apchat-test-<tag>-<pid>-<n>; existuje po dobu zivota objektu.
struct TempDir {
    std::filesystem::path path;

    explicit TempDir(const std::string& tag) {
        static std::atomic<int> counter{0};
#if defined(_WIN32)
        const int pid = _getpid();
#else
        const int pid = static_cast<int>(getpid());
#endif
        path = std::filesystem::temp_directory_path() /
               ("apchat-test-" + tag + "-" + std::to_string(pid) + "-" + std::to_string(counter.fetch_add(1)));
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::create_directories(path, ec);
    }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;

    std::string str() const { return path.string(); }
    std::string file(const std::string& name) const { return (path / name).string(); }
};

}  // namespace test_support

namespace apssh_test {

inline ithaca::io::Json loadFixture(const std::string& name) {
    ithaca::io::Vfs& vfs = ithaca::io::nativeVfs();
    ithaca::Result<ithaca::io::Json> json = ithaca::io::readJson(vfs, vfs.join(APCHAT_TEST_FIXTURE_DIR, name));
    REQUIRE_MESSAGE(json.ok(), "fixture " << name << ": " << ithaca::errorText(json.error()));
    return json.take();
}

inline std::vector<uint8_t> hexBytes(const std::string& hex) {
    ithaca::Result<std::vector<uint8_t>> bytes = ithaca::apssh::codec::fromHex(hex);
    REQUIRE(bytes.ok());
    return bytes.take();
}
inline std::vector<uint8_t> hexBytes(const char* hex) { return hexBytes(std::string(hex)); }

template <std::same_as<ithaca::io::Json> JsonValue>
std::vector<uint8_t> hexBytes(const JsonValue& value) {
    REQUIRE(value.is_string());
    return hexBytes(value.template get<std::string>());
}

template <size_t N>
std::array<uint8_t, N> hexArray(const ithaca::io::Json& value) {
    const std::vector<uint8_t> bytes = hexBytes(value);
    REQUIRE(bytes.size() == N);
    std::array<uint8_t, N> out{};
    std::memcpy(out.data(), bytes.data(), N);
    return out;
}

inline std::string toHex(std::span<const uint8_t> bytes) { return ithaca::apssh::codec::toHexLower(bytes); }

}  // namespace apssh_test
