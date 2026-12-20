// @component apchat_protocol_v2
// @purpose   C++20 UTF-8 <-> std::filesystem::path konverze pro Windows (UTF-16 wchar_t) i POSIX bez zavislosti na vrstve util.
// @depends   core
// @thread    any
#pragma once

#include <filesystem>
#include <string>
#include <string_view>

namespace apchat::v2 {

inline std::filesystem::path v2Utf8Path(std::string_view utf8) {
    return std::filesystem::path(
        std::u8string_view(reinterpret_cast<const char8_t*>(utf8.data()), utf8.size()));
}

inline std::string v2PathToUtf8(const std::filesystem::path& p) {
    const std::u8string u8 = p.u8string();
    return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

}  // namespace apchat::v2
