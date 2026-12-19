// @component apchat_protocol_v2
// @purpose   Implementace klasifikace medii, bounds-checked EXIF/GPS stripperu JPEG/PNG a sanitizace nazvu souboru.
// @depends   core
// @thread    any
#include <apchat/v2/media_guard.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>

namespace apchat::v2 {
namespace {

constexpr uint8_t kPngSignature[8] = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};

bool equalsFourCC(std::span<const uint8_t> s, const char (&fourcc)[5]) noexcept {
    if (s.size() < 4) return false;
    return s[0] == static_cast<uint8_t>(fourcc[0]) && s[1] == static_cast<uint8_t>(fourcc[1]) &&
           s[2] == static_cast<uint8_t>(fourcc[2]) && s[3] == static_cast<uint8_t>(fourcc[3]);
}

uint32_t readBe32(std::span<const uint8_t> s) noexcept {
    return (static_cast<uint32_t>(s[0]) << 24) | (static_cast<uint32_t>(s[1]) << 16) |
           (static_cast<uint32_t>(s[2]) << 8) | static_cast<uint32_t>(s[3]);
}

uint16_t readBe16(std::span<const uint8_t> s) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(s[0]) << 8) | static_cast<uint16_t>(s[1]));
}

// IEEE 802.3 CRC-32 (PNG specifikace).
uint32_t pngCrc32(std::span<const uint8_t> data) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (const uint8_t byte : data) {
        crc ^= byte;
        for (int bit = 0; bit < 8; ++bit) {
            const uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

bool isMetadataPngChunk(std::span<const uint8_t> type) noexcept {
    return equalsFourCC(type, "eXIf") || equalsFourCC(type, "tEXt") || equalsFourCC(type, "zTXt") ||
           equalsFourCC(type, "iTXt") || equalsFourCC(type, "tIME");
}

bool isWindowsReservedStem(std::string_view stem) noexcept {
    std::string upper;
    upper.reserve(stem.size());
    for (const char ch : stem) {
        upper.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(ch))));
    }
    if (upper == "CON" || upper == "PRN" || upper == "AUX" || upper == "NUL") return true;
    if (upper.size() == 4 && (upper.starts_with("COM") || upper.starts_with("LPT"))) {
        return upper[3] >= '1' && upper[3] <= '9';
    }
    return false;
}

}  // namespace

const char* mediaKindName(MediaKind kind) noexcept {
    switch (kind) {
        case MediaKind::File: return "file";
        case MediaKind::Jpeg: return "jpeg";
        case MediaKind::Png:  return "png";
        case MediaKind::WebP: return "webp";
        case MediaKind::Heic: return "heic";
        case MediaKind::Mp4:  return "mp4";
    }
    return "file";
}

const char* mediaKindMime(MediaKind kind) noexcept {
    switch (kind) {
        case MediaKind::File: return "application/octet-stream";
        case MediaKind::Jpeg: return "image/jpeg";
        case MediaKind::Png:  return "image/png";
        case MediaKind::WebP: return "image/webp";
        case MediaKind::Heic: return "image/heic";
        case MediaKind::Mp4:  return "video/mp4";
    }
    return "application/octet-stream";
}

MediaKind classifyMedia(std::span<const uint8_t> data) noexcept {
    if (data.size() >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF) {
        return MediaKind::Jpeg;
    }
    if (data.size() >= 8 && std::memcmp(data.data(), kPngSignature, 8) == 0) {
        return MediaKind::Png;
    }
    if (data.size() >= 12 && equalsFourCC(data.subspan(0, 4), "RIFF") &&
        equalsFourCC(data.subspan(8, 4), "WEBP")) {
        return MediaKind::WebP;
    }
    if (data.size() >= 12 && equalsFourCC(data.subspan(4, 4), "ftyp")) {
        const auto brand = data.subspan(8, 4);
        if (equalsFourCC(brand, "heic") || equalsFourCC(brand, "heix") || equalsFourCC(brand, "hevc") ||
            equalsFourCC(brand, "hevx") || equalsFourCC(brand, "mif1") || equalsFourCC(brand, "msf1")) {
            return MediaKind::Heic;
        }
        if (equalsFourCC(brand, "isom") || equalsFourCC(brand, "iso2") || equalsFourCC(brand, "mp41") ||
            equalsFourCC(brand, "mp42") || equalsFourCC(brand, "avc1") || equalsFourCC(brand, "M4V ") ||
            equalsFourCC(brand, "qt  ")) {
            return MediaKind::Mp4;
        }
    }
    // SVG a vsechny ostatni formaty padaji do File.
    return MediaKind::File;
}

bool isNativeMedia(MediaKind kind) noexcept {
    return kind != MediaKind::File;
}

Result<std::vector<uint8_t>> stripJpegMetadata(std::span<const uint8_t> jpeg) {
    if (jpeg.size() < 4 || jpeg[0] != 0xFF || jpeg[1] != 0xD8) {
        return makeError(ErrorCode::Format, "stripJpegMetadata: missing SOI");
    }

    std::vector<uint8_t> out;
    out.reserve(jpeg.size());
    out.push_back(0xFF);
    out.push_back(0xD8);

    size_t pos = 2;
    bool saw_eoi = false;

    while (pos < jpeg.size()) {
        if (jpeg[pos] != 0xFF) {
            return makeError(ErrorCode::Format, "stripJpegMetadata: expected marker prefix 0xFF");
        }
        while (pos < jpeg.size() && jpeg[pos] == 0xFF) ++pos;   // fill bytes
        if (pos >= jpeg.size()) return makeError(ErrorCode::Format, "stripJpegMetadata: truncated marker");

        const uint8_t marker = jpeg[pos++];
        if (marker == 0x00 || marker == 0xD8) {
            // 0x00 je neplatny marker mimo entropicky proud, 0xD8 je vnoreny SOI.
            return makeError(ErrorCode::Format, "stripJpegMetadata: invalid marker 0x00 or nested SOI");
        }
        if (marker == 0xD9) {   // EOI
            out.push_back(0xFF);
            out.push_back(0xD9);
            saw_eoi = true;
            break;
        }
        if (marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7)) {
            // Samostatny marker bez delky (TEM, RSTn).
            out.push_back(0xFF);
            out.push_back(marker);
            continue;
        }
        if (jpeg.size() - pos < 2) {
            return makeError(ErrorCode::Format, "stripJpegMetadata: truncated segment length");
        }
        const uint16_t seg_len = readBe16(jpeg.subspan(pos, 2));
        if (seg_len < 2 || jpeg.size() - pos < seg_len) {
            return makeError(ErrorCode::Format, "stripJpegMetadata: invalid segment length");
        }
        const auto seg_bytes = jpeg.subspan(pos, seg_len);
        pos += seg_len;

        // APP1 (EXIF/XMP), APP13 (IPTC), COM (komentare) odstranime.
        const bool strip = (marker == 0xE1 || marker == 0xED || marker == 0xFE);
        if (!strip) {
            out.push_back(0xFF);
            out.push_back(marker);
            out.insert(out.end(), seg_bytes.begin(), seg_bytes.end());
        }

        if (marker == 0xDA) {   // SOS: nasleduje entropicky proud az do dalsiho markeru (EOI nebo RST/SOS)
            while (pos < jpeg.size()) {
                if (jpeg[pos] != 0xFF) {
                    out.push_back(jpeg[pos++]);
                    continue;
                }
                if (pos + 1 >= jpeg.size()) {
                    return makeError(ErrorCode::Format, "stripJpegMetadata: truncated entropy stream");
                }
                const uint8_t next = jpeg[pos + 1];
                if (next == 0x00 || (next >= 0xD0 && next <= 0xD7)) {
                    // Byte-stuffed 0xFF nebo restart marker uvnitr scanu.
                    out.push_back(0xFF);
                    out.push_back(next);
                    pos += 2;
                    continue;
                }
                if (next == 0xFF) {
                    ++pos;
                    continue;
                }
                // Skutecny marker (napr. EOI 0xD9 nebo dalsi SOS u progresivniho JPEG).
                break;
            }
        }
    }

    if (!saw_eoi) {
        return makeError(ErrorCode::Format, "stripJpegMetadata: missing EOI");
    }
    return out;
}

Result<std::vector<uint8_t>> stripPngMetadata(std::span<const uint8_t> png) {
    if (png.size() < 8 || std::memcmp(png.data(), kPngSignature, 8) != 0) {
        return makeError(ErrorCode::Format, "stripPngMetadata: invalid PNG signature");
    }

    std::vector<uint8_t> out;
    out.reserve(png.size());
    out.insert(out.end(), std::begin(kPngSignature), std::end(kPngSignature));

    size_t pos = 8;
    bool saw_ihdr = false;
    bool saw_iend = false;

    while (pos < png.size()) {
        if (png.size() - pos < 12) {
            return makeError(ErrorCode::Format, "stripPngMetadata: truncated chunk header");
        }
        const uint32_t length = readBe32(png.subspan(pos, 4));
        if (length > 0x7FFFFFFFu || png.size() - pos - 12 < length) {
            return makeError(ErrorCode::Format, "stripPngMetadata: chunk length out of bounds");
        }
        const auto type = png.subspan(pos + 4, 4);
        const auto crc_input = png.subspan(pos + 4, 4 + static_cast<size_t>(length));
        const uint32_t expected_crc = readBe32(png.subspan(pos + 8 + static_cast<size_t>(length), 4));
        if (pngCrc32(crc_input) != expected_crc) {
            return makeError(ErrorCode::Format, "stripPngMetadata: CRC mismatch");
        }

        const bool is_ihdr = equalsFourCC(type, "IHDR");
        const bool is_iend = equalsFourCC(type, "IEND");
        if (!saw_ihdr) {
            if (!is_ihdr) return makeError(ErrorCode::Format, "stripPngMetadata: first chunk must be IHDR");
            saw_ihdr = true;
        }

        const size_t total_chunk = 12 + static_cast<size_t>(length);
        if (!isMetadataPngChunk(type)) {
            const auto full_chunk = png.subspan(pos, total_chunk);
            out.insert(out.end(), full_chunk.begin(), full_chunk.end());
        }
        pos += total_chunk;

        if (is_iend) {
            saw_iend = true;
            break;
        }
    }

    if (!saw_ihdr || !saw_iend) {
        return makeError(ErrorCode::Format, "stripPngMetadata: missing IHDR or IEND");
    }
    return out;
}

std::string sanitizeSingleName(std::string_view raw_name) {
    // 1. Vezmeme pouze basename (za poslednim '/' nebo '\').
    const size_t slash = raw_name.find_last_of("/\\");
    std::string_view base = (slash == std::string_view::npos) ? raw_name : raw_name.substr(slash + 1);

    // 2. Filtrovani ridicich a nebezpecnych znaku.
    std::string clean;
    clean.reserve(std::min<size_t>(base.size(), 128));
    for (const char ch : base) {
        const auto c = static_cast<unsigned char>(ch);
        if (c < 0x20 || c == 0x7F) continue;
        if (ch == '<' || ch == '>' || ch == ':' || ch == '"' || ch == '/' || ch == '\\' ||
            ch == '|' || ch == '?' || ch == '*') {
            clean.push_back('_');
            continue;
        }
        clean.push_back(ch);
    }

    // 3. Orez vedoucich a koncovych tecek a mezer pred nahradou ".." (aby "..." -> "").
    while (!clean.empty() && (clean.front() == '.' || clean.front() == ' ')) clean.erase(clean.begin());
    while (!clean.empty() && (clean.back() == '.' || clean.back() == ' ')) clean.pop_back();

    // 4. Odstraneni sekvenci ".." uprostred nazvu (path traversal).
    while (clean.find("..") != std::string::npos) {
        const size_t p = clean.find("..");
        clean.replace(p, 2, "_");
    }

    // Znovu orez vedoucich/koncovych tecek a mezer.
    while (!clean.empty() && (clean.front() == '.' || clean.front() == ' ')) clean.erase(clean.begin());
    while (!clean.empty() && (clean.back() == '.' || clean.back() == ' ')) clean.pop_back();

    // 5. Orez na max 128 bajtu bez rozbiti UTF-8 sekvence.
    if (clean.size() > 128) {
        size_t cut = 128;
        while (cut > 0 && (static_cast<unsigned char>(clean[cut]) & 0xC0) == 0x80) --cut;
        clean.resize(cut);
        while (!clean.empty() && (clean.back() == '.' || clean.back() == ' ')) clean.pop_back();
    }

    if (clean.empty()) return {};

    // 6. Kontrola rezervovaneho jmena Windows (vcetne koncovych mezer/tecek ve stemu, napr. "CON .txt").
    const size_t dot = clean.find('.');
    std::string_view stem = (dot == std::string::npos) ? std::string_view(clean) : std::string_view(clean).substr(0, dot);
    while (!stem.empty() && (stem.back() == ' ' || stem.back() == '.')) {
        stem.remove_suffix(1);
    }
    if (isWindowsReservedStem(stem)) {
        clean.insert(0, "_");
    }
    return clean;
}

std::string sanitizeExportFilename(std::string_view raw_name, std::string_view fallback_stem) {
    std::string clean = sanitizeSingleName(raw_name);
    if (!clean.empty()) return clean;

    std::string fb = sanitizeSingleName(fallback_stem);
    return fb.empty() ? std::string("attachment") : fb;
}

}  // namespace apchat::v2
