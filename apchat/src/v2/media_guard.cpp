// @component apchat_protocol_v2
// @purpose   Implementace klasifikace medii, normalizace MIME, bounds-checked EXIF/XMP/GPS stripperu JPEG/PNG/WebP/HEIC/MP4 a sanitizace nazvu souboru.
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
constexpr uint8_t kAdobeXmpUuid[16] = {
    0xBE, 0x7A, 0xCF, 0xCB, 0x97, 0xA9, 0x42, 0xE8,
    0x9C, 0x71, 0x99, 0x94, 0x91, 0xE3, 0xAF, 0xAC,
};

bool equalsFourCC(std::span<const uint8_t> s, const char (&fourcc)[5]) noexcept {
    if (s.size() < 4) return false;
    return s[0] == static_cast<uint8_t>(fourcc[0]) && s[1] == static_cast<uint8_t>(fourcc[1]) &&
           s[2] == static_cast<uint8_t>(fourcc[2]) && s[3] == static_cast<uint8_t>(fourcc[3]);
}

uint32_t readBe32(std::span<const uint8_t> s) noexcept {
    return (static_cast<uint32_t>(s[0]) << 24) | (static_cast<uint32_t>(s[1]) << 16) |
           (static_cast<uint32_t>(s[2]) << 8) | static_cast<uint32_t>(s[3]);
}

uint64_t readBe64(std::span<const uint8_t> s) noexcept {
    return (static_cast<uint64_t>(readBe32(s.subspan(0, 4))) << 32) |
           static_cast<uint64_t>(readBe32(s.subspan(4, 4)));
}

uint16_t readBe16(std::span<const uint8_t> s) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(s[0]) << 8) | static_cast<uint16_t>(s[1]));
}

uint32_t readLe32(std::span<const uint8_t> s) noexcept {
    return static_cast<uint32_t>(s[0]) |
           (static_cast<uint32_t>(s[1]) << 8) |
           (static_cast<uint32_t>(s[2]) << 16) |
           (static_cast<uint32_t>(s[3]) << 24);
}

void writeLe32(uint8_t* dst, uint32_t v) noexcept {
    dst[0] = static_cast<uint8_t>(v & 0xFFu);
    dst[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    dst[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    dst[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void writeBe32(uint8_t* dst, uint32_t v) noexcept {
    dst[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    dst[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    dst[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    dst[3] = static_cast<uint8_t>(v & 0xFFu);
}

void writeBe64(uint8_t* dst, uint64_t v) noexcept {
    writeBe32(dst, static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFull));
    writeBe32(dst + 4, static_cast<uint32_t>(v & 0xFFFFFFFFull));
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

std::string trimAndLowerMime(std::string_view raw) {
    const size_t semi = raw.find(';');
    std::string_view base = (semi == std::string_view::npos) ? raw : raw.substr(0, semi);
    while (!base.empty() && (base.front() == ' ' || base.front() == '\t')) base.remove_prefix(1);
    while (!base.empty() && (base.back() == ' ' || base.back() == '\t')) base.remove_suffix(1);

    std::string out;
    out.reserve(base.size());
    for (const char ch : base) {
        const auto u = static_cast<unsigned char>(ch);
        if (u >= 'A' && u <= 'Z') {
            out.push_back(static_cast<char>(u - 'A' + 'a'));
        } else {
            out.push_back(ch);
        }
    }
    return out;
}

bool isForbiddenActiveMime(std::string_view lower_mime) noexcept {
    if (lower_mime == "image/svg+xml" || lower_mime == "image/svg" ||
        lower_mime == "text/html" || lower_mime == "application/xhtml+xml" ||
        lower_mime == "application/xhtml") {
        return true;
    }
    if (lower_mime.find("svg+xml") != std::string_view::npos ||
        lower_mime.find("xhtml+xml") != std::string_view::npos) {
        return true;
    }
    return false;
}

bool isKnownSafeFileMime(std::string_view lower_mime) noexcept {
    static constexpr std::string_view kAllowed[] = {
        "application/octet-stream",
        "application/pdf",
        "application/json",
        "application/zip",
        "application/gzip",
        "application/x-tar",
        "text/plain",
        "text/csv",
        "text/markdown",
        "audio/ogg",
        "audio/opus",
        "audio/mpeg",
        "audio/wav",
        "audio/flac",
        "audio/mp4",
        "audio/aac",
        "video/webm",
    };
    for (const std::string_view allowed : kAllowed) {
        if (lower_mime == allowed) return true;
    }
    return false;
}

bool containsAsciiCaseInsensitive(std::span<const uint8_t> buf, std::string_view needle_lower) noexcept {
    if (needle_lower.empty() || buf.size() < needle_lower.size()) return false;
    for (size_t i = 0; i + needle_lower.size() <= buf.size(); ++i) {
        bool match = true;
        for (size_t j = 0; j < needle_lower.size(); ++j) {
            unsigned char c = buf[i + j];
            if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c - 'A' + 'a');
            if (c != static_cast<unsigned char>(needle_lower[j])) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

bool hasQuickTimeLocationKey(std::span<const uint8_t> keys_payload) noexcept {
    // QuickTime `meta/keys` FullBox obsahuje nazvy klicu jako `com.apple.quicktime.location.ISO6709`.
    return containsAsciiCaseInsensitive(keys_payload, "location.iso6709") ||
           containsAsciiCaseInsensitive(keys_payload, "quicktime.location") ||
           containsAsciiCaseInsensitive(keys_payload, "com.apple.quicktime.gps");
}

bool isIsoBmffForbiddenMetadataBox(std::span<const uint8_t> type, std::span<const uint8_t> payload) noexcept {
    // Exif, XMP , XMP_, QuickTime GPS (0xA9 'x' 'y' 'z'), 3GPP GPS ('loci'), Apple/camera GPS ('gps ', 'GPS ').
    if (equalsFourCC(type, "Exif") || equalsFourCC(type, "exif") ||
        equalsFourCC(type, "XMP ") || equalsFourCC(type, "XMP_") ||
        equalsFourCC(type, "loci") || equalsFourCC(type, "gps ") ||
        equalsFourCC(type, "GPS ")) {
        return true;
    }
    if (type.size() >= 4 && type[0] == 0xA9u && type[1] == 'x' && type[2] == 'y' && type[3] == 'z') {
        return true;
    }
    // Adobe XMP UUID box.
    if (equalsFourCC(type, "uuid") && payload.size() >= 16 &&
        std::memcmp(payload.data(), kAdobeXmpUuid, 16) == 0) {
        return true;
    }
    // QuickTime `meta/keys` s GPS/lokacnimi klici.
    if (equalsFourCC(type, "keys") && hasQuickTimeLocationKey(payload)) {
        return true;
    }
    return false;
}

bool isIsoBmffPureContainerBox(std::span<const uint8_t> type) noexcept {
    return equalsFourCC(type, "moov") || equalsFourCC(type, "trak") ||
           equalsFourCC(type, "mdia") || equalsFourCC(type, "minf") ||
           equalsFourCC(type, "edts") || equalsFourCC(type, "dinf") ||
           equalsFourCC(type, "udta") || equalsFourCC(type, "ilst");
}

Status checkHeicIinfBox(std::span<const uint8_t> payload, int depth) {
    if (depth > 16) return makeError(ErrorCode::Format, "stripIsoBmffMetadata: box nesting too deep");
    if (payload.size() < 6) return makeError(ErrorCode::Format, "stripIsoBmffMetadata: truncated iinf box");
    const uint8_t version = payload[0];
    const size_t children_offset = (version == 0) ? 6u : 8u;
    if (payload.size() < children_offset) {
        return makeError(ErrorCode::Format, "stripIsoBmffMetadata: truncated iinf header");
    }

    size_t pos = children_offset;
    while (pos < payload.size()) {
        if (payload.size() - pos < 8) {
            return makeError(ErrorCode::Format, "stripIsoBmffMetadata: truncated iinf child");
        }
        uint64_t box_size = readBe32(payload.subspan(pos, 4));
        size_t hdr_len = 8;
        if (box_size == 1) {
            if (payload.size() - pos < 16) {
                return makeError(ErrorCode::Format, "stripIsoBmffMetadata: truncated largesize in iinf");
            }
            box_size = readBe64(payload.subspan(pos + 8, 8));
            hdr_len = 16;
        } else if (box_size == 0) {
            box_size = payload.size() - pos;
        }
        if (box_size < hdr_len || box_size > payload.size() - pos) {
            return makeError(ErrorCode::Format, "stripIsoBmffMetadata: invalid infe box size");
        }
        const auto child_type = payload.subspan(pos + 4, 4);
        const auto child_payload = payload.subspan(pos + hdr_len, static_cast<size_t>(box_size) - hdr_len);

        if (equalsFourCC(child_type, "infe") && child_payload.size() >= 4) {
            const uint8_t infe_ver = child_payload[0];
            const size_t item_type_off = (infe_ver == 2) ? 8u : ((infe_ver == 3) ? 10u : 0u);
            if (item_type_off > 0 && child_payload.size() >= item_type_off + 4) {
                const auto item_type = child_payload.subspan(item_type_off, 4);
                if (equalsFourCC(item_type, "Exif") || equalsFourCC(item_type, "exif") ||
                    equalsFourCC(item_type, "XMP ") || equalsFourCC(item_type, "XMP_")) {
                    return makeError(ErrorCode::InvalidArgument,
                                     "stripIsoBmffMetadata: HEIC contains embedded Exif/XMP item");
                }
                if (equalsFourCC(item_type, "mime")) {
                    const auto rest = child_payload.subspan(item_type_off + 4);
                    if (containsAsciiCaseInsensitive(rest, "rdf+xml") ||
                        containsAsciiCaseInsensitive(rest, "xmp") ||
                        containsAsciiCaseInsensitive(rest, "exif")) {
                        return makeError(ErrorCode::InvalidArgument,
                                         "stripIsoBmffMetadata: HEIC contains embedded XMP/EXIF mime item");
                    }
                }
            }
        }
        pos += static_cast<size_t>(box_size);
    }
    return okStatus();
}

Result<std::vector<uint8_t>> filterIsoBmffBoxes(std::span<const uint8_t> boxes,
                                                bool allow_udta_zero_tail,
                                                bool preserve_layout_with_free,
                                                int depth) {
    if (depth > 16) {
        return makeError(ErrorCode::Format, "stripIsoBmffMetadata: box nesting exceeds maximum depth");
    }

    std::vector<uint8_t> out;
    out.reserve(boxes.size());

    size_t pos = 0;
    while (pos < boxes.size()) {
        if (allow_udta_zero_tail && boxes.size() - pos == 4 && readBe32(boxes.subspan(pos, 4)) == 0) {
            out.insert(out.end(), boxes.begin() + static_cast<std::ptrdiff_t>(pos), boxes.end());
            break;
        }
        if (boxes.size() - pos < 8) {
            return makeError(ErrorCode::Format, "stripIsoBmffMetadata: truncated box header");
        }
        const uint32_t size32 = readBe32(boxes.subspan(pos, 4));
        const auto type = boxes.subspan(pos + 4, 4);
        uint64_t box_size = size32;
        size_t hdr_len = 8;
        if (size32 == 1) {
            if (boxes.size() - pos < 16) {
                return makeError(ErrorCode::Format, "stripIsoBmffMetadata: truncated 64-bit box header");
            }
            box_size = readBe64(boxes.subspan(pos + 8, 8));
            hdr_len = 16;
        } else if (size32 == 0) {
            box_size = boxes.size() - pos;
        }
        if (box_size < hdr_len || box_size > boxes.size() - pos) {
            return makeError(ErrorCode::Format, "stripIsoBmffMetadata: box length out of bounds");
        }

        const size_t total = static_cast<size_t>(box_size);
        const auto full_box = boxes.subspan(pos, total);
        const auto payload = boxes.subspan(pos + hdr_len, total - hdr_len);

        if (isIsoBmffForbiddenMetadataBox(type, payload)) {
            if (preserve_layout_with_free) {
                // Prepis na standardni nulovy "free" box stejne delky, aby stco/co64/iloc offsety do mdat zustaly platne.
                const size_t start_off = out.size();
                out.resize(start_off + total, 0);
                if (hdr_len == 8) {
                    writeBe32(out.data() + start_off, static_cast<uint32_t>(total));
                    std::memcpy(out.data() + start_off + 4, "free", 4);
                } else {
                    writeBe32(out.data() + start_off, 1u);
                    std::memcpy(out.data() + start_off + 4, "free", 4);
                    writeBe64(out.data() + start_off + 8, total);
                }
            }
            pos += total;
            continue;
        }

        if (equalsFourCC(type, "iinf")) {
            if (const Status st = checkHeicIinfBox(payload, depth + 1); !st.ok()) {
                return st;
            }
            out.insert(out.end(), full_box.begin(), full_box.end());
            pos += total;
            continue;
        }

        if (isIsoBmffPureContainerBox(type)) {
            const bool is_udta = equalsFourCC(type, "udta");
            auto filtered = filterIsoBmffBoxes(payload, is_udta, preserve_layout_with_free, depth + 1);
            if (!filtered.ok()) return filtered.error();
            const uint64_t new_total = hdr_len + filtered.value().size();
            const size_t start_off = out.size();
            out.resize(start_off + hdr_len);
            if (hdr_len == 8) {
                writeBe32(out.data() + start_off, static_cast<uint32_t>(new_total));
                std::memcpy(out.data() + start_off + 4, type.data(), 4);
            } else {
                writeBe32(out.data() + start_off, 1u);
                std::memcpy(out.data() + start_off + 4, type.data(), 4);
                writeBe64(out.data() + start_off + 8, new_total);
            }
            out.insert(out.end(), filtered.value().begin(), filtered.value().end());
            pos += total;
            continue;
        }

        if (equalsFourCC(type, "meta")) {
            // ISO-BMFF `meta` je typicky FullBox (4 B version/flags), v QuickTime muze byt i bez 4 B prefixu.
            size_t prefix_len = 4;
            if (payload.size() >= 8 && equalsFourCC(payload.subspan(4, 4), "hdlr")) {
                prefix_len = 0;
            }
            if (payload.size() < prefix_len) {
                return makeError(ErrorCode::Format, "stripIsoBmffMetadata: truncated meta box");
            }
            auto filtered = filterIsoBmffBoxes(payload.subspan(prefix_len), false,
                                               preserve_layout_with_free, depth + 1);
            if (!filtered.ok()) return filtered.error();
            const uint64_t new_total = hdr_len + prefix_len + filtered.value().size();
            const size_t start_off = out.size();
            out.resize(start_off + hdr_len);
            if (hdr_len == 8) {
                writeBe32(out.data() + start_off, static_cast<uint32_t>(new_total));
                std::memcpy(out.data() + start_off + 4, type.data(), 4);
            } else {
                writeBe32(out.data() + start_off, 1u);
                std::memcpy(out.data() + start_off + 4, type.data(), 4);
                writeBe64(out.data() + start_off + 8, new_total);
            }
            out.insert(out.end(), payload.begin(), payload.begin() + static_cast<std::ptrdiff_t>(prefix_len));
            out.insert(out.end(), filtered.value().begin(), filtered.value().end());
            pos += total;
            continue;
        }

        out.insert(out.end(), full_box.begin(), full_box.end());
        pos += total;
    }

    return out;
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
            equalsFourCC(brand, "hevx") || equalsFourCC(brand, "mif1") || equalsFourCC(brand, "msf1") ||
            equalsFourCC(brand, "heif")) {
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

Result<std::string> normalizeAndValidateMime(MediaKind kind, std::string_view mime_hint) {
    if (mime_hint.size() > 256) {
        return makeError(ErrorCode::InvalidArgument, "normalizeAndValidateMime: mime_hint too long");
    }
    const std::string lower = trimAndLowerMime(mime_hint);
    if (isForbiddenActiveMime(lower)) {
        return makeError(ErrorCode::InvalidArgument, "normalizeAndValidateMime: active MIME type is forbidden");
    }
    if (isNativeMedia(kind)) {
        return std::string(mediaKindMime(kind));
    }
    if (!lower.empty() && isKnownSafeFileMime(lower)) {
        return lower;
    }
    return std::string(mediaKindMime(MediaKind::File));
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

Result<std::vector<uint8_t>> stripWebpMetadata(std::span<const uint8_t> webp) {
    if (webp.size() < 20 || !equalsFourCC(webp.subspan(0, 4), "RIFF") ||
        !equalsFourCC(webp.subspan(8, 4), "WEBP")) {
        return makeError(ErrorCode::Format, "stripWebpMetadata: invalid RIFF WEBP header");
    }

    const uint32_t riff_size = readLe32(webp.subspan(4, 4));
    if (riff_size < 4 || static_cast<uint64_t>(riff_size) + 8ull > webp.size()) {
        return makeError(ErrorCode::Format, "stripWebpMetadata: RIFF size out of bounds");
    }
    const size_t end_pos = static_cast<size_t>(riff_size) + 8u;

    std::vector<uint8_t> out;
    out.reserve(end_pos);
    out.insert(out.end(), {'R', 'I', 'F', 'F', 0, 0, 0, 0, 'W', 'E', 'B', 'P'});

    size_t pos = 12;
    bool saw_image_chunk = false;

    while (pos < end_pos) {
        if (end_pos - pos < 8) {
            return makeError(ErrorCode::Format, "stripWebpMetadata: truncated RIFF chunk header");
        }
        const auto fourcc = webp.subspan(pos, 4);
        const uint32_t chunk_len = readLe32(webp.subspan(pos + 4, 4));
        if (chunk_len > end_pos - pos - 8) {
            return makeError(ErrorCode::Format, "stripWebpMetadata: chunk length out of bounds");
        }
        const size_t pad = (chunk_len & 1u) != 0 ? 1u : 0u;
        if (pad != 0 && chunk_len + pad > end_pos - pos - 8) {
            return makeError(ErrorCode::Format, "stripWebpMetadata: missing RIFF odd padding byte");
        }

        const auto payload = webp.subspan(pos + 8, chunk_len);
        const bool is_exif_or_xmp = equalsFourCC(fourcc, "EXIF") || equalsFourCC(fourcc, "XMP ") ||
                                    equalsFourCC(fourcc, "XMP\0");
        if (equalsFourCC(fourcc, "VP8 ") || equalsFourCC(fourcc, "VP8L") ||
            equalsFourCC(fourcc, "VP8X") || equalsFourCC(fourcc, "ANIM") ||
            equalsFourCC(fourcc, "ANMF")) {
            saw_image_chunk = true;
        }

        if (!is_exif_or_xmp) {
            out.insert(out.end(), fourcc.begin(), fourcc.end());
            uint8_t len_bytes[4];
            writeLe32(len_bytes, chunk_len);
            out.insert(out.end(), std::begin(len_bytes), std::end(len_bytes));

            if (equalsFourCC(fourcc, "VP8X")) {
                if (chunk_len != 10) {
                    return makeError(ErrorCode::Format, "stripWebpMetadata: invalid VP8X chunk length");
                }
                const size_t vp8x_off = out.size();
                out.insert(out.end(), payload.begin(), payload.end());
                // Vynulovani priznaku EXIF (bit 3 = 0x08) a XMP (bit 2 = 0x04) ve VP8X.
                out[vp8x_off] = static_cast<uint8_t>(out[vp8x_off] & ~(0x08u | 0x04u));
            } else {
                out.insert(out.end(), payload.begin(), payload.end());
            }
            if (pad != 0) {
                out.push_back(0x00);
            }
        }

        pos += 8u + static_cast<size_t>(chunk_len) + pad;
    }

    if (!saw_image_chunk) {
        return makeError(ErrorCode::Format, "stripWebpMetadata: missing WebP image payload");
    }
    writeLe32(out.data() + 4, static_cast<uint32_t>(out.size() - 8u));
    return out;
}

Result<std::vector<uint8_t>> stripIsoBmffMetadata(std::span<const uint8_t> bmff) {
    if (bmff.size() < 12 || !equalsFourCC(bmff.subspan(4, 4), "ftyp")) {
        return makeError(ErrorCode::Format, "stripIsoBmffMetadata: missing ftyp box");
    }

    // Zjistime, zda soubor obsahuje mdat az za moov/meta (faststart MP4 nebo HEIC s iloc):
    // pokud ano, nahradime zakazane boxy nulovymi "free" boxy stejne delky, aby vsechny offsety
    // do mdat zustaly 100 % platne a zadny bajt EXIF/XMP/GPS neprosel! Pokud mdat predchazi moov
    // nebo v souboru neni stco/co64/iloc zavislost (nebo nejsou dalsi boxy za metadata boxem),
    // fyzicky boxy vypustime.
    bool saw_moov_or_meta = false;
    bool mdat_after_moov_or_meta = false;
    size_t scan_pos = 0;
    while (scan_pos + 8 <= bmff.size()) {
        uint64_t bsz = readBe32(bmff.subspan(scan_pos, 4));
        const auto btype = bmff.subspan(scan_pos + 4, 4);
        size_t hlen = 8;
        if (bsz == 1) {
            if (bmff.size() - scan_pos < 16) break;
            bsz = readBe64(bmff.subspan(scan_pos + 8, 8));
            hlen = 16;
        } else if (bsz == 0) {
            bsz = bmff.size() - scan_pos;
        }
        if (bsz < hlen || bsz > bmff.size() - scan_pos) break;
        if (equalsFourCC(btype, "moov") || equalsFourCC(btype, "meta")) {
            saw_moov_or_meta = true;
        } else if (equalsFourCC(btype, "mdat") && saw_moov_or_meta) {
            mdat_after_moov_or_meta = true;
        }
        scan_pos += static_cast<size_t>(bsz);
    }

    return filterIsoBmffBoxes(bmff, false, mdat_after_moov_or_meta, 0);
}

Status IsoBmffStreamScanner::consumeParentBytes(uint64_t n) {
    if (stack_.empty() || stack_.back().unbounded) {
        return okStatus();
    }
    if (n > stack_.back().remaining) {
        failed_ = true;
        return makeError(ErrorCode::Format, "IsoBmffStreamScanner: child box exceeds parent container size");
    }
    stack_.back().remaining -= n;
    return okStatus();
}

Status IsoBmffStreamScanner::enterBox(const std::array<uint8_t, 4>& type, uint64_t payload_len, bool size_to_eof) {
    const std::span<const uint8_t> tspan(type);
    if (!saw_first_box_) {
        if (size_to_eof || payload_len < 4 || !equalsFourCC(tspan, "ftyp")) {
            failed_ = true;
            return makeError(ErrorCode::Format, "IsoBmffStreamScanner: missing or invalid leading ftyp box");
        }
        saw_first_box_ = true;
    }

    if (equalsFourCC(tspan, "Exif") || equalsFourCC(tspan, "exif") ||
        equalsFourCC(tspan, "XMP ") || equalsFourCC(tspan, "XMP_") ||
        equalsFourCC(tspan, "loci") || equalsFourCC(tspan, "gps ") ||
        equalsFourCC(tspan, "GPS ") ||
        (type[0] == 0xA9u && type[1] == 'x' && type[2] == 'y' && type[3] == 'z')) {
        failed_ = true;
        return makeError(ErrorCode::InvalidArgument,
                         "IsoBmffStreamScanner: container includes forbidden EXIF/XMP/GPS box");
    }

    if (equalsFourCC(tspan, "uuid")) {
        if (size_to_eof) {
            failed_ = true;
            return makeError(ErrorCode::Format, "IsoBmffStreamScanner: unbounded uuid box is invalid");
        }
        if (payload_len >= 16) {
            buffered_type_ = type;
            buffered_payload_.clear();
            buffered_payload_.reserve(16);
            buffer_remaining_ = 16;
            skip_remaining_   = payload_len - 16;
            state_            = State::BufferSmallBox;
            return okStatus();
        }
        skip_remaining_ = payload_len;
        state_          = (skip_remaining_ > 0) ? State::SkipPayload : State::ReadHeader;
        return okStatus();
    }

    if (equalsFourCC(tspan, "iinf") || equalsFourCC(tspan, "keys")) {
        if (size_to_eof || payload_len > 1024ull * 1024ull) {
            failed_ = true;
            return makeError(ErrorCode::Format, "IsoBmffStreamScanner: metadata index box exceeds limit");
        }
        if (payload_len == 0) {
            if (equalsFourCC(tspan, "iinf")) {
                failed_ = true;
                return makeError(ErrorCode::Format, "IsoBmffStreamScanner: empty iinf box");
            }
            state_ = State::ReadHeader;
            return okStatus();
        }
        buffered_type_ = type;
        buffered_payload_.clear();
        buffered_payload_.reserve(static_cast<size_t>(payload_len));
        buffer_remaining_ = payload_len;
        skip_remaining_   = 0;
        state_            = State::BufferSmallBox;
        return okStatus();
    }

    if (isIsoBmffPureContainerBox(tspan)) {
        if (stack_.size() >= 16) {
            failed_ = true;
            return makeError(ErrorCode::Format, "IsoBmffStreamScanner: box nesting exceeds maximum depth");
        }
        stack_.push_back(OpenContainer{type, payload_len, equalsFourCC(tspan, "udta"), size_to_eof});
        state_ = State::ReadHeader;
        return okStatus();
    }

    if (equalsFourCC(tspan, "meta")) {
        if (stack_.size() >= 16) {
            failed_ = true;
            return makeError(ErrorCode::Format, "IsoBmffStreamScanner: box nesting exceeds maximum depth");
        }
        if (!size_to_eof && payload_len < 4) {
            failed_ = true;
            return makeError(ErrorCode::Format, "IsoBmffStreamScanner: truncated meta box");
        }
        meta_peek_len_    = 0;
        meta_payload_rem_ = payload_len;
        meta_unbounded_   = size_to_eof;
        state_            = State::MetaPrefix;
        return okStatus();
    }

    // `mdat` a ostatni ne-kontejnerove boxy: preskocime mediovy payload v O(1) bez kontroly podretezcu.
    if (size_to_eof) {
        skip_remaining_ = UINT64_MAX;
        state_          = State::SkipPayload;
    } else if (payload_len > 0) {
        skip_remaining_ = payload_len;
        state_          = State::SkipPayload;
    } else {
        state_ = State::ReadHeader;
    }
    return okStatus();
}

Status IsoBmffStreamScanner::feed(std::span<const uint8_t> chunk) {
    if (failed_) {
        return makeError(ErrorCode::Format, "IsoBmffStreamScanner: scanner previously failed");
    }

    size_t pos = 0;
    for (;;) {
        if (state_ == State::ReadHeader && hdr_len_ == 0) {
            while (!stack_.empty() && !stack_.back().unbounded && stack_.back().remaining == 0) {
                stack_.pop_back();
            }
            if (saw_unbounded_box_ && stack_.empty()) {
                if (pos < chunk.size()) {
                    failed_ = true;
                    return makeError(ErrorCode::Format,
                                     "IsoBmffStreamScanner: trailing data after unbounded top-level box");
                }
                break;
            }
        }

        if (state_ == State::SkipPayload) {
            if (pos >= chunk.size()) break;
            if (skip_remaining_ == UINT64_MAX) {
                pos = chunk.size();
                break;
            }
            const uint64_t avail = chunk.size() - pos;
            const uint64_t take  = std::min<uint64_t>(skip_remaining_, avail);
            pos += static_cast<size_t>(take);
            skip_remaining_ -= take;
            if (skip_remaining_ == 0) {
                state_ = State::ReadHeader;
            }
            continue;
        }

        if (state_ == State::BufferSmallBox) {
            if (pos >= chunk.size() && buffer_remaining_ > 0) break;
            if (buffer_remaining_ > 0) {
                const uint64_t avail = chunk.size() - pos;
                const size_t   take  = static_cast<size_t>(std::min<uint64_t>(buffer_remaining_, avail));
                buffered_payload_.insert(buffered_payload_.end(),
                                         chunk.begin() + static_cast<std::ptrdiff_t>(pos),
                                         chunk.begin() + static_cast<std::ptrdiff_t>(pos + take));
                pos += take;
                buffer_remaining_ -= take;
                if (buffer_remaining_ > 0) break;
            }

            const std::span<const uint8_t> btype(buffered_type_);
            if (isIsoBmffForbiddenMetadataBox(btype, buffered_payload_)) {
                buffered_payload_.clear();
                failed_ = true;
                return makeError(ErrorCode::InvalidArgument,
                                 "IsoBmffStreamScanner: container includes forbidden XMP/GPS metadata");
            }
            if (equalsFourCC(btype, "iinf")) {
                const Status st = checkHeicIinfBox(buffered_payload_, static_cast<int>(stack_.size()) + 1);
                buffered_payload_.clear();
                if (!st.ok()) {
                    failed_ = true;
                    return st;
                }
            } else {
                buffered_payload_.clear();
            }
            state_ = (skip_remaining_ > 0) ? State::SkipPayload : State::ReadHeader;
            continue;
        }

        if (state_ == State::MetaPrefix) {
            const size_t want_peek = meta_unbounded_
                                         ? 8u
                                         : static_cast<size_t>(std::min<uint64_t>(8u, meta_payload_rem_));
            if (meta_peek_len_ < want_peek) {
                if (pos >= chunk.size()) break;
                const size_t take = std::min(want_peek - meta_peek_len_, chunk.size() - pos);
                std::memcpy(meta_peek_.data() + meta_peek_len_, chunk.data() + pos, take);
                meta_peek_len_ += take;
                pos += take;
                if (meta_peek_len_ < want_peek) break;
            }

            const std::array<uint8_t, 4> meta_cc{'m', 'e', 't', 'a'};
            if (want_peek >= 8 && equalsFourCC(std::span<const uint8_t>(meta_peek_.data() + 4, 4), "hdlr")) {
                stack_.push_back(OpenContainer{meta_cc, meta_payload_rem_, false, meta_unbounded_});
                std::memcpy(hdr_buf_.data(), meta_peek_.data(), 8);
                hdr_len_    = 8;
                hdr_target_ = 8;
                state_      = State::ReadHeader;
            } else {
                stack_.push_back(OpenContainer{
                    meta_cc,
                    meta_unbounded_ ? 0ull : (meta_payload_rem_ - 4ull),
                    false,
                    meta_unbounded_});
                const size_t extra = meta_peek_len_ - 4u;
                if (extra > 0) {
                    std::memcpy(hdr_buf_.data(), meta_peek_.data() + 4, extra);
                }
                hdr_len_    = extra;
                hdr_target_ = 8;
                state_      = State::ReadHeader;
            }
            continue;
        }

        // State::ReadHeader
        if (!stack_.empty() && stack_.back().is_udta && !stack_.back().unbounded &&
            stack_.back().remaining == 4) {
            if (hdr_len_ < 4) {
                if (pos >= chunk.size()) break;
                const size_t take = std::min<size_t>(4 - hdr_len_, chunk.size() - pos);
                std::memcpy(hdr_buf_.data() + hdr_len_, chunk.data() + pos, take);
                hdr_len_ += take;
                pos += take;
                if (hdr_len_ < 4) break;
            }
            if (hdr_len_ == 4 && readBe32(std::span<const uint8_t>(hdr_buf_.data(), 4)) == 0) {
                stack_.back().remaining = 0;
                hdr_len_                = 0;
                hdr_target_             = 8;
                continue;
            }
            failed_ = true;
            return makeError(ErrorCode::Format, "IsoBmffStreamScanner: truncated child box in udta");
        }

        if (hdr_len_ < hdr_target_) {
            if (pos >= chunk.size()) break;
            const size_t take = std::min(hdr_target_ - hdr_len_, chunk.size() - pos);
            std::memcpy(hdr_buf_.data() + hdr_len_, chunk.data() + pos, take);
            hdr_len_ += take;
            pos += take;
            if (hdr_len_ < hdr_target_) break;
        }

        const uint32_t size32 = readBe32(std::span<const uint8_t>(hdr_buf_.data(), 4));
        if (hdr_target_ == 8 && size32 == 1) {
            hdr_target_ = 16;
            continue;
        }

        const std::array<uint8_t, 4> type{hdr_buf_[4], hdr_buf_[5], hdr_buf_[6], hdr_buf_[7]};
        if (hdr_target_ == 8 && size32 == 0) {
            if (!stack_.empty()) {
                failed_ = true;
                return makeError(ErrorCode::Format,
                                 "IsoBmffStreamScanner: size==0 box nested inside bounded container");
            }
            saw_unbounded_box_ = true;
            hdr_len_           = 0;
            hdr_target_        = 8;
            if (const Status st = enterBox(type, 0, true); !st.ok()) return st;
            continue;
        }

        uint64_t box_size = 0;
        uint64_t hdr_size = 0;
        if (hdr_target_ == 8) {
            if (size32 < 8) {
                failed_ = true;
                return makeError(ErrorCode::Format, "IsoBmffStreamScanner: box size < 8");
            }
            box_size = size32;
            hdr_size = 8;
        } else {
            box_size = readBe64(std::span<const uint8_t>(hdr_buf_.data() + 8, 8));
            if (box_size < 16) {
                failed_ = true;
                return makeError(ErrorCode::Format, "IsoBmffStreamScanner: 64-bit box largesize < 16");
            }
            hdr_size = 16;
        }

        if (const Status st = consumeParentBytes(box_size); !st.ok()) return st;
        hdr_len_    = 0;
        hdr_target_ = 8;
        if (const Status st = enterBox(type, box_size - hdr_size, false); !st.ok()) return st;
    }

    return okStatus();
}

Status IsoBmffStreamScanner::finish() {
    if (failed_) {
        return makeError(ErrorCode::Format, "IsoBmffStreamScanner: scanner previously failed");
    }
    if (!saw_first_box_) {
        failed_ = true;
        return makeError(ErrorCode::Format, "IsoBmffStreamScanner: empty or truncated ISO-BMFF container");
    }
    if (state_ == State::ReadHeader && hdr_len_ == 0) {
        while (!stack_.empty() && !stack_.back().unbounded && stack_.back().remaining == 0) {
            stack_.pop_back();
        }
    }
    if (!saw_unbounded_box_) {
        if (state_ == State::ReadHeader && hdr_len_ == 0 && stack_.empty()) {
            return okStatus();
        }
    } else {
        if (state_ == State::SkipPayload && skip_remaining_ == UINT64_MAX && stack_.empty()) {
            return okStatus();
        }
        if (state_ == State::ReadHeader && hdr_len_ == 0 &&
            stack_.size() == 1 && stack_.front().unbounded) {
            return okStatus();
        }
    }
    failed_ = true;
    return makeError(ErrorCode::Format, "IsoBmffStreamScanner: truncated ISO-BMFF box tree");
}

Status validateIsoBmffContainer(std::span<const uint8_t> bmff) {
    IsoBmffStreamScanner scanner;
    if (const Status st = scanner.feed(bmff); !st.ok()) return st;
    return scanner.finish();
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
