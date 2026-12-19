// @component apchat-tests
// @purpose   Unit testy MediaGuard: magic bytes allowlist, zakaz SVG, EXIF/GPS strip JPEG a PNG, sanitizace nazvu souboru.
// @depends   core, apchat_protocol_v2
// @thread    test
#include <apchat/v2/media_guard.h>

#include <doctest.h>

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

using namespace apchat::v2;

namespace {

uint32_t testCrc32(std::span<const uint8_t> data) {
    uint32_t crc = 0xFFFFFFFFu;
    for (const uint8_t b : data) {
        crc ^= b;
        for (int i = 0; i < 8; ++i) {
            const uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

void appendPngChunk(std::vector<uint8_t>& out, const char (&type)[5], std::span<const uint8_t> payload) {
    const uint32_t len = static_cast<uint32_t>(payload.size());
    out.push_back(static_cast<uint8_t>((len >> 24) & 0xFF));
    out.push_back(static_cast<uint8_t>((len >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(len & 0xFF));
    const size_t crc_start = out.size();
    out.insert(out.end(), type, type + 4);
    out.insert(out.end(), payload.begin(), payload.end());
    const uint32_t crc = testCrc32(std::span<const uint8_t>(out.data() + crc_start, out.size() - crc_start));
    out.push_back(static_cast<uint8_t>((crc >> 24) & 0xFF));
    out.push_back(static_cast<uint8_t>((crc >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((crc >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(crc & 0xFF));
}

bool containsAscii(const std::vector<uint8_t>& buf, std::string_view needle) {
    return std::search(buf.begin(), buf.end(), needle.begin(), needle.end()) != buf.end();
}

}  // namespace

TEST_CASE("media_guard: klasifikace podle magic bytes a zakaz SVG") {
    const std::vector<uint8_t> jpeg = {0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10};
    const std::vector<uint8_t> png  = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
    const std::vector<uint8_t> webp = {'R','I','F','F', 0x24, 0x00, 0x00, 0x00, 'W','E','B','P'};
    const std::vector<uint8_t> heic = {0x00, 0x00, 0x00, 0x18, 'f','t','y','p', 'h','e','i','c'};
    const std::vector<uint8_t> mp4  = {0x00, 0x00, 0x00, 0x18, 'f','t','y','p', 'i','s','o','m'};
    const std::string svg_str = "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>";
    const std::vector<uint8_t> svg(svg_str.begin(), svg_str.end());

    CHECK(classifyMedia(jpeg) == MediaKind::Jpeg);
    CHECK(classifyMedia(png) == MediaKind::Png);
    CHECK(classifyMedia(webp) == MediaKind::WebP);
    CHECK(classifyMedia(heic) == MediaKind::Heic);
    CHECK(classifyMedia(mp4) == MediaKind::Mp4);

    // SVG musi VZDY spadnout do File!
    CHECK(classifyMedia(svg) == MediaKind::File);
    CHECK(!isNativeMedia(classifyMedia(svg)));
    CHECK(isNativeMedia(MediaKind::Jpeg));
}

TEST_CASE("media_guard: odstraneni APP1/EXIF a COM z JPEG") {
    std::vector<uint8_t> jpeg;
    // SOI
    jpeg.insert(jpeg.end(), {0xFF, 0xD8});
    // APP0 (JFIF) - ma zustat
    jpeg.insert(jpeg.end(), {0xFF, 0xE0, 0x00, 0x07, 'J','F','I','F', 0x00});
    // APP1 (EXIF s GPS) - musi zmizet
    const std::string exif = "Exif\0\0GPS_LAT_50.0755";
    const uint16_t exif_len = static_cast<uint16_t>(2 + exif.size());
    jpeg.insert(jpeg.end(), {0xFF, 0xE1, static_cast<uint8_t>(exif_len >> 8), static_cast<uint8_t>(exif_len & 0xFF)});
    jpeg.insert(jpeg.end(), exif.begin(), exif.end());
    // COM (komentar) - musi zmizet
    jpeg.insert(jpeg.end(), {0xFF, 0xFE, 0x00, 0x06, 'S','E','C','R'});
    // SOS + entropicka data (vcetne stuffed 0xFF 0x00) + EOI
    jpeg.insert(jpeg.end(), {0xFF, 0xDA, 0x00, 0x04, 0x01, 0x02, 0xAA, 0xFF, 0x00, 0xBB, 0xFF, 0xD9});

    auto stripped = stripJpegMetadata(jpeg);
    REQUIRE(stripped.ok());
    CHECK(classifyMedia(stripped.value()) == MediaKind::Jpeg);
    CHECK(containsAscii(stripped.value(), "JFIF"));
    CHECK(!containsAscii(stripped.value(), "GPS_LAT_50.0755"));
    CHECK(!containsAscii(stripped.value(), "SECR"));
    // Obrazova data a EOI zustala zachovana.
    CHECK(stripped.value().size() >= 10);
    CHECK(stripped.value()[stripped.value().size() - 2] == 0xFF);
    CHECK(stripped.value()[stripped.value().size() - 1] == 0xD9);

    // Zkraceny JPEG musi selhat.
    const std::vector<uint8_t> broken = {0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x20, 0x01};
    CHECK(!stripJpegMetadata(broken).ok());

    // Neplatny marker 0x00 a vnoreny SOI 0xD8 musi byt explicitne odmitnuty.
    const std::vector<uint8_t> bad_zero_marker = {0xFF, 0xD8, 0xFF, 0x00, 0xFF, 0xD9};
    CHECK(!stripJpegMetadata(bad_zero_marker).ok());
    const std::vector<uint8_t> nested_soi = {0xFF, 0xD8, 0xFF, 0xD8, 0xFF, 0xD9};
    CHECK(!stripJpegMetadata(nested_soi).ok());
}

TEST_CASE("media_guard: odstraneni eXIf a tEXt z PNG a kontrola CRC") {
    std::vector<uint8_t> png = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
    const std::vector<uint8_t> ihdr(13, 0x01);
    const std::string exif_str = "GPS_LON_14.4378";
    const std::string text_str = "Author\0SecretName";
    const std::vector<uint8_t> idat = {0x78, 0x9C, 0x63, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01};
    const std::vector<uint8_t> iend = {};

    appendPngChunk(png, "IHDR", ihdr);
    appendPngChunk(png, "eXIf", std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(exif_str.data()), exif_str.size()));
    appendPngChunk(png, "tEXt", std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(text_str.data()), text_str.size()));
    appendPngChunk(png, "IDAT", idat);
    appendPngChunk(png, "IEND", iend);

    auto stripped = stripPngMetadata(png);
    REQUIRE(stripped.ok());
    CHECK(classifyMedia(stripped.value()) == MediaKind::Png);
    CHECK(!containsAscii(stripped.value(), "GPS_LON_14.4378"));
    CHECK(!containsAscii(stripped.value(), "SecretName"));
    CHECK(containsAscii(stripped.value(), "IHDR"));
    CHECK(containsAscii(stripped.value(), "IDAT"));
    CHECK(containsAscii(stripped.value(), "IEND"));

    // Poskozeni CRC musi selhat.
    std::vector<uint8_t> bad_crc = png;
    bad_crc[15] ^= 0xFF;
    CHECK(!stripPngMetadata(bad_crc).ok());
}

TEST_CASE("media_guard: sanitizace nazvu souboru pri exportu") {
    CHECK(sanitizeExportFilename("../../evil.exe") == "evil.exe");
    CHECK(sanitizeExportFilename("C:\\Windows\\System32\\..\\cmd.exe") == "cmd.exe");
    CHECK(sanitizeExportFilename("..").find("..") == std::string::npos);
    CHECK(sanitizeExportFilename("...") == "attachment");
    CHECK(sanitizeExportFilename("") == "attachment");
    CHECK(sanitizeExportFilename("CON.txt") == "_CON.txt");
    CHECK(sanitizeExportFilename("CON .txt") == "_CON .txt");
    CHECK(sanitizeExportFilename("", "../CON") == "_CON");
    CHECK(sanitizeExportFilename("", "...") == "attachment");
    CHECK(sanitizeExportFilename("foo\x01\x02" "bar:baz?.png") == "foobar_baz_.png");
}
