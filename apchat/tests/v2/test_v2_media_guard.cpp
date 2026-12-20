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

namespace {

void appendRiffChunk(std::vector<uint8_t>& out, const char (&fourcc)[5], std::span<const uint8_t> payload) {
    out.insert(out.end(), fourcc, fourcc + 4);
    const uint32_t sz = static_cast<uint32_t>(payload.size());
    out.push_back(static_cast<uint8_t>(sz & 0xFFu));
    out.push_back(static_cast<uint8_t>((sz >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>((sz >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((sz >> 24) & 0xFFu));
    out.insert(out.end(), payload.begin(), payload.end());
    if ((payload.size() & 1u) != 0u) out.push_back(0x00);
}

std::vector<uint8_t> makeBmffBox(const char (&fourcc)[5], std::span<const uint8_t> body) {
    const uint32_t sz = static_cast<uint32_t>(8u + body.size());
    std::vector<uint8_t> box;
    box.reserve(sz);
    box.push_back(static_cast<uint8_t>((sz >> 24) & 0xFFu));
    box.push_back(static_cast<uint8_t>((sz >> 16) & 0xFFu));
    box.push_back(static_cast<uint8_t>((sz >> 8) & 0xFFu));
    box.push_back(static_cast<uint8_t>(sz & 0xFFu));
    box.insert(box.end(), fourcc, fourcc + 4);
    box.insert(box.end(), body.begin(), body.end());
    return box;
}

}  // namespace

TEST_CASE("media_guard: REV-HIGH-08 normalizace MIME, case-insensitive zakaz SVG/HTML/XHTML a strip WebP + HEIC/MP4") {
    // 1. Normalizace MIME a odmitnuti SVG / HTML / XHTML bez ohledu na velikost pismen.
    CHECK(!normalizeAndValidateMime(MediaKind::File, "IMAGE/SVG+XML").ok());
    CHECK(!normalizeAndValidateMime(MediaKind::File, "  Image/Svg+Xml ; charset=utf-8 ").ok());
    CHECK(!normalizeAndValidateMime(MediaKind::File, "Text/HTML").ok());
    CHECK(!normalizeAndValidateMime(MediaKind::File, "Application/XHTML+XML").ok());

    auto pdf_mime = normalizeAndValidateMime(MediaKind::File, "  Application/PDF ; name=x.pdf ");
    REQUIRE(pdf_mime.ok());
    CHECK(pdf_mime.value() == "application/pdf");

    auto unknown_mime = normalizeAndValidateMime(MediaKind::File, "application/x-unknown-script");
    REQUIRE(unknown_mime.ok());
    CHECK(unknown_mime.value() == "application/octet-stream");

    auto jpeg_mime = normalizeAndValidateMime(MediaKind::Jpeg, "application/octet-stream");
    REQUIRE(jpeg_mime.ok());
    CHECK(jpeg_mime.value() == "image/jpeg");

    // 2. RIFF WEBP: odstraneni EXIF a 'XMP ' chunku a vynulovani VP8X EXIF/XMP priznaku.
    std::vector<uint8_t> webp = {'R', 'I', 'F', 'F', 0, 0, 0, 0, 'W', 'E', 'B', 'P'};
    std::vector<uint8_t> vp8x = {0x08 | 0x04, 0, 0, 0, 0x0F, 0, 0, 0x0F, 0, 0};  // EXIF + XMP bity nastavene
    const std::string webp_exif = "Exif\0\0WEBP_GPS_50.0880";
    const std::string webp_xmp  = "<x:xmpmeta>WEBP_XMP_GPS_14.4207</x:xmpmeta>";
    const std::vector<uint8_t> vp8_data = {0x9D, 0x01, 0x2A, 0x01, 0x00, 0x01, 0x00, 0x00};
    appendRiffChunk(webp, "VP8X", vp8x);
    appendRiffChunk(webp, "VP8 ", vp8_data);
    appendRiffChunk(webp, "EXIF", std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(webp_exif.data()), webp_exif.size()));
    appendRiffChunk(webp, "XMP ", std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(webp_xmp.data()), webp_xmp.size()));
    const uint32_t riff_sz = static_cast<uint32_t>(webp.size() - 8u);
    webp[4] = static_cast<uint8_t>(riff_sz & 0xFFu);
    webp[5] = static_cast<uint8_t>((riff_sz >> 8) & 0xFFu);
    webp[6] = static_cast<uint8_t>((riff_sz >> 16) & 0xFFu);
    webp[7] = static_cast<uint8_t>((riff_sz >> 24) & 0xFFu);

    auto clean_webp = stripWebpMetadata(webp);
    REQUIRE(clean_webp.ok());
    CHECK(classifyMedia(clean_webp.value()) == MediaKind::WebP);
    CHECK(!containsAscii(clean_webp.value(), "WEBP_GPS_50.0880"));
    CHECK(!containsAscii(clean_webp.value(), "WEBP_XMP_GPS_14.4207"));
    // VP8X EXIF (0x08) a XMP (0x04) bity musi byt vynulovany.
    CHECK((clean_webp.value()[20] & 0x0Cu) == 0u);

    // 3. MP4 / ISO-BMFF: odstraneni/vynulovani ©xyz (Apple GPS) a Exif boxu v moov/udta pri zachovani mdat.
    const std::vector<uint8_t> ftyp_body = {'i', 's', 'o', 'm', 0, 0, 0, 0, 'i', 's', 'o', 'm'};
    const std::string gps_str = "+50.0755+014.4378/";
    const auto xyz_box  = makeBmffBox("\xA9xyz", std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(gps_str.data()), gps_str.size()));
    const auto udta_box = makeBmffBox("udta", xyz_box);
    const auto moov_box = makeBmffBox("moov", udta_box);
    const std::vector<uint8_t> mdat_payload = {0x00, 0x00, 0x01, 0x65, 0xAA, 0xBB};
    const auto ftyp_box = makeBmffBox("ftyp", ftyp_body);
    const auto mdat_box = makeBmffBox("mdat", mdat_payload);

    std::vector<uint8_t> mp4;
    mp4.insert(mp4.end(), ftyp_box.begin(), ftyp_box.end());
    mp4.insert(mp4.end(), moov_box.begin(), moov_box.end());
    mp4.insert(mp4.end(), mdat_box.begin(), mdat_box.end());

    auto clean_mp4 = stripIsoBmffMetadata(mp4);
    REQUIRE(clean_mp4.ok());
    CHECK(clean_mp4.value().size() == mp4.size());  // offset mdat zustava 100 % zachovan!
    CHECK(classifyMedia(clean_mp4.value()) == MediaKind::Mp4);
    CHECK(!containsAscii(clean_mp4.value(), "+50.0755+014.4378/"));

    // 4. HEIC s vnitrim Exif itemem v meta/iinf/infe musi byt odmitnut, aby GPS neprosla v mdat!
    const std::vector<uint8_t> heic_ftyp_body = {'h', 'e', 'i', 'c', 0, 0, 0, 0, 'm', 'i', 'f', '1'};
    const auto heic_ftyp = makeBmffBox("ftyp", heic_ftyp_body);
    // infe fullbox (version=2, flags=0, item_id=2, protection=0, item_type='Exif', name='\0')
    const std::vector<uint8_t> infe_body = {2, 0, 0, 0, 0x00, 0x02, 0x00, 0x00, 'E', 'x', 'i', 'f', 0x00};
    const auto infe_box = makeBmffBox("infe", infe_body);
    // iinf fullbox (version=0, flags=0, entry_count=1) + infe_box
    std::vector<uint8_t> iinf_body = {0, 0, 0, 0, 0x00, 0x01};
    iinf_body.insert(iinf_body.end(), infe_box.begin(), infe_box.end());
    const auto iinf_box = makeBmffBox("iinf", iinf_body);
    // meta fullbox (version=0, flags=0) + iinf_box
    std::vector<uint8_t> meta_body = {0, 0, 0, 0};
    meta_body.insert(meta_body.end(), iinf_box.begin(), iinf_box.end());
    const auto meta_box = makeBmffBox("meta", meta_body);

    std::vector<uint8_t> heic_with_exif;
    heic_with_exif.insert(heic_with_exif.end(), heic_ftyp.begin(), heic_ftyp.end());
    heic_with_exif.insert(heic_with_exif.end(), meta_box.begin(), meta_box.end());
    CHECK(!stripIsoBmffMetadata(heic_with_exif).ok());
}

TEST_CASE("media_guard: M-08 ISO-BMFF box-header traversal preskakuje mdat payload a odmita GPS v moov/udta i zkracene boxy") {
    const std::vector<uint8_t> ftyp_body = {'i', 's', 'o', 'm', 0, 0, 0, 0, 'i', 's', 'o', 'm', 'm', 'p', '4', '2'};
    const auto ftyp_box = makeBmffBox("ftyp", ftyp_body);

    // Cisty moov -> trak -> mdia box bez GPS/EXIF metadat.
    const std::vector<uint8_t> mdhd_body(24, 0x00);
    const auto mdhd_box = makeBmffBox("mdhd", mdhd_body);
    const auto mdia_box = makeBmffBox("mdia", mdhd_box);
    const auto trak_box = makeBmffBox("trak", mdia_box);
    const auto clean_moov = makeBmffBox("moov", trak_box);

    // mdat payload zamerne obsahuje doslovne sekvence "©xyz", "GPS ", "gps ", "loci", "Exif", "XMP " a XMP UUID!
    std::vector<uint8_t> noisy_mdat_payload = {0x00, 0x00, 0x00, 0x01, 0x65};
    const std::string markers = "\xA9xyz+50.0755+014.4378/ GPS gps loci Exif\0\0 XMP ";
    noisy_mdat_payload.insert(noisy_mdat_payload.end(), markers.begin(), markers.end());
    const uint8_t xmp_uuid[16] = {
        0xBE, 0x7A, 0xCF, 0xCB, 0x97, 0xA9, 0x42, 0xE8,
        0x9C, 0x71, 0x99, 0x94, 0x91, 0xE3, 0xAF, 0xAC
    };
    noisy_mdat_payload.insert(noisy_mdat_payload.end(), xmp_uuid, xmp_uuid + 16);
    noisy_mdat_payload.resize(noisy_mdat_payload.size() + 2048, 0x5A);
    const auto noisy_mdat_box = makeBmffBox("mdat", noisy_mdat_payload);

    std::vector<uint8_t> valid_mp4;
    valid_mp4.insert(valid_mp4.end(), ftyp_box.begin(), ftyp_box.end());
    valid_mp4.insert(valid_mp4.end(), clean_moov.begin(), clean_moov.end());
    valid_mp4.insert(valid_mp4.end(), noisy_mdat_box.begin(), noisy_mdat_box.end());

    // 1. In-memory validator i stripper musi valid_mp4 pustit a zachovat mdat bajty beze zmeny!
    REQUIRE(validateIsoBmffContainer(valid_mp4).ok());
    auto stripped_valid = stripIsoBmffMetadata(valid_mp4);
    REQUIRE(stripped_valid.ok());
    CHECK(stripped_valid.value() == valid_mp4);

    // 2. Streamovany IsoBmffStreamScanner musi pustit valid_mp4 i po malych 7B kusech (rozpulene hlavicky boxu).
    {
        IsoBmffStreamScanner scanner;
        for (size_t off = 0; off < valid_mp4.size(); off += 7) {
            const size_t n = std::min<size_t>(7, valid_mp4.size() - off);
            REQUIRE(scanner.feed(std::span<const uint8_t>(valid_mp4.data() + off, n)).ok());
        }
        REQUIRE(scanner.finish().ok());
    }

    // 3. MP4 s "©xyz" v moov/udta MUSI byt odmitnut jak validateIsoBmffContainer, tak IsoBmffStreamScanner!
    const std::string gps_coord = "+50.0755+014.4378/";
    const auto xyz_box = makeBmffBox("\xA9xyz", std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(gps_coord.data()), gps_coord.size()));
    const auto udta_box = makeBmffBox("udta", xyz_box);
    std::vector<uint8_t> bad_moov_body = trak_box;
    bad_moov_body.insert(bad_moov_body.end(), udta_box.begin(), udta_box.end());
    const auto bad_moov = makeBmffBox("moov", bad_moov_body);

    std::vector<uint8_t> gps_mp4;
    gps_mp4.insert(gps_mp4.end(), ftyp_box.begin(), ftyp_box.end());
    gps_mp4.insert(gps_mp4.end(), bad_moov.begin(), bad_moov.end());
    gps_mp4.insert(gps_mp4.end(), noisy_mdat_box.begin(), noisy_mdat_box.end());

    auto val_gps = validateIsoBmffContainer(gps_mp4);
    CHECK(!val_gps.ok());
    CHECK(val_gps.code == ErrorCode::InvalidArgument);

    {
        IsoBmffStreamScanner scanner;
        Status st = okStatus();
        for (size_t off = 0; off < gps_mp4.size() && st.ok(); off += 5) {
            const size_t n = std::min<size_t>(5, gps_mp4.size() - off);
            st = scanner.feed(std::span<const uint8_t>(gps_mp4.data() + off, n));
        }
        if (st.ok()) st = scanner.finish();
        CHECK(!st.ok());
        CHECK(st.code == ErrorCode::InvalidArgument);
    }

    // 4. Zkraceny / poskozeny box strom MUSI byt odmitnut s ErrorCode::Format.
    std::vector<uint8_t> truncated_mp4 = valid_mp4;
    truncated_mp4.resize(truncated_mp4.size() - 19);
    auto val_trunc = validateIsoBmffContainer(truncated_mp4);
    CHECK(!val_trunc.ok());
    CHECK(val_trunc.code == ErrorCode::Format);

    {
        IsoBmffStreamScanner scanner;
        Status st = scanner.feed(truncated_mp4);
        if (st.ok()) st = scanner.finish();
        CHECK(!st.ok());
        CHECK(st.code == ErrorCode::Format);
    }
}
