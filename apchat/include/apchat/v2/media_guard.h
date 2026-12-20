// @component apchat_protocol_v2
// @purpose   Klasifikace medii dle magic bytes (zakaz SVG/HTML), normalizace MIME, EXIF/XMP/GPS stripper pro JPEG/PNG/WebP/HEIC/MP4 a sanitizace nazvu souboru.
// @depends   core
// @thread    any
//
// 100 % sans-I/O, bez vyjimek, prisny std::span bez surovych ukazatelu.
#pragma once

#include <ithaca/core/result.h>

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace apchat::v2 {

using namespace ::ithaca;

enum class MediaKind : uint8_t {
    File,   // nenativni soubor (vcetne SVG a neznamych formatu)
    Jpeg,
    Png,
    WebP,
    Heic,
    Mp4,
};

// Nazev kategorie pro diagnostiku / MIME. RT-SAFE.
const char* mediaKindName(MediaKind kind) noexcept;
const char* mediaKindMime(MediaKind kind) noexcept;

// Prisna klasifikace podle magic bytes (allowlist). SVG je explicitne zakazano -> MediaKind::File.
MediaKind classifyMedia(std::span<const uint8_t> data) noexcept;
bool      isNativeMedia(MediaKind kind) noexcept;

// Normalizuje `mime_hint` na lowercase ASCII (bez parametru za ';').
// Bez ohledu na velikost pismen odmita aktivni/nebezpecne typy (`image/svg+xml`, `text/html`,
// `application/xhtml+xml`) chybou InvalidArgument.
// U nativnich medii vraci kanonicke `mediaKindMime(kind)`, neznama MIME u `MediaKind::File` prepisuje
// na `"application/octet-stream"`.
Result<std::string> normalizeAndValidateMime(MediaKind kind, std::string_view mime_hint);

// Odstrani metadata JPEG (APP1/EXIF/XMP, APP13/IPTC, COM) a zachova obrazova data.
// Chyba: Format (poskozeny nebo neplatny JPEG).
Result<std::vector<uint8_t>> stripJpegMetadata(std::span<const uint8_t> jpeg);

// Odstrani metadata PNG (eXIf, tEXt, zTXt, iTXt, tIME), overi delky a IEEE CRC32 vsech chunku.
// Zachova IHDR/PLTE/IDAT/IEND a bezpecne barevne chunky. Chyba: Format.
Result<std::vector<uint8_t>> stripPngMetadata(std::span<const uint8_t> png);

// Odstrani `EXIF` a `XMP ` chunky z RIFF `WEBP`, aktualizuje delku RIFF obalky a priznaky VP8X.
// Chyba: Format (neplatny nebo zkraceny RIFF WEBP).
Result<std::vector<uint8_t>> stripWebpMetadata(std::span<const uint8_t> webp);

// Odstrani nebo odmitne metadata boxy a polozky s EXIF/XMP/GPS (`Exif`, `XMP `, `\xA9xyz`, `loci`, `gps `, `GPS `)
// v kontejnerech ISO-BMFF (`HEIC`/`HEIF`/`MP4`), aby GPS souradnice nikdy neprosly beze zmeny.
// Chyba: Format (poskozeny kontejner) nebo InvalidArgument (neodstranitelny EXIF/XMP item v HEIC mdat).
Result<std::vector<uint8_t>> stripIsoBmffMetadata(std::span<const uint8_t> bmff);

// Striktni validace ISO-BMFF kontejneru (`MP4`/`HEIC`) prochodem stromu hlavicek boxu (`ftyp`, `moov`,
// `trak`, `udta`, `meta`, `ilst`, `uuid`, `mdat`, ...). Preskakuje mediova data uvnitr `mdat` (zadne
// falesne shody surovych podretezcu v H.264/AAC) a odmita poskozene/zkracene stromy boxu (`ErrorCode::Format`)
// i jakekoli EXIF/XMP/GPS metadata boxy (`\xA9xyz`, `loci`, `gps `, `GPS `, `Exif`, `XMP `, XMP `uuid`)
// chybou `ErrorCode::InvalidArgument`.
Status validateIsoBmffContainer(std::span<const uint8_t> bmff);

// Prirustkovy (streamovany) ISO-BMFF box-header validator pro velke (> 8 MiB) MP4 streamy po 48 KiB blocich.
// Preskakuje obsah `mdat` v O(1) bez kontroly mediovych bajtu a parsuje/kontroluje strom kontejnerovych boxu.
class IsoBmffStreamScanner {
public:
    IsoBmffStreamScanner() noexcept = default;

    Status feed(std::span<const uint8_t> chunk);
    Status finish();

private:
    struct OpenContainer {
        std::array<uint8_t, 4> type{};
        uint64_t               remaining    = 0;
        bool                   is_udta      = false;
        bool                   unbounded    = false;
    };

    enum class State : uint8_t {
        ReadHeader,
        MetaPrefix,
        SkipPayload,
        BufferSmallBox,
    };

    Status enterBox(const std::array<uint8_t, 4>& type, uint64_t payload_len, bool size_to_eof);
    Status consumeParentBytes(uint64_t n);

    State                       state_             = State::ReadHeader;
    bool                        saw_first_box_     = false;
    bool                        saw_unbounded_box_ = false;
    bool                        failed_            = false;
    std::array<uint8_t, 16>     hdr_buf_{};
    size_t                      hdr_len_           = 0;
    size_t                      hdr_target_        = 8;
    std::array<uint8_t, 8>      meta_peek_{};
    size_t                      meta_peek_len_     = 0;
    uint64_t                    meta_payload_rem_  = 0;
    bool                        meta_unbounded_    = false;
    uint64_t                    skip_remaining_    = 0;
    std::array<uint8_t, 4>      buffered_type_{};
    std::vector<uint8_t>        buffered_payload_;
    uint64_t                    buffer_remaining_  = 0;
    std::vector<OpenContainer>  stack_;
};

// Bezpecna sanitizace nazvu souboru pri exportu (odstrani cesty, "..", ridici a nebezpecne znaky,
// rezervovana jmena OS, omezi delku). Nikdy nevraci prazdny retezec.
std::string sanitizeExportFilename(std::string_view raw_name, std::string_view fallback_stem = "attachment");

}  // namespace apchat::v2
