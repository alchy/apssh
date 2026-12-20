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

// Odstrani nebo odmitne metadata boxy a polozky s EXIF/XMP/GPS (`Exif`, `XMP `, `\xA9xyz`, `loci`)
// v kontejnerech ISO-BMFF (`HEIC`/`HEIF`/`MP4`), aby GPS souradnice nikdy neprosly beze zmeny.
// Chyba: Format (poskozeny kontejner) nebo InvalidArgument (neodstranitelny EXIF/XMP item v HEIC mdat).
Result<std::vector<uint8_t>> stripIsoBmffMetadata(std::span<const uint8_t> bmff);

// Bezpecna sanitizace nazvu souboru pri exportu (odstrani cesty, "..", ridici a nebezpecne znaky,
// rezervovana jmena OS, omezi delku). Nikdy nevraci prazdny retezec.
std::string sanitizeExportFilename(std::string_view raw_name, std::string_view fallback_stem = "attachment");

}  // namespace apchat::v2
