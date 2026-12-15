"""Nacteni sdilene knihovny apchat (cffi, rezim ABI) pro balicek apchat.

@component apchat-python
@purpose Najde knihovnu apchat (APCHAT_LIBRARY, slozka balicku, build*/ v repozitari), preda ji balicku ithaca.ap (ap.use_library) (stejna knihovna nese ap_* i apchat_*) a nacte deklarace casti APCHAT-CDEF z apchat_c.h.
@depends -

Balicek ithaca.ap smi nacist knihovnu az pote, co dostane knihovnu apchat (ap.use_library): zarizeni
(ap_device) a chat musi byt ze stejne knihovny.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
APCHAT_ROOT = PACKAGE_DIR.parents[1]            # apchat/ (zdrojovy strom)
# Jen kdyz balicek lezi ve zdrojovem stromu apchat: jinak (nainstalovany balicek) se mimo nej nehleda,
# aby se nenacetla cizi knihovna z okoli instalace.
IN_SOURCE_TREE = (APCHAT_ROOT / "CMakeLists.txt").is_file() and (APCHAT_ROOT / "python" / "apchat") == PACKAGE_DIR
CDEF_BEGIN = "/* APCHAT-CDEF-BEGIN */"
CDEF_END = "/* APCHAT-CDEF-END */"

# Klice JSON chatu, jejichz hodnota jsou bajty (hex).
CHAT_BYTES_KEYS = frozenset({"conversation_id", "origin_device_id", "stream", "delivered_to"})


class LibraryNotFoundError(ImportError):
    """Knihovna nebo hlavicka apchat nenalezena nebo nejde nacist."""


def library_file_name() -> str:
    if sys.platform == "win32":
        return "apchat.dll"
    if sys.platform == "darwin":
        return "libapchat.dylib"
    return "libapchat.so"


def library_path() -> Path:
    name = library_file_name()
    candidates = []
    if os.environ.get("APCHAT_LIBRARY"):
        candidates.append(Path(os.environ["APCHAT_LIBRARY"]))
    candidates.append(PACKAGE_DIR / name)
    if IN_SOURCE_TREE:
        # Windows: dll v koreni stavby; Linux a macOS: <stavba>/lib
        candidates += sorted(APCHAT_ROOT.parent.glob("build*apchat*/" + name))
        candidates += sorted(APCHAT_ROOT.parent.glob("build*apchat*/lib/" + name))
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    raise LibraryNotFoundError("apchat: knihovna %s nenalezena (hledano: %s); preloz apchat nebo nastav APCHAT_LIBRARY"
                               % (name, ", ".join(str(c) for c in candidates)))


def header_path() -> Path:
    candidates = []
    if os.environ.get("APCHAT_HEADER"):
        candidates.append(Path(os.environ["APCHAT_HEADER"]))
    candidates.append(PACKAGE_DIR / "apchat_c.h")
    if IN_SOURCE_TREE:
        candidates.append(APCHAT_ROOT / "include" / "apchat" / "apchat_c.h")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise LibraryNotFoundError("apchat: hlavicka apchat_c.h nenalezena; nastav APCHAT_HEADER")


def declarations(header_text: str) -> str:
    start, end = header_text.find(CDEF_BEGIN), header_text.find(CDEF_END)
    if start < 0 or end < 0:
        raise LibraryNotFoundError("apchat: v hlavicce apchat_c.h chybi znacky APCHAT-CDEF")
    return re.sub(r"\bAPCHAT_API\b", "", header_text[start + len(CDEF_BEGIN):end])


LIBRARY_PATH = library_path()
from ithaca import ap as _ap  # noqa: E402

_ap.use_library(LIBRARY_PATH)   # balicek ithaca.ap nacte knihovnu aplikace (ne knihovnu ithaca-lib)

import cffi  # noqa: E402

from ithaca.ap import _native as ap_native  # noqa: E402

if Path(ap_native.LIBRARY_PATH).resolve() != LIBRARY_PATH:
    raise LibraryNotFoundError("apchat: balicek ithaca.ap uz nacetl jinou knihovnu (%s); importuj apchat drive nez pouzijes ithaca.ap"
                               % ap_native.LIBRARY_PATH)
ap_native.BYTES_KEYS = ap_native.BYTES_KEYS | CHAT_BYTES_KEYS


def _load():
    header = header_path()
    ffi = cffi.FFI()
    ffi.include(ap_native.ffi)
    ffi.cdef(declarations(header.read_text(encoding="utf-8")))
    try:
        lib = ffi.dlopen(str(LIBRARY_PATH))
    except OSError as error:
        raise LibraryNotFoundError("apchat: knihovnu %s nejde nacist: %s" % (LIBRARY_PATH, error)) from error
    built, expected = lib.apchat_api_version(), lib.APCHAT_API_VERSION
    # Stejne hlavni cislo a knihovna aspon tak nova jako hlavicka (pravidlo jako u ithaca.ap).
    if built // 10000 != expected // 10000 or built < expected:
        raise LibraryNotFoundError("apchat: knihovna ma verzi rozhrani %d, hlavicka %d" % (built, expected))
    return ffi, lib, header


ffi, lib, HEADER_PATH = _load()
