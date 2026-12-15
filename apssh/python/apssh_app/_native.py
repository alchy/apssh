"""Nacteni casti C API vzdaleneho pristupu ze sdilene knihovny aplikace apssh (cffi, rezim ABI).

@component apssh_app-python
@purpose Najde sdilenou knihovnu aplikace apssh (APSSH_LIBRARY, slozka balicku, build*apssh*/ ve zdrojovem stromu), preda ji balicku ithaca.ap (ap.use_library) a nacte deklarace casti APSSH-ACCESS-CDEF z apssh_access_c.h.
@depends -

Balicek apssh (ithaca-lib) nese C API protokolu; funkce vzdaleneho pristupu (apssh_access_*,
apssh_device_exec, apssh_device_end_access) ma jen sdilena knihovna aplikace apssh (apssh/CMakeLists.txt,
cil apssh_shared), ne sdilena knihovna samotne knihovny. Balicek apssh se proto musi nacist az pote,
co ap.use_library dostane knihovnu aplikace: zarizeni (ap_device) a vzdaleny pristup musi byt ze
stejne knihovny.

Hlavicka: promenna APSSH_ACCESS_HEADER, slozka balicku, jinak include/apssh/apssh_access_c.h ve
zdrojovem stromu apssh.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
APSSH_ROOT = PACKAGE_DIR.parents[1]             # apssh/ (zdrojovy strom aplikace)
# Jen kdyz balicek lezi ve zdrojovem stromu apssh: jinak (nainstalovany balicek) se mimo nej nehleda,
# aby se nenacetla cizi knihovna z okoli instalace.
IN_SOURCE_TREE = (APSSH_ROOT / "CMakeLists.txt").is_file() and (APSSH_ROOT / "python" / "apssh_app") == PACKAGE_DIR
CDEF_BEGIN = "/* APSSH-ACCESS-CDEF-BEGIN */"
CDEF_END = "/* APSSH-ACCESS-CDEF-END */"


class LibraryNotFoundError(ImportError):
    """Knihovna nebo hlavicka vzdaleneho pristupu nenalezena nebo nejde nacist."""


def library_file_name() -> str:
    if sys.platform == "win32":
        return "apssh.dll"
    if sys.platform == "darwin":
        return "libapssh.dylib"
    return "libapssh.so"


def library_path() -> Path:
    """Knihovna aplikace apssh: APSSH_LIBRARY, slozka balicku, ve zdrojovem stromu build*apssh*/."""
    name = library_file_name()
    candidates = []
    if os.environ.get("APSSH_LIBRARY"):
        candidates.append(Path(os.environ["APSSH_LIBRARY"]))
    candidates.append(PACKAGE_DIR / name)
    if IN_SOURCE_TREE:
        # Windows: dll v koreni stavby; Linux a macOS: <stavba>/lib
        candidates += sorted(APSSH_ROOT.parent.glob("build*apssh*/" + name))
        candidates += sorted(APSSH_ROOT.parent.glob("build*apssh*/lib/" + name))
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    raise LibraryNotFoundError("apssh_app: knihovna %s nenalezena (hledano: %s); preloz apssh nebo nastav APSSH_LIBRARY"
                               % (name, ", ".join(str(c) for c in candidates)))


def header_path() -> Path:
    candidates = []
    if os.environ.get("APSSH_ACCESS_HEADER"):
        candidates.append(Path(os.environ["APSSH_ACCESS_HEADER"]))
    candidates.append(PACKAGE_DIR / "apssh_access_c.h")
    if IN_SOURCE_TREE:
        candidates.append(APSSH_ROOT / "include" / "apssh" / "apssh_access_c.h")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise LibraryNotFoundError("apssh_app: hlavicka apssh_access_c.h nenalezena; nastav APSSH_ACCESS_HEADER")


def declarations(header_text: str) -> str:
    start, end = header_text.find(CDEF_BEGIN), header_text.find(CDEF_END)
    if start < 0 or end < 0:
        raise LibraryNotFoundError("apssh_app: v hlavicce apssh_access_c.h chybi znacky APSSH-ACCESS-CDEF")
    return re.sub(r"\bAP_API\b", "", header_text[start + len(CDEF_BEGIN):end])


LIBRARY_PATH = library_path()
from ithaca import ap as _ap  # noqa: E402

_ap.use_library(LIBRARY_PATH)   # balicek ithaca.ap nacte knihovnu aplikace (ne knihovnu ithaca-lib)

import cffi  # noqa: E402

from ithaca.ap import _native as ap_native  # noqa: E402

if Path(ap_native.LIBRARY_PATH).resolve() != LIBRARY_PATH:
    raise LibraryNotFoundError("apssh_app: balicek ithaca.ap uz nacetl jinou knihovnu (%s); importuj apssh_app drive nez pouzijes ithaca.ap"
                               % ap_native.LIBRARY_PATH)


def _load():
    header = header_path()
    ffi = cffi.FFI()
    ffi.include(ap_native.ffi)
    ffi.cdef(declarations(header.read_text(encoding="utf-8")))
    try:
        lib = ffi.dlopen(str(LIBRARY_PATH))
    except OSError as error:
        raise LibraryNotFoundError("apssh_app: knihovnu %s nejde nacist: %s" % (LIBRARY_PATH, error)) from error
    try:
        lib.apssh_access_available
    except AttributeError as error:
        raise LibraryNotFoundError("apssh_app: knihovna %s nema funkce vzdaleneho pristupu (apssh_access_*); je to "
                                   "sdilena knihovna ithaca-lib misto knihovny aplikace apssh?" % LIBRARY_PATH) from error
    return ffi, lib, header


ffi, lib, HEADER_PATH = _load()
