"""Stranka sluzby: styly shodne s navrhem, zadne vnejsi zdroje, data ze site jen jako text."""
from __future__ import annotations

import re

from conftest import APP_DIR

STATIC = APP_DIR / "apssh_app" / "static"
DESIGN = APP_DIR.parent / "docs" / "gui" / "apssh-gui.html"


def test_styles_follow_the_design():
    design = re.search(r"<style>\n(.*?)</style>", DESIGN.read_text(encoding="utf-8"), re.S).group(1)
    styles = STATIC.joinpath("app.css").read_text(encoding="utf-8")
    copied = styles.split("*/\n", 1)[1].split("/* --- DOPLNKY", 1)[0]
    assert copied == design, "app.css se rozesel s <style> v docs/gui/apssh-gui.html - zkopiruj ho znovu"


def test_no_external_resources_and_no_inline_code():
    page = STATIC.joinpath("index.html").read_text(encoding="utf-8")
    script = STATIC.joinpath("app.js").read_text(encoding="utf-8")
    styles = STATIC.joinpath("app.css").read_text(encoding="utf-8")
    for text in (page, script, styles):
        assert not re.search(r"(src|href)\s*=\s*[\"']?(https?:)?//", text)
        assert "@import" not in text and "url(http" not in text
    assert not re.search(r"<script>(?!\s*</script>)", page)        # zadny inline skript
    assert not re.search(r"\sstyle\s*=", page)                      # zadny inline styl (CSP)
    assert not re.search(r"\son[a-z]+\s*=", page)                   # zadne obsluhy v atributech


def test_network_strings_only_as_text():
    script = STATIC.joinpath("app.js").read_text(encoding="utf-8")
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert sink not in script, sink
