"""HTML stranky relay: sablony Jinja2 (automaticke escapovani) a preklady CS/EN.

@component relay
@purpose Vykresleni stranek (registrace, konzole) v jazyce podle Accept-Language nebo volby.
@depends -
"""
from __future__ import annotations

import json
from functools import cache
from pathlib import Path

import jinja2

_HERE = Path(__file__).parent
LANGUAGES = ("cs", "en")

_environment = jinja2.Environment(
    loader=jinja2.FileSystemLoader(str(_HERE / "templates")),
    autoescape=jinja2.select_autoescape(("html",), default=True),
    undefined=jinja2.StrictUndefined,
)


@cache
def catalog(language: str) -> dict[str, str]:
    return json.loads((_HERE / "translations" / f"{language}.json").read_text(encoding="utf-8"))


def translate(language: str, key: str) -> str:
    """Preklad; chybejici klic se ukaze jako klic (je videt, neni tichy)."""
    return catalog(language).get(key) or catalog("en").get(key) or key


def language_from_header(header: str | None) -> str:
    """Jazyk z Accept-Language: prvni podporovany podle vahy q, jinak cestina."""
    if not header:
        return "cs"
    choices = []
    for position, part in enumerate(header.split(",")):
        pieces = part.strip().split(";")
        tag = pieces[0].strip().lower().split("-")[0]
        weight = 1.0
        for parameter in pieces[1:]:
            name, _, value = parameter.strip().partition("=")
            if name == "q":
                try:
                    weight = float(value)
                except ValueError:
                    weight = 0.0
        if tag in LANGUAGES and weight > 0:
            choices.append((-weight, position, tag))
    return min(choices)[2] if choices else "cs"


def render(template: str, language: str, **values) -> str:
    return _environment.get_template(template).render(
        lang=language, t=lambda key: translate(language, key), **values,
    )
