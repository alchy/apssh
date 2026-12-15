"""TOTP z access-manageru: okno +-1 krok, ochrana proti opakovani kodu, QR pro autentikator.

@component relay
@purpose Overeni kodu TOTP (okno, anti-replay v Redisu, dva kody po sobe pro spravce) a parovaci QR.
@depends -

Prevzato z access-manageru (`files.py`: `_matching_step`, `_code_at_step`,
`_is_code`, `_consume`): kod se overuje v okne +-1 krok (30 s), ulozi se CISLO
KROKU (ne kod) a tyz krok podruhe neprojde. Misto souboru `used.json` drzi
pouzite kroky Redis (ZSET na vlastnika, prorezava se pri kazdem zapisu).
"""
from __future__ import annotations

import hmac
import io

import pyotp
import qrcode
import qrcode.image.svg
from redis.exceptions import WatchError

from . import keys

#: Tolerance hodin v krocich (A7: okno +-1 = 30 s).
WINDOW = 1
INTERVAL = 30
CODE_LENGTH = 6


def is_code(code: object) -> bool:
    """Ma vstup tvar kodu - jen ASCII cislice (`isdigit` samo pusti i '²')."""
    text = str(code)
    return len(text) == CODE_LENGTH and text.isascii() and text.isdigit()


def new_secret() -> str:
    """Nove tajemstvi base32 (32 znaku = 160 bitu)."""
    return pyotp.random_base32()


def matching_step(secret: str, code: str, now: int) -> int | None:
    """Ktery casovy krok kod odpovida (okno +-1) - nebo None."""
    if not is_code(code):
        return None
    totp = pyotp.TOTP(secret, interval=INTERVAL)
    for offset in range(-WINDOW, WINDOW + 1):
        moment = now + offset * INTERVAL
        if hmac.compare_digest(totp.at(moment), str(code)):
            return moment // INTERVAL
    return None


def code_at_step(secret: str, step: int, code: str) -> bool:
    """Sedi kod PRESNE na krok? Zadna tolerance - sousednost je tvrda."""
    if not is_code(code):
        return False
    return hmac.compare_digest(pyotp.TOTP(secret, interval=INTERVAL).at(step * INTERVAL), str(code))


def code_for(secret: str, moment: int) -> str:
    """Kod pro dany okamzik (CLI pri zakladani spravce, testy)."""
    return pyotp.TOTP(secret, interval=INTERVAL).at(moment)


def provisioning_uri(secret: str, label: str, issuer: str) -> str:
    """otpauth URI pro autentikator. Stitek je napis pro lidske oci, nikdy se neparsuje."""
    return pyotp.TOTP(secret, interval=INTERVAL).provisioning_uri(name=label, issuer_name=issuer)


def qr_svg(uri: str) -> str:
    """QR jako SVG pro registracni stranku (bez Pillow)."""
    image = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, border=2)
    return image.to_string(encoding="unicode")


def qr_text(uri: str) -> str:
    """QR jako text do terminalu (CLI pri instalaci - `cat` na hlave bez obrazovky)."""
    code = qrcode.QRCode(border=2)
    code.add_data(uri)
    code.make(fit=True)
    buffer = io.StringIO()
    code.print_ascii(out=buffer)
    return buffer.getvalue()


async def consume_steps(redis, owner: str, steps: tuple[int, ...]) -> bool:
    """Zapis pouzite kroky vlastnika; False, kdyz uz nektery pouzity byl.

    Vse-nebo-nic jako v access-manageru: u dvou kodu spravce se nezapise ani
    jeden, kdyz je pouzity kterykoli. Starsi kroky nez okno se prorezavaji.
    """
    key = keys.totp_used(owner)
    oldest = max(steps) - (2 * WINDOW + 1)
    async with redis.pipeline(transaction=True) as pipe:
        while True:
            try:
                await pipe.watch(key)
                used = {int(member) for member in await pipe.zrangebyscore(key, oldest + 1, "+inf")}
                if any(step in used for step in steps):
                    await pipe.reset()
                    return False
                pipe.multi()
                pipe.zremrangebyscore(key, "-inf", oldest)
                pipe.zadd(key, {str(step): step for step in steps})
                pipe.expire(key, (2 * WINDOW + 2) * INTERVAL)
                await pipe.execute()
                return True
            except WatchError:
                continue
