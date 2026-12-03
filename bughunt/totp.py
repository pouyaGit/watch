"""RFC 6238 TOTP for accounts that use an authenticator app."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time


def totp(seed: str, digits: int = 6, period: int = 30, at: float | None = None) -> str:
    key = base64.b32decode(seed.upper().replace(" ", ""))
    counter = int((at if at is not None else time.time()) // period)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)
