"""Persian (Jalali) dates and Tehran wall-clock times for the HTML UI.

Stored datetimes are naive Tehran wall-clock values: the host runs in
Asia/Tehran and every writer uses datetime.now(). Naive values are shown as
they are; timezone-aware values are converted to Tehran first.
"""
import re
from datetime import date, datetime
from zoneinfo import ZoneInfo

TEHRAN = ZoneInfo("Asia/Tehran")
_FA_DIGITS = str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹")
_MONTH_OFFSETS = (0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334)
_LOG_TIMESTAMP = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})[ T](\d{2}:\d{2}:\d{2})(?:\.\d+)?")


def gregorian_to_jalali(gy, gm, gd):
    if gy > 1600:
        jy, gy = 979, gy - 1600
    else:
        jy, gy = 0, gy - 621
    gy2 = gy + 1 if gm > 2 else gy
    days = (365 * gy + (gy2 + 3) // 4 - (gy2 + 99) // 100 + (gy2 + 399) // 400
            - 80 + gd + _MONTH_OFFSETS[gm - 1])
    jy += 33 * (days // 12053)
    days %= 12053
    jy += 4 * (days // 1461)
    days %= 1461
    if days > 365:
        jy += (days - 1) // 365
        days = (days - 1) % 365
    if days < 186:
        jm, jd = 1 + days // 31, 1 + days % 31
    else:
        jm, jd = 7 + (days - 186) // 30, 1 + (days - 186) % 30
    return jy, jm, jd


def _tehran_wall_clock(value):
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    if value.tzinfo is not None:
        value = value.astimezone(TEHRAN).replace(tzinfo=None)
    return value


def _jalali_date_text(d):
    jy, jm, jd = gregorian_to_jalali(d.year, d.month, d.day)
    return f"{jy:04d}/{jm:02d}/{jd:02d}".translate(_FA_DIGITS)


def fa_date(value):
    if not value:
        return ""
    try:
        return _jalali_date_text(_tehran_wall_clock(value))
    except (TypeError, ValueError):
        return str(value)


def fa_datetime(value, seconds=False):
    if not value:
        return ""
    try:
        dt = _tehran_wall_clock(value)
    except (TypeError, ValueError):
        return str(value)
    clock = dt.strftime("%H:%M:%S" if seconds else "%H:%M").translate(_FA_DIGITS)
    return f"{_jalali_date_text(dt)} {clock}"


def fa_log_text(text):
    def repl(m):
        try:
            d = date(int(m[1]), int(m[2]), int(m[3]))
        except ValueError:
            return m[0]
        return f"{_jalali_date_text(d)} {m[4].translate(_FA_DIGITS)}"
    return _LOG_TIMESTAMP.sub(repl, text)
