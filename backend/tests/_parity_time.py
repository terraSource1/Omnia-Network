# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
Moving a recorded answer of Python to "now", for the replay mode of backend/tests/_parity.py.

Python answered at some moment `at`; the replay happens days later, and the Rust gateway answers with
today's clock. A recorded answer is compared with Rust's own, so every moment-dependent value in it
(a timestamp Python wrote into a row, an `uptime`, an epoch time in a payload) is moved by
`delta = now - at`: it then reads as if Python had answered just now, which is also what range checks
("within 60 seconds of now") need. Only values within WINDOW of `at` move; a date a test chose
(2026-01-01, a calendar slot next week) is left alone.

Equality between a moved value and Rust's is not exact: the two clocks were read at different
fractions of a second, and the second a timestamp shows cannot be reproduced. Moved values therefore
compare by shape (digits are interchangeable, the text around them is not) or, for numbers, within
TOLERANCE seconds. This is the only place where replay compares less than live does; it is limited to
the values that were moved.
"""
import math
import re
from datetime import date, datetime, timedelta, timezone

WINDOW = timedelta(hours=4)  # wide enough for fixtures such as "three hours ago" and for UTC against local time
CLOCK_WINDOW = 600  # seconds: a time of day with no date is only moved when it is (nearly) the time Python answered
TOLERANCE = 120  # seconds: how far apart two moved epoch times may be and still be "the same moment"
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]

_ISO = re.compile(r"(\d{4})-(\d{2})-(\d{2})([T ])(\d{2}):(\d{2})(?::(\d{2})(\.\d+)?)?(Z|[+-]\d{2}:\d{2})?")
_DMY = re.compile(r"(\d{2})\.(\d{2})\.(\d{4}) (\d{2}):(\d{2}):(\d{2})")
_COMPACT = re.compile(r"(?<!\d)(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})(\d{2})(?!\d)")
_HTTP = re.compile(r"(?:%s), (\d{2}) (%s) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT" % ("|".join(DAYS), "|".join(MONTHS)))
_DATE = re.compile(r"(\d{4})-(\d{2})-(\d{2})")
_CLOCK = re.compile(r"(\d{2}):(\d{2}):(\d{2})")
_EPOCH_TEXT = re.compile(r"^\d{10}(\.\d+)?$")
_EPOCH_INLINE = re.compile(r"(?<![\d.])\d{10}(?![\d])")  # an id such as OMNIA-NIS2-1793310530
_DIGEST = re.compile(r"(?:SHA256-)?[0-9a-f]{64}")
_ANY_MOMENT = re.compile("|".join(p.pattern for p in (_HTTP, _ISO, _DMY, _COMPACT)))
# one pass over the text, so that a moment already moved is not moved again by a later rule (a clock time inside a date)
_ALL = re.compile("|".join([
    f"(?P<http>{_HTTP.pattern})", f"(?P<iso>{_ISO.pattern})", f"(?P<dmy>{_DMY.pattern})", f"(?P<compact>{_COMPACT.pattern})",
    r"(?P<day>(?<![\d-])\d{4}-\d{2}-\d{2}(?!\d))", r"(?P<clock>(?<![\d:])\d{2}:\d{2}:\d{2}(?![\d:]))",
]))


def _near(moment: datetime, at: float, aware: bool) -> bool:
    """True if `moment` (read as local time, UTC, or with its own offset) is within WINDOW of `at`."""
    if aware:
        return abs(moment.timestamp() - at) <= WINDOW.total_seconds()
    local = datetime.fromtimestamp(at)
    utc = datetime.fromtimestamp(at, timezone.utc).replace(tzinfo=None)
    return min(abs(moment - local), abs(moment - utc)) <= WINDOW


def _make(parts, tz=None):
    try:
        return datetime(*[int(p) for p in parts], tzinfo=tz)
    except ValueError:
        return None


def _iso(m, at, delta):
    year, month, day, sep, hour, minute, second, fraction, zone = m.groups()
    tz = None
    if zone:
        tz = timezone.utc if zone == "Z" else timezone(timedelta(hours=int(zone[:3]), minutes=int(zone[0] + zone[4:])))
    moment = _make((year, month, day, hour, minute, second or 0), tz)
    if moment is None or not _near(moment, at, bool(tz)):
        return m.group()
    moved = moment + timedelta(seconds=delta)
    out = f"{moved:%Y-%m-%d}{sep}{moved:%H:%M}"
    if second is not None:
        out += f":{moved:%S}"
        if fraction:
            digits = len(fraction) - 1
            out += "." + f"{moved.microsecond:06d}"[:digits].ljust(digits, "0")
    return out + (zone or "")


def _dmy(m, at, delta):
    day, month, year, hour, minute, second = m.groups()
    moment = _make((year, month, day, hour, minute, second))
    if moment is None or not _near(moment, at, False):
        return m.group()
    return (moment + timedelta(seconds=delta)).strftime("%d.%m.%Y %H:%M:%S")


def _compact(m, at, delta):
    moment = _make(m.groups())
    if moment is None or not _near(moment, at, False):
        return m.group()
    return (moment + timedelta(seconds=delta)).strftime("%Y%m%d_%H%M%S")


def _http(m, at, delta):
    day, month, year, hour, minute, second = m.groups()
    moment = _make((year, MONTHS.index(month) + 1, day, hour, minute, second), timezone.utc)
    if moment is None or not _near(moment, at, True):
        return m.group()
    moved = moment + timedelta(seconds=delta)
    return f"{DAYS[moved.weekday()]}, {moved:%d} {MONTHS[moved.month - 1]} {moved:%Y %H:%M:%S} GMT"


def _day(m, at, delta):
    """A date alone moves only when it is the day Python answered on: "today" stays today."""
    then = date.fromtimestamp(at)
    if (int(m.group(1)), int(m.group(2)), int(m.group(3))) != (then.year, then.month, then.day):
        return m.group()
    return date.fromtimestamp(at + delta).isoformat()


def has_epoch(text: str, at: float) -> bool:
    """An epoch time inside the text (an id such as OMNIA-NIS2-1793310530, a signed challenge). It is not moved, because
    signed texts would no longer verify, but it is not expected to be the same as Rust's either."""
    return any(abs(int(e) - at) <= WINDOW.total_seconds() for e in _EPOCH_INLINE.findall(text))


def _clock(m, at, delta):
    """A time of day alone (a report that says only "10:17:28"): moved when it is within WINDOW of the time of day of `at`."""
    hour, minute, second = (int(g) for g in m.groups())
    if hour > 23 or minute > 59 or second > 59:
        return m.group()
    seconds = hour * 3600 + minute * 60 + second
    for moment in (datetime.fromtimestamp(at), datetime.fromtimestamp(at, timezone.utc)):
        then = moment.hour * 3600 + moment.minute * 60 + moment.second
        gap = min(abs(seconds - then), 86400 - abs(seconds - then))
        if gap <= CLOCK_WINDOW:
            return f"{(seconds + round(delta)) % 86400 // 3600:02d}:{(seconds + round(delta)) % 3600 // 60:02d}:{(seconds + round(delta)) % 60:02d}"
    return m.group()


_HANDLERS = {"http": (_HTTP, _http), "iso": (_ISO, _iso), "dmy": (_DMY, _dmy), "compact": (_COMPACT, _compact),
             "day": (_DATE, _day), "clock": (_CLOCK, _clock)}


def _move(m, at, delta):
    pattern, handler = _HANDLERS[m.lastgroup]
    return handler(pattern.fullmatch(m.group()), at, delta)


def shift_text(text: str, at: float, delta: float) -> str:
    return _ALL.sub(lambda m: _move(m, at, delta), text)


def shift_number(value, at: float, delta: float):
    """An epoch time in seconds or in milliseconds, near `at`."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return value
    window = WINDOW.total_seconds()
    if abs(value - at) <= window:
        moved = value + delta
    elif abs(value - at * 1000) <= window * 1000:
        moved = value + delta * 1000
    else:
        return value
    return round(moved) if isinstance(value, int) else moved


def shift_stored_value(value, at: float, delta: float):
    """A value of a database row: text with moments in it, an epoch time kept as text or as a number."""
    if isinstance(value, str):
        if _EPOCH_TEXT.match(value) and abs(float(value) - at) <= WINDOW.total_seconds():
            decimals = len(value.partition(".")[2])
            moved = float(value) + delta
            # whole seconds are cut, not rounded, as the writer cut them: never a moment ahead of the clock
            return f"{moved:.{decimals}f}" if decimals else str(math.floor(moved))
        return shift_text(value, at, delta)
    return shift_number(value, at, delta)


# ------------------------------------------------------------------ compare moved values by shape

def mask(text: str) -> str:
    """The text with every moment reduced to its shape."""
    text = _DIGEST.sub("<digest>", text)
    text = _ANY_MOMENT.sub(lambda m: re.sub(r"[A-Za-z]{3}(?=,| \d)", "Day", m.group()), text)
    return _EPOCH_INLINE.sub("<epoch>", re.sub(r"\d", "9", text))


class WildStr(str):
    """A text that holds a moved moment: equal to a text that differs from it only in the digits of the moments."""

    def __eq__(self, other):
        return isinstance(other, str) and mask(other) == mask(str(self))

    def __ne__(self, other):
        return not self == other

    __hash__ = str.__hash__


class WildBytes(bytes):
    def __eq__(self, other):
        if not isinstance(other, (bytes, bytearray)):
            return NotImplemented
        try:
            return mask(bytes(other).decode("utf-8")) == mask(self.decode("utf-8"))
        except UnicodeDecodeError:
            return bytes(self) == bytes(other)

    def __ne__(self, other):
        result = self.__eq__(other)
        return result if result is NotImplemented else not result

    __hash__ = bytes.__hash__


class WildFloat(float):
    """A moved epoch time: equal to any number within TOLERANCE seconds."""

    def __eq__(self, other):
        if isinstance(other, bool) or not isinstance(other, (int, float)):
            return False
        scale = 1000 if self > 1e11 else 1
        return abs(float(other) - float(self)) <= TOLERANCE * scale

    def __ne__(self, other):
        return not self == other

    __hash__ = float.__hash__


class WildInt(int):
    def __eq__(self, other):
        return WildFloat.__eq__(self, other)

    def __ne__(self, other):
        return not self == other

    __hash__ = int.__hash__


def wild(value):
    if isinstance(value, str):
        return WildStr(value)
    return WildInt(value) if isinstance(value, int) else WildFloat(value)


def shift_tree(value, at: float, delta: float, path=()):
    """(a copy of the JSON value with its moments moved, the paths of the values that moved)."""
    if isinstance(value, dict):
        moved, paths = {}, []
        for key, item in value.items():
            moved[key], more = shift_tree(item, at, delta, path + (key,))
            paths += more
        return moved, paths
    if isinstance(value, list):
        moved, paths = [], []
        for index, item in enumerate(value):
            new, more = shift_tree(item, at, delta, path + (index,))
            moved.append(new)
            paths += more
        return moved, paths
    new = shift_stored_value(value, at, delta)
    moved = new != value or type(new) is not type(value) or (isinstance(value, str) and has_epoch(value, at))
    return new, ([list(path)] if moved else [])


def mark(value, paths):
    """Make the values at `paths` compare leniently (WildStr, WildInt, WildFloat)."""
    for path in paths:
        parent = value
        for step in path[:-1]:
            parent = parent[step]
        parent[path[-1]] = wild(parent[path[-1]])
    return value


def digest_paths(value, path=()):
    """Paths of the digests in a JSON value. A digest of content that holds a moved moment is not the one Rust computes."""
    if isinstance(value, dict):
        return [p for k, v in value.items() for p in digest_paths(v, path + (k,))]
    if isinstance(value, list):
        return [p for i, v in enumerate(value) for p in digest_paths(v, path + (i,))]
    return [list(path)] if isinstance(value, str) and _DIGEST.fullmatch(value) else []


def blur(value):
    """The value with every moment in its texts reduced to its shape (replay only): for rows the test reads from the
    database and compares exactly, where a moved timestamp can be a second off from the one Rust wrote."""
    if isinstance(value, str):
        return _ALL.sub(lambda m: re.sub(r"\d", "9", m.group()), value)
    if isinstance(value, bytes):
        try:
            return blur(value.decode("utf-8")).encode("utf-8")
        except UnicodeDecodeError:
            return value
    if isinstance(value, dict):
        return {k: blur(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(blur(v) for v in value)
    return value
