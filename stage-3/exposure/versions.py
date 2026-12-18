"""Versions of the four ecosystems (stage 2, "Versions"): what is a version, and how two compare.

`order_key(ecosystem, text)` returns a value that sorts exactly as the ecosystem orders its
versions, or None when `text` is not a version of the ecosystem. Two versions are the same
version when their keys are equal, however they are written. Keys of different ecosystems are
never compared.
"""
import re
from functools import lru_cache

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64

_N = r"(?:0|[1-9][0-9]{0,8})"                    # a number: at most 9 digits, no leading zero
_ID = r"[0-9A-Za-z-]+"
_PLAIN = re.compile(rf"({_N})\.({_N})\.({_N})")
_WREN = re.compile(rf"({_N})\.({_N})\.({_N})(?:-({_ID}(?:\.{_ID})*))?(?:\+{_ID}(?:\.{_ID})*)?")
_NUMBER = re.compile(_N)
_HERON = re.compile(rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?")
_CRANE = re.compile(rf"(?:({_N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_LONG_DIGITS = re.compile(r"[0-9]{10}")
_RUNS = re.compile(r"([^0-9]*)([0-9]*)")
_SUFFIX_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_END = ((0,), 0)                                 # the end of a crane part, as one more run


def _plain(text):
    found = _PLAIN.fullmatch(text)
    return tuple(int(part) for part in found.groups()) if found else None


def _wren(text):
    found = _WREN.fullmatch(text)
    if found is None:
        return None
    core = tuple(int(part) for part in found.groups()[:3])
    if found[4] is None:
        return core, 1, ()
    identifiers = []
    for identifier in found[4].split("."):
        if identifier.isdigit():
            if _NUMBER.fullmatch(identifier) is None:
                return None
            identifiers.append((1, int(identifier)))     # numeric: newer than alphanumeric
        else:
            identifiers.append((0, identifier))
    return core, 0, tuple(identifiers)


def _heron(text):
    found = _HERON.fullmatch(text)
    if found is None:
        return None
    epoch, release, pre, pre_number, other, other_number = found.groups()
    numbers = [int(part) for part in release.split(".")]
    while numbers and numbers[-1] == 0:                  # a shorter release is followed by zeros
        numbers.pop()
    kind, number = (pre, pre_number) if pre else (other, other_number)
    return int(epoch or 0), tuple(numbers), _SUFFIX_RANK[kind], int(number or 0)


def _character_weight(char):
    """crane: `~` is older than the end of a run, which is older than letters, then `.`, `+`."""
    return {"~": -1, ".": 300, "+": 301}.get(char) or ord(char)


def _part(text):
    runs = [(tuple(map(_character_weight, letters)) + (0,), int(digits or 0))
            for letters, digits in _RUNS.findall(text) if letters or digits]
    return (*runs, _END)


def _crane(text):
    found = _CRANE.fullmatch(text)
    if found is None or _LONG_DIGITS.search(text):
        return None
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _part(upstream), _part(revision or "0")


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


@lru_cache(maxsize=1 << 16)
def order_key(ecosystem: str, text):
    """The sort key of a version of `ecosystem`, or None if `text` is not one."""
    if not isinstance(text, str) or len(text) > LONGEST or ecosystem not in _PARSERS:
        return None
    return _PARSERS[ecosystem](text)
