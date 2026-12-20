"""The four ecosystems and their versions (stage 2, "Versions").

`parse` turns the text of a version into a key. Keys of one ecosystem compare with `<` in
the ecosystem's order, and two keys are equal exactly when the versions are the same version.
"""
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64

_NUMBER = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN = re.compile(rf"({_NUMBER})\.({_NUMBER})\.({_NUMBER})")
_WREN = re.compile(rf"({_NUMBER})\.({_NUMBER})\.({_NUMBER})"
                   r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
                   r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
_HERON = re.compile(rf"(?:({_NUMBER})!)?({_NUMBER}(?:\.{_NUMBER}){{0,4}})"
                    rf"(?:(a|b|rc)({_NUMBER})|\.(post|dev)({_NUMBER}))?")
_CRANE = re.compile(r"(?:(" + _NUMBER + r"):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_NUMERIC = re.compile(r"[0-9]+")
_LONG_DIGITS = re.compile(r"[0-9]{10}")
_RUN = re.compile(r"([^0-9]*)([0-9]*)")

_SUFFIX_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, "": 4, "post": 5}
_CRANE_CHAR = {"~": -1, ".": 1000, "+": 1001}
_NEUTRAL = (0,)
_CRANE_RUNS = 2 * (LONGEST + 2)     # enough runs for any text of at most 64 characters


class Key(tuple):
    """A key that is long to hash, which hashes only once."""

    def __hash__(self):
        try:
            return self.hashed
        except AttributeError:
            self.hashed = tuple.__hash__(self)
            return self.hashed


def _plain(found) -> tuple:
    return tuple(int(part) for part in found.groups())


def _wren(found):
    major, minor, patch, pre = found.groups()
    if pre is None:
        return int(major), int(minor), int(patch), (1,)
    ids = []
    for ident in pre.split("."):
        if _NUMERIC.fullmatch(ident):
            if not re.fullmatch(_NUMBER, ident):
                return None
            ids.append((1, int(ident), ""))
        else:
            ids.append((0, 0, ident))
    return int(major), int(minor), int(patch), (0, tuple(ids))


def _heron(found):
    epoch, release, letters, letter_no, dotted, dotted_no = found.groups()
    numbers = [int(part) for part in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    kind, number = (letters, letter_no) if letters else (dotted, dotted_no)
    return (int(epoch or 0), tuple(numbers), _SUFFIX_RANK[kind or ""], int(number or 0))


def _crane_part(text: str) -> tuple:
    """A part as runs padded with the neutral run, so that a short part compares as if it
    went on with empty runs."""
    runs = []
    position = 0
    while position < len(text):
        letters, digits = _RUN.match(text, position).groups()
        runs.append(tuple(_crane_char(char) for char in letters) + _NEUTRAL)
        runs.append((int(digits or 0),))
        position += len(letters) + len(digits)
    return tuple(runs) + (_NEUTRAL,) * (_CRANE_RUNS - len(runs))


def _crane_char(char: str) -> int:
    return _CRANE_CHAR.get(char, 100 + ord(char))


def _crane(found):
    epoch, upstream, revision = found.groups()
    if _LONG_DIGITS.search(upstream) or (revision and _LONG_DIGITS.search(revision)):
        return None
    return Key((int(epoch or 0), _crane_part(upstream), _crane_part(revision or "0")))


_PARSERS = {"plain": (_PLAIN, _plain), "wren": (_WREN, _wren), "heron": (_HERON, _heron),
            "crane": (_CRANE, _crane)}


def parse(ecosystem: str, text):
    """The key of a version of `ecosystem`, or None when `text` is not one."""
    if not isinstance(text, str) or len(text) > LONGEST:
        return None
    pattern, make = _PARSERS[ecosystem]
    found = pattern.fullmatch(text)
    return make(found) if found else None
