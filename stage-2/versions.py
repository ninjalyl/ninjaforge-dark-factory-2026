"""Version grammars and orders for the four ecosystems (Stage 2). Stdlib only.

parse(ecosystem, text) -> key   (raises ValueError on invalid text)
Keys are hashable, totally ordered tuples; within one ecosystem two versions are the same
version iff their keys are equal. Keys of different ecosystems are never compared.
"""
from __future__ import annotations

import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
MAX_LEN = 64

_N = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN = re.compile(r"(%s)\.(%s)\.(%s)" % (_N, _N, _N))
_WREN = re.compile(r"(%s)\.(%s)\.(%s)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
                   r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?" % (_N, _N, _N))
_HERON = re.compile(r"(?:(%s)!)?(%s(?:\.%s){0,4})(?:(a|b|rc)(%s)|\.(post|dev)(%s))?"
                    % (_N, _N, _N, _N, _N))
_CRANE = re.compile(r"(?:(%s):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?" % _N)
_NUMID = re.compile(_N)
_DIGITS = re.compile(r"[0-9]+")
_RUNS = re.compile(r"([^0-9]*)([0-9]*)")

_HERON_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}


def _plain(t):
    m = _PLAIN.fullmatch(t)
    if not m:
        raise ValueError(t)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _wren(t):
    m = _WREN.fullmatch(t)
    if not m:
        raise ValueError(t)
    core = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    pre = m.group(4)
    if pre is None:
        return core + (1, ())
    ids = []
    for ident in pre.split("."):
        if ident.isdigit() and ident.isascii():
            if not _NUMID.fullmatch(ident):
                raise ValueError(t)
            ids.append((1, int(ident), ""))       # numeric is newer than alphanumeric
        else:
            ids.append((0, 0, ident))
    return core + (0, tuple(ids))


def _heron(t):
    m = _HERON.fullmatch(t)
    if not m:
        raise ValueError(t)
    epoch = int(m.group(1)) if m.group(1) is not None else 0
    rel = [int(x) for x in m.group(2).split(".")]
    rel += [0] * (5 - len(rel))
    if m.group(3) is not None:
        kind, num = m.group(3), int(m.group(4))
    elif m.group(5) is not None:
        kind, num = m.group(5), int(m.group(6))
    else:
        kind, num = None, 0
    return (epoch, tuple(rel), _HERON_RANK[kind], num)


def _char_key(c):
    if c == "~":
        return 0
    if c == ".":
        return 300
    if c == "+":
        return 301
    return 2 + ord(c)  # letters; end of run is 1


_FILLER = ((1,), 0)


def _crane_part(s):
    pairs = []
    pos = 0
    n = len(s)
    while True:
        m = _RUNS.match(s, pos)
        nd, dg = m.group(1), m.group(2)
        if len(dg) > 9:
            raise ValueError(s)
        pairs.append((tuple(_char_key(c) for c in nd) + (1,), int(dg) if dg else 0))
        pos = m.end()
        if pos >= n:
            break
    while len(pairs) > 1 and pairs[-1] == _FILLER:
        pairs.pop()
    pairs.append(_FILLER)  # terminator: compares like the implicit empty runs
    return tuple(pairs)


def _crane(t):
    m = _CRANE.fullmatch(t)
    if not m:
        raise ValueError(t)
    epoch = int(m.group(1)) if m.group(1) is not None else 0
    rev = m.group(3) if m.group(3) is not None else "0"
    return (epoch, _crane_part(m.group(2)), _crane_part(rev))


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


def parse(ecosystem: str, text: str):
    """The order key of `text` as a version of `ecosystem`; ValueError when invalid."""
    if not isinstance(text, str) or not text or len(text) > MAX_LEN or not text.isascii():
        raise ValueError(text)
    try:
        return _PARSERS[ecosystem](text)
    except KeyError:
        raise ValueError(ecosystem) from None
