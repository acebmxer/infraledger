"""No pattern may take long on what a device answers: Python runs one without letting any
other thread go on. A slow one keeps its source from being read until that is stopped, and a
connection test with it holds up the web pages."""

from __future__ import annotations

import ast
import importlib
import re
import time
from collections.abc import Iterator
from pathlib import Path
from re import _constants as code
from re import _parser

import pytest

from app.collectors.cli_systems import SYSTEMS
from app.collectors.products import _PLAIN_SYSTEMS, PRODUCTS
from app.collectors.recognise import _BY_PAGE

APP = Path(__file__).parent.parent / "app"
FLAGS = {"I": re.I, "IGNORECASE": re.I, "M": re.M, "MULTILINE": re.M, "S": re.S, "DOTALL": re.S}
CALLS = {"search", "match", "fullmatch", "findall", "finditer", "split", "sub"}
# Those of app/collectors/cli_systems.py that hand their first argument to ``re``.
HELPERS = {"_find": ("search", "{}"), "_said": ("search", "{}"), "_blocks": ("split", "^(?={})")}
# The code around these sees to it: the first only gets short text, and the other only text
# that ends with what it looks for.
GUARDED = {"_LOGIN_IN_ADDRESS", "_COMMENT"}

# Short ones first, because one that grows with the third power would take minutes on the
# others. A long pattern needs a longer text to start to fit often enough.
LENGTHS = (200, 2_000)
STARTS = 80
# Four times the text takes one that is good about four times as long, and any other sixteen.
MOST = 8
UNITS = (
    *(" ", "\t", "\n", "a", "A", "0", "-", "_", ".", ",", ":", ";", "=", "/", "\\", "|", "#", "%"),
    *('"', "'", "<", ">", "(", ")", "[", "]", "{", "}", "*", "a ", " a", "a  ", "0 ", "a.", "0."),
    *("a-", "a:", "a=", "a,", "a/", "a;", '"a', "a\n", "\n ", "\n a"),
)

REPEATS = (code.MAX_REPEAT, code.MIN_REPEAT, code.POSSESSIVE_REPEAT)

Pattern = tuple[str, int, str]


def _written(file: Path) -> Iterator[tuple[int, Pattern]]:
    """Those that stand in a call of ``re`` or of a helper: the line, the pattern, its flags
    and how it is used."""
    for node in ast.walk(ast.parse(file.read_text())):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        first, name = node.args[0], ast.unparse(node.func)
        if not isinstance(first, ast.Constant) or not isinstance(first.value, str):
            continue
        flags = 0
        for given in (*node.args[1:], *(one.value for one in node.keywords)):
            for one in ast.walk(given):
                if isinstance(one, ast.Attribute):
                    flags |= FLAGS.get(one.attr, 0)
        if name in HELPERS:
            how, whole = HELPERS[name]
            yield node.lineno, (whole.format(first.value), int(flags or re.M), how)
        elif name.startswith("re.") and name[3:] in CALLS:
            yield node.lineno, (first.value, int(flags), name[3:])


def _kept(file: Path) -> Iterator[tuple[str, Pattern]]:
    """Those that a module made once and keeps under a name."""
    place = ".".join(file.relative_to(APP.parent).with_suffix("").parts)
    module = importlib.import_module(place.removesuffix(".__init__"))
    here = _uses(file)
    for name, one in vars(module).items():
        if isinstance(one, re.Pattern) and isinstance(one.pattern, str) and name not in GUARDED:
            for how in here.get(name) or USES.get(name, {"search"}):
                yield name, (one.pattern, one.flags & ~re.U, how)


def _uses(*files: Path) -> dict[str, set[str]]:
    """By the name of a pattern: how these files use it."""
    found: dict[str, set[str]] = {}
    for file in files:
        for node in ast.walk(ast.parse(file.read_text())):
            if isinstance(node, ast.Attribute) and node.attr in CALLS:
                name = ast.unparse(node.value).rpartition(".")[2]
                found.setdefault(name, set()).add(node.attr)
    return found


USES = _uses(*APP.rglob("*.py"))


def _patterns() -> dict[Pattern, str]:
    """All of the app, with where each is."""
    found: dict[Pattern, str] = {}
    for file in sorted(APP.rglob("*.py")):
        where = file.relative_to(APP)
        if where.parts[0] == "migrations" or file.name == "__main__.py":
            continue
        for place, pattern in (*_written(file), *_kept(file)):
            found.setdefault(pattern, f"{where}:{place}")
    for sign, way in _BY_PAGE:
        found[sign, int(re.I | re.M), "search"] = f"page:{way}"
    for system in SYSTEMS:
        found[system.sign, int(re.M), "search"] = f"system:{system.name}"
    for sign, name in _PLAIN_SYSTEMS:
        found[sign, 0, "search"] = f"named:{name}"
    for product in PRODUCTS:
        if product.about:
            pattern = (product.about.pattern, product.about.flags & ~re.U, "match")
            found[pattern] = f"product:{product.name}"
        for sign, name in product.systems:
            found[sign, 0, "search"] = f"named:{name}"
        for what, _ in product.tidy:
            found[what, 0, "sub"] = f"tidy:{product.name}"
    return found


# ---- texts that nearly fit ----


def _fits_set(items: list, letter: str) -> bool:
    kinds = {code.CATEGORY_DIGIT: r"\d", code.CATEGORY_SPACE: r"\s", code.CATEGORY_WORD: r"\w"}
    kinds |= {code.CATEGORY_NOT_DIGIT: r"\D", code.CATEGORY_NOT_SPACE: r"\S"}
    kinds |= {code.CATEGORY_NOT_WORD: r"\W"}
    hit = any(
        (kind is code.LITERAL and value == ord(letter))
        or (kind is code.RANGE and value[0] <= ord(letter) <= value[1])
        or (kind is code.CATEGORY and re.match(kinds[value], letter))
        for kind, value in items
    )
    return hit != (items[0][0] is code.NEGATE)


def _example(parsed) -> str:
    """The shortest text that fits, or nearly: what stands around it is not looked at."""
    letters = "a0 A.-:/=x\n\t;,<\"'" + "".join(map(chr, range(127)))
    found = ""
    for kind, value in parsed:
        if kind is code.LITERAL:
            found += chr(value)
        elif kind is code.NOT_LITERAL:
            found += next(one for one in letters if ord(one) != value)
        elif kind is code.ANY:
            found += "a"
        elif kind is code.IN:
            found += next((one for one in letters if _fits_set(value, one)), "")
        elif kind is code.BRANCH:
            found += _example(value[1][0])
        elif kind is code.SUBPATTERN:
            found += _example(value[3])
        elif kind is code.ATOMIC_GROUP:
            found += _example(value)
        elif kind in REPEATS:
            found += _example(value[2]) * value[0]
    return found


def _repeats(parsed, before: str = "") -> Iterator[tuple[str, str]]:
    """Each part that can repeat for long: what fits up to there, and what fits it once."""
    for step in parsed:
        kind, value = step
        if kind in REPEATS:
            if value[1] is code.MAXREPEAT or value[1] >= 30:
                yield before, _example(value[2])
            yield from _repeats(value[2], before)
        elif kind is code.BRANCH:
            for one in value[1]:
                yield from _repeats(one, before)
        elif kind is code.SUBPATTERN:
            yield from _repeats(value[3], before)
        elif kind in (code.ASSERT, code.ASSERT_NOT):
            yield from _repeats(value[1], before)
        elif kind is code.ATOMIC_GROUP:
            yield from _repeats(value, before)
        before += _example([step])


def _hostile(pattern: str, flags: int, length: int) -> Iterator[str]:
    """Texts that fit up to a part that repeats, go on with that for long, and never fit in
    the end. Also those that start to fit again and again."""
    parsed = _parser.parse(pattern, flags)
    for before, once in dict.fromkeys(_repeats(parsed)):
        for unit in dict.fromkeys((once or "a", *UNITS)):
            long = before + unit * (length // len(unit))
            yield long + "\x01"
            yield long + "\n\x01"
            yield (before + unit) * (length // len(before + unit)) + "\x01"
    whole = _example(parsed)
    for end in range(1, len(whole) + 1):
        yield whole[:end] * (length // end) + "\x01"
        yield f"{whole[:end]}\n" * (length // (end + 1)) + "\x01"


def _time(use, text: str) -> float:
    before = time.perf_counter()
    use(text)
    return time.perf_counter() - before


def slow_on(pattern: str, flags: int, how: str) -> str:
    """The start of a text on which its time grows faster than the text, or empty."""
    fits = re.compile(pattern, flags)
    if how in ("match", "fullmatch", "search"):
        use = getattr(fits, how)
    else:

        def use(text: str) -> None:
            for _ in fits.finditer(text):
                pass

    whole = len(_example(_parser.parse(pattern, flags)))
    for length in (*LENGTHS, STARTS * whole) if STARTS * whole > LENGTHS[-1] else LENGTHS:
        longer = _hostile(pattern, flags, 4 * length)
        for text, four in zip(_hostile(pattern, flags, length), longer, strict=True):
            # Far less than this for each letter is what any pattern takes.
            if _time(use, text) < length * 1e-7 + 3e-5:
                continue
            # Another program can hold up one try, and hardly five in a row.
            if all(_time(use, four) > MOST * _time(use, text) for _ in range(5)):
                return text[:80]
    return ""


@pytest.mark.parametrize(
    ("pattern", "flags", "how"), [pytest.param(*one, id=at) for one, at in _patterns().items()]
)
def test_a_pattern_is_quick_on_any_text(pattern, flags, how):
    assert not slow_on(pattern, flags, how)


@pytest.mark.parametrize(
    "pattern",
    [r"<title>[^<]*- Login</title>[\s\S]*\bpfSense\b", r"(\w+)=([^;]*)", r"^\s*Port: (\S+)",
     r"^\d+ +(\S.*?) +active", r"id (\d+) +\S.*? {2,}(\S+) +\S+ *$", r"<!--.*?-->"],
)  # fmt: skip
def test_a_slow_pattern_is_found(pattern):
    assert slow_on(pattern, int(re.M), "search")
