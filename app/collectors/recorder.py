"""Keeps what a device answered, word for word, while someone makes a sample of it.

Off unless ``recording()`` is in use, so an ordinary reading keeps nothing. What is kept still
has names, addresses and serial numbers in it: app/sample.py takes those out. The code that
talks to devices calls ``note()`` for every answer, except those of a sign-in.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import NamedTuple


class Exchange(NamedTuple):
    asked: str
    # Text, or what the answer was read into: dictionaries, lists, numbers and bytes.
    answered: object


_kept: ContextVar[list[Exchange] | None] = ContextVar("kept", default=None)


@contextmanager
def recording() -> Iterator[list[Exchange]]:
    kept: list[Exchange] = []
    before = _kept.set(kept)
    try:
        yield kept
    finally:
        _kept.reset(before)


def note(asked: str, answered: object) -> None:
    kept = _kept.get()
    if kept is not None:
        kept.append(Exchange(asked, answered))
