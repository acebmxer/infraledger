"""Long lists, one page at a time."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Annotated, Any
from urllib.parse import urlencode

from fastapi import Query
from sqlalchemy import Select
from sqlalchemy.orm import Session

PER_PAGE = 50

PageNumber = Annotated[int, Query(alias="page", ge=1, le=1_000_000)]


@dataclass(frozen=True)
class Found:
    rows: list[Any]
    number: int
    more: bool

    def link(self, number: int, chosen: Mapping[str, str]) -> str:
        """The address of another page of the same list."""
        return "?" + urlencode({k: v for k, v in chosen.items() if v} | {"page": number})


def take_page(db: Session, query: Select, number: int) -> Found:
    # One row more than shown tells whether there is a next page.
    rows = list(db.scalars(query.offset((number - 1) * PER_PAGE).limit(PER_PAGE + 1)))
    return Found(rows[:PER_PAGE], number, len(rows) > PER_PAGE)
