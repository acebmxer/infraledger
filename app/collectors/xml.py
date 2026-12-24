"""Finding things in XML by their names, whatever the namespace in front of those is."""

from __future__ import annotations

from collections.abc import Iterator
from xml.etree.ElementTree import Element


def local(name: str) -> str:
    return name.rpartition("}")[2]


def every(where: Element | None, name: str) -> Iterator[Element]:
    """All with this name, however deep."""
    return (one for one in (where.iter() if where is not None else ()) if local(one.tag) == name)


def first(where: Element | None, *names: str) -> Element | None:
    """What is found by going down through ``names``, each however deep."""
    for name in names:
        where = next(every(where, name), None)
    return where


def words(where: Element | None, *names: str) -> str:
    found = first(where, *names)
    return " ".join((found.text or "").split()) if found is not None else ""


def child(where: Element | None, *names: str) -> Element | None:
    """What is found by going down through ``names``, each right below the one before."""
    for name in names:
        where = next(
            (o for o in (where if where is not None else ()) if local(o.tag) == name), None
        )
    return where


def value(where: Element | None, *names: str) -> str:
    found = child(where, *names)
    return " ".join((found.text or "").split()) if found is not None else ""


def children(where: Element | None, name: str) -> list[Element]:
    return [one for one in (where if where is not None else ()) if local(one.tag) == name]
