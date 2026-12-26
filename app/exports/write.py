"""Makes the file of one export: ``python -m app.exports.write excel`` or ``pdf``.

It gets the contents on standard input, a line at a time, and gives the file on standard
output. It runs in a process of its own, without the database or any key, because laying out a
PDF takes much memory, and text from other systems is what it works on.

Neither kind of file is in memory whole. The rows of a sheet go straight into the file. A long
PDF is laid out in the parts that app/exports/pdf.py made, one after the other.
"""

from __future__ import annotations

import array
import datetime as dt
import gzip
import json
import os
import re
import resource
import shutil
import sys
import tempfile
from collections.abc import Iterable, Iterator
from types import SimpleNamespace
from typing import IO, Any

# A guard for the server. What is made at one time stays far under it.
_MOST_MEMORY = 3 * 2**30

# Not allowed in the XML of a spreadsheet, and invisible in a PDF.
_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")
# What makes Excel take a text for a formula when someone edits or copies the cell.
_FORMULA = ("=", "+", "-", "@", "\t", "\r")
_MOST_IN_CELL = 32_767
_CUT = " … (cut off: too long for a cell)"
_WIDEST = 60


# ---- Excel ----


def _plain(raw: str) -> str:
    text = _CONTROL.sub("\ufffd", raw)
    return text if len(text) <= _MOST_IN_CELL else text[: _MOST_IN_CELL - len(_CUT)] + _CUT


def excel(lines: Iterable[bytes], out: IO[bytes]) -> None:
    """``lines``: per sheet what it is, and then each of its rows, as app/exports/excel.py
    sends them."""
    from zipfile import ZIP_DEFLATED, ZipFile

    from openpyxl import Workbook
    from openpyxl.cell import WriteOnlyCell
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter
    from openpyxl.worksheet._writer import WorksheetWriter
    from openpyxl.writer.excel import ExcelWriter

    class Writer(ExcelWriter):
        """Its own save() keeps every sheet as a file of plain text until the end."""

        def _write_worksheets(self) -> None:
            for sheet in self.workbook.worksheets:
                self.manifest.append(sheet)

    book = Workbook(write_only=True)
    bold, fill = Font(name="Calibri", size=11, bold=True), PatternFill("solid", fgColor="DFE5EA")
    top = Alignment(horizontal="left", vertical="top", wrap_text=True)

    def cell(sheet: Any, raw: Any, head: bool = False) -> Any:
        if raw is None or raw == "":
            return None
        made = WriteOnlyCell(sheet)
        made.alignment = top
        match raw:
            case {"date": day}:
                made.value = dt.date.fromisoformat(day)
                made.number_format = "yyyy-mm-dd"
            case {"time": moment}:
                made.value = dt.datetime.fromisoformat(moment)
                made.number_format = "yyyy-mm-dd hh:mm"
            case str():
                text = _plain(raw)
                made.value = text
                # Always text, also when it looks like a formula.
                made.data_type = "s"
                made.quotePrefix = text.startswith(_FORMULA)
            case _:
                made.value = raw
        if head:
            made.font, made.fill = bold, fill
        return made

    # The names and sizes in it are filled in afterwards, so it has to be a real file.
    with tempfile.TemporaryFile() as file:
        archive = ZipFile(file, "w", ZIP_DEFLATED)
        lines = iter(lines)
        for number, line in enumerate(lines, 1):
            one = json.loads(line)
            sheet = book.create_sheet(one["title"])
            sheet._id = number
            columns, rows = one.get("columns"), one["rows"]
            for i, width in enumerate(one["widths"], 1):
                letter = get_column_letter(i)
                sheet.column_dimensions[letter].width = min(max(width, 8), _WIDEST)
            sheet.page_setup.orientation = "landscape"
            sheet.page_setup.fitToHeight = 0
            sheet.sheet_properties.pageSetUpPr.fitToPage = True
            if columns:
                sheet.freeze_panes = "B2"
                sheet.print_title_rows = "1:1"
                sheet.auto_filter.ref = f"A1:{get_column_letter(len(columns))}{rows + 1}"
            # Python cannot tell beforehand that the text of a sheet is over 2 GB, and Excel
            # objects to a small one that is marked as large.
            large = 2 * one["size"] + 100 * rows * len(one["widths"]) > 2**31
            with archive.open(sheet.path[1:], "w", force_zip64=large) as entry:
                sheet._writer = WorksheetWriter(sheet, out=entry)
                sheet._writer.write_top()
                if columns:
                    sheet.append([cell(sheet, words, True) for words in columns])
                heads = set(one.get("heads", ()))
                for i in range(1, rows + 1):
                    row = json.loads(next(lines))
                    if columns:
                        row = [row[place] if place < len(row) else None for place in one["order"]]
                    sheet.append([cell(sheet, value, i in heads) for value in row])
                sheet.close()
        Writer(book, archive).save()
        file.seek(0)
        shutil.copyfileobj(file, out)


# ---- PDF ----

# What app/templates/report.html leaves open in the parts of a long report.
_FIRST, _PAGES = "counter-reset: page 0", '"?"'
_PAGE_OF = re.compile(r'data-page="([a-z0-9-]+)"')


def pdf(lines: Iterable[bytes], out: IO[bytes]) -> None:
    """``lines``: a page of HTML each. The first is the front of the report, with its contents.
    Without others it is all of it."""
    lines = iter(lines)
    front = json.loads(next(lines))
    second = next(lines, None)
    if second is None:
        _laid_out(front).write_pdf(out)
        return
    with tempfile.TemporaryFile() as file:
        with gzip.GzipFile(fileobj=file, mode="wb", compresslevel=1) as kept:
            kept.write(second)
            kept.writelines(lines)

        def parts() -> Iterator[str]:
            file.seek(0)
            with gzip.GzipFile(fileobj=file, mode="rb") as kept:
                yield from map(json.loads, kept)

        # Only once all of it is laid out it is known how many pages there are, and which one
        # each section begins on.
        begins, number = [], 0
        sections: dict[str, int] = {}
        for part in _with(front, parts()):
            begins.append(number + 1)
            for page in _laid_out(part).pages:
                number += 1
                sections |= dict.fromkeys(page.anchors, number)

        front = _PAGE_OF.sub(lambda found: f'data-page="{sections.get(found[1], "")}"', front)
        joined = _Joined(out)
        for first, part in zip(begins, _with(front, parts()), strict=True):
            part = part.replace(_FIRST, f"counter-reset: page {first}", 1)
            made = _laid_out(part.replace(_PAGES, f'"{number}"', 1))
            if first == 1:
                # The contents lead to what is in another part.
                own = {name for page in made.pages for name in page.anchors}
                made.pages[0].anchors |= dict.fromkeys(sections.keys() - own, (0, 0, 0, 0))
            joined.add(made)
        joined.finish()


def _with(first: str, others: Iterator[str]) -> Iterator[str]:
    yield first
    yield from others


def _laid_out(given: str) -> Any:
    from weasyprint import HTML
    from weasyprint.urls import URLFetcher

    class Nothing(URLFetcher):
        """The page brings all it needs. Nothing is fetched, whatever a name contains."""

        def fetch(self, url: str, headers: Any = None) -> Any:
            raise ValueError("not fetched")

    return HTML(string=_CONTROL.sub("\ufffd", given), url_fetcher=Nothing()).render()


class _Joined:
    """Writes several laid out documents as one PDF, each as soon as it is there. The objects
    of a PDF are numbered, and refer to each other by number: those of each document go on
    where the one before it ended, so nothing in them has to change."""

    def __init__(self, out: IO[bytes]) -> None:
        import pydyf

        self._out = out
        self._pydyf = pydyf
        self._new = pydyf.PDF
        # Holds the list of pages, and at the end what is about all of it.
        self._whole = pydyf.PDF()
        # Where each object begins. The first three are not written yet.
        self._offsets = array.array("Q", [0] * len(self._whole.objects))
        self._at = 0
        self._places: dict[str, Any] = {}
        self._marks: list[Any] = []
        self._write(b"%PDF-1.7\n%\xf0\x9f\x96\xa4\n")

    def _write(self, data: bytes) -> None:
        self._out.write(data)
        self._at += len(data)

    def _object(self, one: Any) -> None:
        self._offsets[one.number] = self._at
        self._write(one.indirect + b"\n")

    def _empty(self) -> Any:
        """A PDF without anything of its own, for the next objects."""
        made = self._new()
        made.objects = [None] * len(self._offsets)
        made.pages = self._whole.pages
        return made

    def _objects(self, made: Any) -> None:
        more = made.objects[len(self._offsets) :]
        self._offsets.extend([0] * len(more))
        for one in more:
            self._object(one)

    def add(self, document: Any) -> None:
        from weasyprint import DEFAULT_OPTIONS
        from weasyprint.pdf import generate_pdf

        self._marks += [
            SimpleNamespace(bookmarks=page.bookmarks, height=page.height) for page in document.pages
        ]
        # Those of the whole are made at the end.
        document.make_bookmark_tree = lambda *_, **__: []
        self._pydyf.PDF = self._empty
        try:
            made = generate_pdf(document, None, 1, **DEFAULT_OPTIONS)
        finally:
            self._pydyf.PDF = self._new
        self._objects(made)
        names = made.catalog.get("Names", {}).get("Dests", {}).get("Names", ())
        for name, place in zip(names[::2], names[1::2], strict=True):
            self._places[name.string] = place
        self._whole.info |= made.info

    def finish(self) -> None:
        from weasyprint import Document
        from weasyprint.pdf.anchors import add_outlines

        last = self._empty()
        pages = last.page_references
        ends = SimpleNamespace(add_object=last.add_object, catalog={}, page_references=pages)
        tree = Document.make_bookmark_tree(SimpleNamespace(pages=self._marks), 0.75, True)
        add_outlines(ends, tree)
        last.add_object(self._whole.info)
        self._objects(last)

        names = self._pydyf.Array()
        for name in sorted(self._places):
            names += [self._pydyf.String(name), self._places[name]]
        catalog = self._whole.catalog
        catalog |= ends.catalog
        places = self._pydyf.Dictionary({"Names": names})
        catalog["Names"] = self._pydyf.Dictionary({"Dests": places})
        catalog["Lang"] = self._pydyf.String("en")
        self._object(self._whole.pages)
        self._object(catalog)

        begin, size = self._at, len(self._offsets)
        self._write(f"xref\n0 {size}\n0000000000 65535 f \n".encode())
        for offset in self._offsets[1:]:
            self._write(f"{offset:010} 00000 n \n".encode())
        info, root = self._whole.info.reference.decode(), catalog.reference.decode()
        self._write(f"trailer\n<</Size {size} /Root {root} /Info {info}>>\n".encode())
        self._write(f"startxref\n{begin}\n%%EOF\n".encode())


def main() -> None:
    os.nice(10)
    resource.setrlimit(resource.RLIMIT_AS, (_MOST_MEMORY, _MOST_MEMORY))
    {"excel": excel, "pdf": pdf}[sys.argv[1]](sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    main()
