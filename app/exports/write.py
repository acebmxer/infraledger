"""Makes the file of one export: ``python -m app.exports.write excel`` or ``pdf``.

It gets the contents on standard input and gives the file on standard output. It runs in a
process of its own, without the database or any key, because laying out a long PDF takes
seconds and much memory: the pages stay quick, and the memory comes back at the end.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import re
import resource
import sys
from typing import Any

# A file of the largest size that is allowed stays well under this.
_MOST_MEMORY = 3 * 2**30

# Not allowed in the XML of a spreadsheet, and invisible in a PDF.
_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")
# What makes Excel take a text for a formula when someone edits or copies the cell.
_FORMULA = ("=", "+", "-", "@", "\t", "\r")
_MOST_IN_CELL = 32_767
_CUT = " … (cut off: too long for a cell)"


# ---- Excel ----


def _plain(raw: str) -> str:
    text = _CONTROL.sub("\ufffd", raw)
    return text if len(text) <= _MOST_IN_CELL else text[: _MOST_IN_CELL - len(_CUT)] + _CUT


def excel(given: list[dict[str, Any]]) -> bytes:
    from openpyxl import Workbook
    from openpyxl.cell import WriteOnlyCell
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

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

    for one in given:
        sheet = book.create_sheet(one["title"])
        columns, rows = one["columns"], one["rows"]
        heads = set(one.get("heads", ()))
        for number, width in enumerate(_widths(columns, rows), 1):
            sheet.column_dimensions[get_column_letter(number)].width = width
        sheet.page_setup.orientation = "landscape"
        sheet.page_setup.fitToHeight = 0
        sheet.sheet_properties.pageSetUpPr.fitToPage = True
        if columns:
            sheet.freeze_panes = "B2"
            sheet.print_title_rows = "1:1"
            sheet.auto_filter.ref = f"A1:{get_column_letter(len(columns))}{len(rows) + 1}"
            sheet.append([cell(sheet, words, True) for words in columns])
            for row in rows:
                sheet.append([cell(sheet, value) for value in row])
        else:
            for number, row in enumerate(rows, 1):
                sheet.append([cell(sheet, value, number in heads) for value in row])
    file = io.BytesIO()
    book.save(file)
    return file.getvalue()


def _widths(columns: list[str] | None, rows: list[list[Any]]) -> list[int]:
    """Wide enough for most of what is in each column; longer text wraps."""
    widths = [len(words) + 4 for words in columns or ()]
    for row in rows[:2000]:
        for i, value in enumerate(row):
            if i == len(widths):
                widths.append(10)
            if isinstance(value, dict):
                size = 17
            else:
                lines = "" if value is None else str(value)
                size = max(map(len, lines.splitlines()), default=0) + 2
            widths[i] = max(widths[i], size)
    return [min(max(width, 8), 60) for width in widths]


# ---- PDF ----


def pdf(given: str) -> bytes:
    from weasyprint import HTML
    from weasyprint.urls import URLFetcher

    class Nothing(URLFetcher):
        """The page brings all it needs. Nothing is fetched, whatever a name contains."""

        def fetch(self, url: str, headers: Any = None) -> Any:
            raise ValueError("not fetched")

    return HTML(string=_CONTROL.sub("\ufffd", given), url_fetcher=Nothing()).write_pdf()


def main() -> None:
    os.nice(10)
    resource.setrlimit(resource.RLIMIT_AS, (_MOST_MEMORY, _MOST_MEMORY))
    make = {"excel": excel, "pdf": pdf}[sys.argv[1]]
    given = json.load(sys.stdin.buffer)
    sys.stdout.buffer.write(make(given))


if __name__ == "__main__":
    main()
