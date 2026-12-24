"""Release notes as a page shows them: the part of Markdown that they are written in.

Everything is escaped, and the only addresses that become links are https ones and files of
InfraLedger's own repository.
"""

from __future__ import annotations

import re

from markupsafe import Markup, escape

_INLINE = re.compile(
    r"`(?P<code>[^`]{1,500})`"
    r"|!?\[(?P<words>[^\[\]]{1,500})\]\((?P<to>[^()\s]{1,500})\)"
    r"|\*\*(?P<bold>[^*]{1,500})\*\*"
    r"|(?P<url>https://[^\s<>()\[\]`*]{1,500}[^\s<>()\[\]`*.,;:!?'\"])"
)
_HEADING = re.compile(r"#{1,6}\s+(.*)")
_ITEM = re.compile(r"\s*(?:[-*+]|\d{1,3}[.)])\s+(.*)")
_FILE = re.compile(r"[\w][\w./-]*(?:#[\w-]*)?", re.ASCII)
_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)


def _address(to: str, files: str) -> str:
    if to.startswith("https://"):
        return to
    return f"{files}/{to}" if _FILE.fullmatch(to) and ".." not in to else ""


def _inline(words: str, files: str) -> Markup:
    done, at = Markup(), 0
    for match in _INLINE.finditer(words):
        done += escape(words[at : match.start()])
        at = match.end()
        if match["code"]:
            done += Markup("<code>{}</code>").format(match["code"])
        elif match["bold"]:
            done += Markup("<strong>{}</strong>").format(_inline(match["bold"], files))
        elif match["url"]:
            done += Markup('<a href="{0}">{0}</a>').format(match["url"])
        elif to := _address(match["to"], files):
            done += Markup('<a href="{}">{}</a>').format(to, match["words"])
        else:
            done += escape(match["words"])
    return done + escape(words[at:])


def _without_comments(text: str) -> str:
    # Nothing after the last "-->" can be a comment. Looking there anyway would read the rest of
    # the text once for every "<!--" in it.
    end = text.rfind("-->") + 3 if "-->" in text else 0
    return _COMMENT.sub("", text[:end]) + text[end:]


def html(text: str, files: str) -> Markup:
    """``files`` is the address that the files of the repository are under."""
    done: list[Markup] = []
    # What the lines being read belong to: "p", "li", "pre" for a table, or nothing.
    kind, lines = "", []
    in_list = False

    def close() -> None:
        nonlocal kind, lines
        if kind == "pre":
            done.append(Markup("<pre>{}</pre>").format("\n".join(lines)))
        elif kind:
            words = _inline(" ".join(line.strip() for line in lines), files)
            done.append(Markup(f"<{kind}>{{}}</{kind}>").format(words))
        kind, lines = "", []

    def listing(on: bool) -> None:
        nonlocal in_list
        if on != in_list:
            done.append(Markup("<ul>") if on else Markup("</ul>"))
        in_list = on

    fenced = False
    for line in _without_comments(text).splitlines():
        if line.strip().startswith("```"):
            close()
            listing(False)
            fenced = not fenced
            kind = "pre" if fenced else ""
        elif fenced:
            lines.append(line)
        elif not line.strip():
            close()
        elif found := _HEADING.fullmatch(line):
            close()
            listing(False)
            done.append(Markup("<h3>{}</h3>").format(_inline(found[1], files)))
        elif found := _ITEM.fullmatch(line):
            close()
            listing(True)
            kind, lines = "li", [found[1]]
        elif line.startswith("|"):
            if kind != "pre":
                close()
                listing(False)
                kind = "pre"
            lines.append(line)
        elif kind in ("p", "li"):
            lines.append(line)
        else:
            close()
            listing(False)
            kind, lines = "p", [line]
    close()
    listing(False)
    return Markup("\n").join(done)
