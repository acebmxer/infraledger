"""Reads one source in a process of its own: ``python -m app.reading``.

Python lets only one thread work at a time, so an answer that keeps it busy would hold up all
other sources, and a thread cannot be stopped. A process can. It gets what to read, with the
login for it, on standard input, and gives what it found on standard output. It never sees
the database: app/sync.py does all the writing. A connection test and a sample are read the
same way, so that they cannot hold up the web pages.
"""

from __future__ import annotations

import io
import logging
import os
import pickle
import subprocess
import sys
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Any

from app.collectors.base import CollectorError, Refused, WayRead, remembered
from app.collectors.tls import NotTrusted
from app.logging_conf import configure_logging

log = logging.getLogger("infraledger.reading")

# For everything of one source. Reading a device in all ways, each as slow as it may be, stays
# under this.
LONGEST = 30 * 60
UNEXPECTED = "Something unexpected went wrong. The log has the details."

Opening = Callable[[], AbstractContextManager]
# What a failure can be besides a CollectorError, for who asks. Others arrive as that one.
_KINDS = (Refused, NotTrusted)


def read[Found](opening: Opening, reader: Callable[[Any], Found]) -> Found:
    """What ``reader`` finds over the connection, or CollectorError. Both are sent to the
    other process, so they have to be functions of a module, or a ``partial`` of one."""
    # The settings of this container are not for it.
    env = {key: value for key, value in os.environ.items() if not key.startswith("INFRALEDGER_")}
    level = logging.getLevelName(logging.getLogger().getEffectiveLevel())
    try:
        done = subprocess.run(
            [sys.executable, "-m", "app.reading", level],
            input=pickle.dumps((opening, reader, dict(remembered))),
            stdout=subprocess.PIPE,  # and its log goes where that of this process goes
            cwd=Path(__file__).parents[1],
            env=env,
            timeout=LONGEST,
        )
        said, stopped = done.stdout, False
    except subprocess.TimeoutExpired as exc:
        said, stopped = exc.stdout or b"", True

    trying, ways = "", {}
    for kind, what, learned in _messages(said):
        remembered.update(learned)
        if kind == "found":
            return what
        if kind == "failed":
            words, sort, ways = what
            raise _failure(words, ways, sort)
        # A device: the way that is tried now, or how that went.
        trying, outcome = what
        if outcome is not None:
            ways[trying], trying = outcome, ""
    if stopped:
        words = f"Reading took longer than {LONGEST // 60} minutes, so it was stopped."
    else:
        log.error("the process that read a source ended early (%s)", done.returncode)
        words = UNEXPECTED
    if trying:
        from app.collectors.ways import WAYS  # not above: the other process may do without

        ways[trying] = WayRead(error=words)
        words = f"{WAYS[trying].label}: {words}"
    raise _failure(words, ways)


def _failure(
    words: str, ways: dict[str, WayRead] | None, kind: type[CollectorError] = CollectorError
) -> CollectorError:
    failed = kind(words)
    failed.ways = ways
    return failed


def _messages(said: bytes) -> Iterator[tuple[str, Any, dict]]:
    """Whatever came whole: the last one is cut off when the process was stopped."""
    stream = io.BytesIO(said)
    while True:
        try:
            message = pickle.load(stream)
        except (EOFError, pickle.UnpicklingError):
            return
        yield message


def main() -> None:
    """The other process."""
    configure_logging(sys.argv[1])
    # What a library prints goes to the log, and not in between the messages.
    out = os.fdopen(os.dup(1), "wb")
    os.dup2(2, 1)

    def tell(kind: str, what: Any) -> None:
        pickle.dump((kind, what, dict(remembered)), out)
        out.flush()

    opening, reader, learned = pickle.load(sys.stdin.buffer)
    remembered.update(learned)
    code = 0
    try:
        with opening() as client:
            if hasattr(client, "progress"):
                client.progress = lambda way, outcome: tell("way", (way, outcome))
            found = reader(client)
        tell("found", found)
    except CollectorError as exc:
        # Not the exception itself: some are made from something else than their words.
        sort = next((one for one in _KINDS if isinstance(exc, one)), CollectorError)
        tell("failed", (str(exc), sort, exc.ways))
    except Exception:
        log.exception("reading failed")
        code = 1
    # At once: a thread that a library left behind must not hold this up.
    logging.shutdown()
    os._exit(code)


if __name__ == "__main__":
    main()
