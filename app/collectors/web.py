"""Reading a web API: one answer at a time, within limits, and errors in words for people."""

from __future__ import annotations

import re
import ssl
import time
from typing import Any

import httpx

from app.collectors import recorder, tls
from app.collectors.base import CollectorError

_LARGEST_ANSWER = 64 * 1024 * 1024
_LONGEST_ANSWER = 120  # seconds, for one answer


class Unavailable(Exception):
    """One thing could not be read; the others may still be."""


def checked_token(token: str) -> str:
    """For a header. Checked here because the error a bad header gives repeats the header."""
    if not re.fullmatch(r"[\x21-\x3a\x3c-\x7e]+", token):
        raise CollectorError("The stored token has characters that no token has.")
    return token


def not_trusted(where: str, exc: BaseException) -> tls.NotTrusted | None:
    """When the certificate is what is wrong, that in words."""
    cause: BaseException | None = exc
    while cause is not None:
        if isinstance(cause, ssl.SSLCertVerificationError):
            return tls.NotTrusted(
                f"The certificate of {where} is not trusted ({cause.verify_message}). "
                "An admin can look at it under Test connection and trust it."
            )
        cause = cause.__cause__ or cause.__context__
    return None


class Web:
    """A server that is only ever asked things. Its login is in ``headers``."""

    def __init__(
        self,
        url: str,
        headers: dict[str, str],
        certificate: str | None,
        trust: ssl.SSLContext | None = None,
        *,
        largest: int = _LARGEST_ANSWER,
    ) -> None:
        """``trust``: in place of what ``certificate`` makes, where no login goes along.
        ``largest``: how many bytes one answer may have."""
        self._largest = largest
        self.url = url
        self.http = httpx.Client(
            base_url=url,
            headers=headers | {"User-Agent": "InfraLedger"},
            verify=trust or tls.context(certificate),
            timeout=httpx.Timeout(30, connect=10),
            # The login must not follow a redirect to another server.
            follow_redirects=False,
            trust_env=False,
        )

    def close(self) -> None:
        self.http.close()

    def explain(self, exc: httpx.HTTPError) -> CollectorError:
        if problem := not_trusted(self.url, exc):
            return problem
        if isinstance(exc, httpx.TimeoutException):
            return CollectorError(f"{self.url} did not answer in time.")
        return CollectorError(f"{self.url} cannot be reached: {exc}.")

    def get(self, path: str, params: dict[str, str] | None = None) -> httpx.Response:
        return self.ask("GET", path, params)

    def ask(
        self,
        method: str,
        path: str,
        params: dict[str, str] | None = None,
        *,
        note: str | None = None,
        **more: Any,
    ) -> httpx.Response:
        """One answer, read whole and within limits. Some servers take a question only as a
        POST, with its words in ``more``. ``note``: what a sample calls the question, or empty
        for a sign-in, which is no part of one."""
        until = time.monotonic() + _LONGEST_ANSWER
        try:
            with self.http.stream(method, path, params=params or {}, **more) as got:
                body = bytearray()
                for chunk in got.iter_bytes():
                    body += chunk
                    if len(body) > self._largest or time.monotonic() > until:
                        raise Unavailable("the answer is too large or too slow")
        except httpx.HTTPError as exc:
            raise self.explain(exc) from exc
        wanted = ("location", "content-type", "retry-after", "x-auth-token", "www-authenticate")
        wanted += ("x-dockhand-env-error",)
        headers = {key: value for key, value in got.headers.items() if key in wanted}
        if note != "":
            given = "&".join(f"{key}={value}" for key, value in (params or {}).items())
            asked = note or f"{method} {path}" + (f"?{given}" if given else "")
            words = bytes(body).decode("utf-8", "replace")
            recorder.note(f"{asked} (status {got.status_code})", words)
        return httpx.Response(got.status_code, headers=headers, content=bytes(body))

    def elsewhere(self, answer: httpx.Response) -> CollectorError:
        return CollectorError(
            f"{self.url} sends visitors on to {answer.headers.get('location', 'elsewhere')}. "
            "Use the address it ends up at."
        )
