"""Trusting a source's certificate: through the usual authorities, or one by one.

Much equipment signs its own certificate. An admin looks at it once and trusts
exactly that one; any other certificate is then refused.
"""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from app.collectors.base import CollectorError

# OpenSSL's X509_V_FLAG_NO_CHECK_TIME, which Python's ssl has no name for.
_NO_CHECK_TIME = 0x200000


class NotTrusted(CollectorError):
    """The server's certificate is neither from a known authority nor trusted by an admin."""


@dataclass(frozen=True)
class Certificate:
    pem: str
    fingerprint: str
    subject: str
    expires: str


def _context(trusted_pem: str | None = None) -> ssl.SSLContext:
    """What every connection starts from: certificates are checked, and no old TLS."""
    result = ssl.create_default_context(cadata=trusted_pem)
    result.minimum_version = ssl.TLSVersion.TLSv1_2
    return result


def context(trusted_pem: str | None) -> ssl.SSLContext:
    result = _context(trusted_pem or None)
    if not trusted_pem:
        return result
    # The certificate itself was checked by a person, whatever name it carries and
    # whoever signed it.
    result.check_hostname = False
    result.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    result.verify_flags &= ~ssl.VERIFY_X509_STRICT
    # Its dates do not count either: some equipment keeps using one that has ended (#14).
    result.verify_flags |= _NO_CHECK_TIME
    return result


def unchecked() -> ssl.SSLContext:
    """Accepts any certificate. Only for where no login goes along."""
    result = _context()
    result.check_hostname = False
    result.verify_mode = ssl.CERT_NONE
    return result


def describe(pem: str) -> Certificate:
    cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
    return Certificate(
        pem=pem,
        fingerprint=cert.fingerprint(hashes.SHA256()).hex(":").upper(),
        subject=cert.subject.rfc4514_string(),
        expires=cert.not_valid_after_utc.date().isoformat(),
    )


def fetch(url: str) -> Certificate:
    """The certificate the server at ``url`` shows. Nothing is sent to it."""
    parts = urlsplit(url)
    try:
        with (
            socket.create_connection((parts.hostname, parts.port or 443), timeout=10) as plain,
            unchecked().wrap_socket(plain, server_hostname=parts.hostname) as secure,
        ):
            der = secure.getpeercert(binary_form=True)
        cert = x509.load_der_x509_certificate(der)
        return describe(cert.public_bytes(serialization.Encoding.PEM).decode("ascii"))
    except (OSError, ValueError, TypeError) as exc:
        raise CollectorError(f"No certificate could be read from {parts.netloc}.") from exc
