"""The certificate for built-in HTTPS: a given one, or one made here."""

from __future__ import annotations

import datetime as dt
import ipaddress
import logging
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.config import CERT_FILE, KEY_FILE, ConfigError, Settings
from app.security import utcnow

log = logging.getLogger("infraledger.tls")

_LIFE = dt.timedelta(days=825)
_RENEW_BEFORE = dt.timedelta(days=30)


def _names(hostname: str) -> list[x509.GeneralName]:
    names: list[x509.GeneralName] = [x509.DNSName("localhost")]
    for name in filter(None, (part.strip() for part in hostname.split(","))):
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            try:
                names.append(x509.DNSName(name))
            except ValueError as exc:
                raise ConfigError(f"INFRALEDGER_HOSTNAME: {name!r} is not a host name") from exc
    return list(dict.fromkeys(names))


def _still_good(cert_file: Path, key_file: Path, names: list[x509.GeneralName]) -> bool:
    try:
        cert = x509.load_pem_x509_certificate(cert_file.read_bytes())
        covered = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except (OSError, ValueError, x509.ExtensionNotFound):
        return False
    lasts = cert.not_valid_after_utc - utcnow() > _RENEW_BEFORE
    return key_file.exists() and lasts and set(names) == set(covered)


def _make(cert_file: Path, key_file: Path, names: list[x509.GeneralName]) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "InfraLedger")])
    now = utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + _LIFE)
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    key_file.unlink(missing_ok=True)
    with os.fdopen(os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
        out.write(pem)
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    log.info("made a self-signed certificate for %s", ", ".join(str(n.value) for n in names))


def certificate(settings: Settings) -> tuple[Path, Path]:
    """The (certificate, key) files to serve HTTPS with."""
    if settings.tls_cert and settings.tls_key:
        for path in (settings.tls_cert, settings.tls_key):
            if not os.access(path, os.R_OK):
                raise ConfigError(f"cannot read {path}, set for built-in HTTPS")
        return settings.tls_cert, settings.tls_key
    cert_file, key_file = settings.cert_dir / CERT_FILE, settings.cert_dir / KEY_FILE
    names = _names(settings.hostname)
    if not _still_good(cert_file, key_file, names):
        _make(cert_file, key_file, names)
    return cert_file, key_file
