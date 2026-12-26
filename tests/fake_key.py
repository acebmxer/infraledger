"""A security key in software, with the browser it is plugged into: answers what passkeys.js
sends to the server."""

from __future__ import annotations

import hashlib
import json
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fido2.cose import ES256
from fido2.utils import websafe_encode
from fido2.webauthn import Aaguid, AttestationObject, AttestedCredentialData, AuthenticatorData

ORIGIN = "https://ledger.example.com:8443"


class FakeKey:
    def __init__(self, *, counts: bool = True) -> None:
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.id = secrets.token_bytes(32)
        # Passkeys that are kept in several places do not count, and always say 0.
        self.counts = counts
        self.count = 0

    def _data(self, site: str, credential: AttestedCredentialData | None = None) -> bytes:
        self.count += self.counts
        flags = AuthenticatorData.FLAG.UP
        if credential:
            flags |= AuthenticatorData.FLAG.AT
        site_hash = hashlib.sha256(site.encode()).digest()
        return AuthenticatorData.create(site_hash, flags, self.count, credential or b"")

    def _answer(self, response: dict[str, bytes]) -> str:
        said = {key: websafe_encode(value) for key, value in response.items()}
        own = websafe_encode(self.id)
        return json.dumps({"id": own, "rawId": own, "type": "public-key", "response": said})

    @staticmethod
    def _client(kind: str, challenge: str, origin: str, **more: object) -> bytes:
        said = {"type": f"webauthn.{kind}", "challenge": challenge, "origin": origin} | more
        return json.dumps(said).encode()

    def make(self, asked: dict, *, origin: str = ORIGIN, site: str = "ledger.example.com") -> str:
        public = ES256.from_cryptography_key(self.private.public_key())
        credential = AttestedCredentialData.create(Aaguid.NONE, self.id, public)
        made = AttestationObject.create("none", self._data(site, credential), {})
        client = self._client("create", asked["options"]["challenge"], origin)
        return self._answer({"clientDataJSON": client, "attestationObject": bytes(made)})

    def use(
        self,
        asked: dict,
        *,
        origin: str = ORIGIN,
        site: str = "ledger.example.com",
        **more: object,
    ) -> str:
        client = self._client("get", asked["options"]["challenge"], origin, **more)
        data = self._data(site)
        signed = self.private.sign(
            data + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256())
        )
        return self._answer(
            {"clientDataJSON": client, "authenticatorData": data, "signature": signed}
        )
