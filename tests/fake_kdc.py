"""A real Kerberos server for tests, that of MIT, with the made-up domain ad.example.test.

Needs the packages krb5-kdc and krb5-admin-server, see CONTRIBUTING.md.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

DOMAIN = "ad.example.test"
_REALM = DOMAIN.upper()
_PATH = f"{os.environ.get('PATH', '')}:/usr/sbin:/usr/local/sbin"
AVAILABLE = all(shutil.which(name, path=_PATH) for name in ("krb5kdc", "kdb5_util", "kadmin.local"))


class FakeKdc:
    """``users``: the password by name. ``servers``: what a ticket can be asked for, whose keys
    are in ``keys``."""

    def __init__(self, folder: Path, users: dict[str, str], servers: list[str]) -> None:
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            self.port = free.getsockname()[1]
        self.keys = folder / "keys"
        config = folder / "krb5.conf"
        config.write_text(
            f"[libdefaults]\ndefault_realm = {_REALM}\n[realms]\n{_REALM} = {{\n"
            f"database_name = {folder}/db\nkey_stash_file = {folder}/stash\n"
            f"acl_file = {folder}/acl\nkdc_listen = 127.0.0.1:{self.port}\n"
            f"kdc_tcp_listen = 127.0.0.1:{self.port}\nmax_life = 1h\n}}\n"
        )
        self._how = os.environ | {
            "PATH": _PATH,
            "KRB5_CONFIG": str(config),
            "KRB5_KDC_PROFILE": str(config),
        }
        self._run("kdb5_util", "create", "-s", "-r", _REALM, "-P", "not-used-anywhere")
        for name, password in users.items():
            # In Active Directory the name with its domain is the user itself.
            self.manage(f'addprinc -pw {password} +requires_preauth "{name}\\@{DOMAIN}"')
        for name in servers:
            self.manage(f"addprinc -randkey {name}")
            self.manage(f"ktadd -k {self.keys} {name}")
        self._server = subprocess.Popen(
            [shutil.which("krb5kdc", path=_PATH), "-n", "-P", str(folder / "pid")],
            env=self._how,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(200):
            try:
                socket.create_connection(("127.0.0.1", self.port), 1).close()
                return
            except OSError:
                time.sleep(0.02)
        self.close()
        raise RuntimeError("the Kerberos server did not start")

    def _run(self, name: str, *words: str) -> None:
        program = shutil.which(name, path=_PATH)
        subprocess.run([program, *words], env=self._how, check=True, capture_output=True)

    def manage(self, line: str) -> None:
        self._run("kadmin.local", "-q", line)

    def close(self) -> None:
        self._server.terminate()
        self._server.wait()
