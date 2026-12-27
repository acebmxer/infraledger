"""A pretend computer behind a real SSH server: it answers the commands InfraLedger runs
with what is written down here, and says "not found" to any other."""

from __future__ import annotations

import asyncio
import re
import threading
from collections.abc import Mapping

import asyncssh

from app.collectors import security, ssh, ssh_containers

PASSWORD = "S3cret-password"
_LINES = {
    system: {command.line: command.key for command in commands}
    for system, commands in (("Linux", ssh._LINUX), ("FreeBSD", ssh._FREEBSD))
}

# How it is asked for its containers, and under which name the answer to that is written down.
_BOXES = {
    ssh_containers.LOOK: "programs",
    ssh_containers.DOCKER_LIST: "docker ps",
    ssh_containers.DOCKER_IMAGES: "docker images",
    ssh_containers.PODMAN_LIST: "podman ps",
    ssh_containers.INCUS_LIST: "incus list",
}

_CPU = "processor\t: {}\nmodel name\t: {}\nphysical id\t: {}\n"


def cpus(model: str, sockets: int, threads: int) -> str:
    return "\n".join(_CPU.format(n, model, n * sockets // threads) for n in range(threads))


# A server with everything, and an account that sudo lets run both programs.
SERVER: dict[str, object] = {
    "release": 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nNAME="Debian GNU/Linux"\n',
    "kernel": "6.12.48+deb13-amd64\n",
    "host": "db01\n",
    "dmi": (
        "sys_vendor=Dell Inc.\nproduct_name=PowerEdge R640\nboard_vendor=Dell Inc.\n"
        "board_name=0H28RR\nbios_version=2.21.2\nchassis_type=23\n"
    ),
    "inside": "none\n",
    "cpu": cpus("Intel(R) Xeon(R) Gold 6130 CPU @ 2.10GHz", 2, 4),
    "memory": "MemTotal:       65604152 kB\nMemFree:  1 kB\n",
    "nics": (
        "eno1|yes|3c:ec:ef:00:01:01|up|10000\neno2|yes|3c:ec:ef:00:01:02|down|-1\n"
        "lo|no|00:00:00:00:00:00|unknown|\ndocker0|no|02:42:ac:11:00:01|down|\n"
    ),
    "addresses": (
        "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n"
        "2: eno1    inet 192.0.2.20/24 brd 192.0.2.255 scope global eno1\\ valid_lft forever\n"
        "2: eno1    inet6 2001:db8::20/64 scope global \\ valid_lft forever\n"
        "2: eno1    inet6 fe80::1/64 scope link \\ valid_lft forever\n"
        "4: docker0    inet 172.17.0.1/16 scope global docker0\\ valid_lft forever\n"
    ),
    "disks": (
        'NAME="sda" TYPE="disk" SIZE="960197124096" MODEL="MZ7LH960HAJR0D3 " SERIAL="S4EMNX0M1" '
        'ROTA="0" TRAN="sata"\n'
        'NAME="sdb" TYPE="disk" SIZE="4000787030016" MODEL="ST4000NM0035" SERIAL="ZC1AB2CD" '
        'ROTA="1" TRAN="sas"\n'
        'NAME="nvme0n1" TYPE="disk" SIZE="1000204886016" MODEL="SAMSUNG MZVL21T0" '
        'SERIAL="S676NX0R2" ROTA="0" TRAN="nvme"\n'
        'NAME="sr0" TYPE="rom" SIZE="1073741312" MODEL="DVD-ROM" SERIAL="" ROTA="1" TRAN="sata"\n'
        'NAME="zram0" TYPE="disk" SIZE="8589934592" MODEL="" SERIAL="" ROTA="0" TRAN=""\n'
    ),
    "packages": "openssh-server 1:10.0p1-7\nbash 5.2.37-2\n",
    "boot": "5f0c1d2e-0000-4000-8000-000000000001\n1766000000\n2025-12-17 20:33\n",
    "accounts": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
        "reader:x:1000:1000::/home/reader:/bin/sh\n"
        "marieke:x:1001:1001:Marieke:/home/marieke:/bin/bash\n"
        "==\n"
        "root:x:0:\ndaemon:x:1:\nsudo:x:27:marieke\ndocker:x:990:marieke,reader\n"
        "nogroup:x:65534:\nreader:x:1000:\nmarieke:x:1001:\n"
    ),
    "services": (
        "cron.service enabled enabled\ndbus-org.freedesktop.timesync1.service alias -\n"
        "postgresql@.service indirect enabled\nrsync.service disabled enabled\n"
        "ssh.service enabled enabled\nsystemd-fsck@.service static -\n"
        "telnet.service masked enabled\npostgresql@17-main.service enabled\n"
    ),
    "mounts": (
        "# /etc/fstab: static file system information.\n"
        "UUID=0a1b2c3d-0000-4000-8000-000000000001 / ext4 errors=remount-ro 0 1\n"
        "UUID=0a1b2c3d-0000-4000-8000-000000000002 none swap sw 0 0\n"
        "nas.example.com:/backup /mnt/backup\\040disk nfs defaults,ro,_netdev 0 0\n"
        "//nas.example.com/data /mnt/data cifs username=db,password=Geheim-1,vers=3.1.1 0 0\n"
    ),
    "timers": (
        "Id=fstrim.timer\nUnitFileState=enabled\nUnit=fstrim.service\n"
        "TimersCalendar={ OnCalendar=Mon *-*-* 00:00:00 ; next_elapse=Mon 2026-12-28 00:00:00 }\n\n"
        "Id=systemd-tmpfiles-clean.timer\nUnitFileState=static\n"
        "Unit=systemd-tmpfiles-clean.service\n"
        "TimersMonotonic={ OnUnitActiveUSec=1d ; next_elapse=1w 1d }\n"
        "TimersMonotonic={ OnBootUSec=15min ; next_elapse=15min }\n\n"
        "Id=dpkg-db-backup.timer\nUnitFileState=disabled\nUnit=dpkg-db-backup.service\n"
        "TimersCalendar={ OnCalendar=*-*-* 00:00:00 ; next_elapse=n/a }\n"
    ),
    "cron": (
        "== /etc/crontab\nSHELL=/bin/sh\n"
        "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n\n"
        "== /etc/cron.d/backup\n# at night\n"
        "30 2 * * * backup /usr/local/bin/dump --password=Geheim-2 all\n\n"
        "=- /etc/cron.daily/logrotate 1786309482 377\n"
    ),
    "network": (
        "# made by hand\nnameserver 192.0.2.53\nnameserver 192.0.2.54\n"
        "search example.com\n\n==\n"
        "default via 192.0.2.1 dev eno1 proto static \n"
        "172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 linkdown \n"
        "192.0.2.0/24 dev eno1 proto kernel scope link src 192.0.2.20 \n"
        "198.51.100.0/24 via 192.0.2.2 dev eno1 \n"
    ),
    "security": (
        "/etc/sudoers:# a remark\n/etc/sudoers:Defaults\tenv_reset\n"
        "/etc/sudoers:root\tALL=(ALL:ALL) ALL\n/etc/sudoers:%sudo\tALL=(ALL:ALL) ALL\n"
        "/etc/sudoers:@includedir /etc/sudoers.d\n"
        "/etc/sudoers.d/backup:marieke ALL=(root) NOPASSWD: /usr/local/bin/dump, \\\n"
        "/etc/sudoers.d/backup:  /usr/bin/rsync\n"
        "/etc/ssh/sshd_config:#PermitRootLogin yes\n/etc/ssh/sshd_config:PermitRootLogin no\n"
        "/etc/ssh/sshd_config:AllowUsers marieke reader\n"
        '/etc/default/ufw:DEFAULT_INPUT_POLICY="DROP"\n/etc/ufw/ufw.conf:ENABLED=yes\n'
        "/etc/ufw/user.rules:### tuple ### allow tcp 5432 0.0.0.0/0 any 192.0.2.0/24 in\n"
        "/etc/ufw/user.rules:-A ufw-user-input -p tcp --dport 5432 -s 192.0.2.0/24 -j ACCEPT\n",
        2,
    ),
    "dmidecode": """# dmidecode 3.6
Getting SMBIOS data from sysfs.

Handle 0x0100, DMI type 1, 27 bytes
System Information
\tManufacturer: Dell Inc.
\tProduct Name: PowerEdge R640
\tSerial Number: 7ABC123
\tUUID: 4c4c4544-0041-4210-8043-b7c04f313233

Handle 0x0200, DMI type 2, 8 bytes
Base Board Information
\tManufacturer: Dell Inc.
\tProduct Name: 0H28RR
\tSerial Number: .7ABC123.CNFCP0012345.

Handle 0x1100, DMI type 17, 92 bytes
Memory Device
\tSize: 32 GB
\tLocator: A1
\tBank Locator: Not Specified
\tType: DDR4
\tSpeed: 3200 MT/s
\tManufacturer: Hynix Semiconductor
\tSerial Number: 1234ABCD
\tPart Number: HMA84GR7CJR4N-XN
\tConfigured Memory Speed: 2666 MT/s

Handle 0x1101, DMI type 17, 92 bytes
Memory Device
\tSize: 32 GB
\tLocator: A2
\tType: DDR4
\tSpeed: 3200 MT/s
\tManufacturer: Hynix Semiconductor
\tSerial Number: 1234ABCE
\tPart Number: HMA84GR7CJR4N-XN

Handle 0x1102, DMI type 17, 92 bytes
Memory Device
\tSize: No Module Installed
\tLocator: A3
""",
    "smart sda": (
        '{"smart_status":{"passed":true},"power_on_time":{"hours":31245},'
        '"temperature":{"current":31}}'
    ),
    "smart sdb": '{"smart_status":{"passed":false},"power_on_time":{"hours":50110}}',
    "smart nvme0": (
        '{"smart_status":{"passed":true},"temperature":{"current":44},'
        '"nvme_smart_health_information_log":{"percentage_used":3}}'
    ),
}
VM: dict[str, object] = {
    "release": 'PRETTY_NAME="Alpine Linux v3.25"\n',
    "kernel": "6.12.1-0-virt\n",
    "host": "mail\n",
    "dmi": "sys_vendor=Xen\nproduct_name=HVM domU\nbios_version=4.17\nchassis_type=1\n",
    "xen": "uuid=11111111-2222-4333-8444-555555555555\ncaps=\n",
    "inside": "xen\n",
    "cpu": cpus("Intel(R) Xeon(R) Gold 6130 CPU @ 2.10GHz", 1, 2),
    "memory": "MemTotal:       4028152 kB\n",
    "nics": "eth0|yes|00:16:3e:00:00:12|up|\nlo|no|00:00:00:00:00:00|unknown|\n",
    "addresses": "2: eth0    inet 192.0.2.12/24 scope global eth0\\ valid_lft forever\n",
    "disks": 'NAME="xvda" TYPE="disk" SIZE="10737418240" MODEL="" SERIAL="" ROTA="0"\n',
    "packages": "busybox-1.37.0-r19\npy3-attrs-25.3.0-r1\n",
}
TRUENAS: dict[str, object] = {
    "release": "14.3-RELEASE-p2\nTrueNAS-13.3-U1.2 (abc)\n",
    "kernel": "14.3-RELEASE-p2\n",
    "host": "vault.example.com\n",
    "dmi": (
        'smbios.system.maker="Supermicro"\nsmbios.system.product="X10SDV-4C-TLN2F"\n'
        'smbios.system.serial="A1234567"\nsmbios.planar.maker="Supermicro"\n'
        'smbios.system.uuid="00000000-0000-0000-0000-3cecef000201"\nsmbios.bios.version="2.1"\n'
        'smbios.planar.product="X10SDV-4C-TLN2F"\n'
    ),
    "cpu": "Intel(R) Xeon(R) CPU D-1521 @ 2.40GHz\n8\n",
    "memory": "34234134528\n",
    "inside": "none\n0\n",
    "nics": (
        "ix0: flags=8943<UP,BROADCAST,RUNNING> metric 0 mtu 1500\n"
        "\tether 3c:ec:ef:00:02:01\n\tinet 192.0.2.30 netmask 0xffffff00 broadcast 192.0.2.255\n"
        "\tstatus: active\n"
        "lo0: flags=8049<UP,LOOPBACK> metric 0 mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n"
        "bridge0: flags=8843<UP> metric 0 mtu 1500\n\tether 58:9c:fc:00:00:01\n"
    ),
    "disks": (
        "Geom name: ada0\nProviders:\n1. Name: ada0\n   Mediasize: 4000787030016 (3.6T)\n"
        "   descr: WDC WD40EFRX-68N32N0\n   ident: WD-WCC7K1234567\n   rotationrate: 5400\n\n"
        "Geom name: cd0\nProviders:\n1. Name: cd0\n   Mediasize: 0 (0B)\n   descr: VIRTUAL\n"
    ),
    "packages": "bash 5.2.37\n",
}
SYNOLOGY: dict[str, object] = {
    "release": 'NAME="Linux"\n',
    "kernel": "4.4.302+\n",
    "host": "backup\n",
    "synology": (
        "syno_hw_version=DS1821+\nsyno_serial=2150ABC123456\n"
        'productversion="7.2.2"\nmajorversion="7"\n'
    ),
    "nics": "eth0|yes|3c:ec:ef:00:03:01|up|1000\n",
    "cpu": cpus("AMD Ryzen V1500B", 1, 2),
    "memory": "MemTotal:       4028152 kB\n",
    "addresses": "2: eth0    inet 192.0.2.40/24 scope global eth0\\ valid_lft forever\n",
    "disks": 'NAME="sata1" TYPE="disk" SIZE="4000787030016" MODEL="HAT3300-4T" ROTA="1"\n',
}
XCP: dict[str, object] = SERVER | {
    "release": 'PRETTY_NAME="XCP-ng 8.3.0"\n',
    "host": "host-2\n",
    "xen": (
        "uuid=00000000-0000-0000-0000-000000000000\ncaps=control_d\n"
        "INSTALLATION_UUID='AAAAAAAA-2222-4333-8444-555555555555'\n"
    ),
    "inside": "xen\n",
    "memory": "MemTotal:       4028152 kB\n",
}


class FakeSsh:
    def __init__(self, answers: Mapping[str, object], system: str = "Linux") -> None:
        # By command: what it prints, or (what it prints, its exit status).
        self.answers = {"pools": "", "links": "", "programs": "user 1000 reader\n"} | dict(answers)
        self.system = system
        self.user_key = asyncssh.generate_private_key("ssh-ed25519")
        self.asked: list[str] = []
        self.root = True
        self.host_key = asyncssh.generate_private_key("ssh-ed25519")
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._thread.start()
        self._start()

    def _start(self, port: int = 0) -> None:
        self._server = self._run(self._listen(port))
        self.port = self._server.sockets[0].getsockname()[1]

    def _run(self, work):
        return asyncio.run_coroutine_threadsafe(work, self._loop).result(10)

    async def _listen(self, port: int):
        fake = self

        class Door(asyncssh.SSHServer):
            def password_auth_supported(self) -> bool:
                return True

            def validate_password(self, username: str, password: str) -> bool:
                return (username, password) == ("reader", PASSWORD)

            def public_key_auth_supported(self) -> bool:
                return True

            def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
                mine = fake.user_key.convert_to_public()
                return username == "reader" and key == mine

        return await asyncssh.create_server(
            Door, "127.0.0.1", port, server_host_keys=[self.host_key], process_factory=self._answer
        )

    def _find(self, command: str) -> str | None:
        if "uname -sn" in command:
            return "greeting"
        if "uname -s" in command:
            return "system"
        if security.COMMAND in command:
            return "readable" if "2>&1" in command else "security"
        if "dmidecode" in command:
            return "dmidecode"
        if "smartctl" in command:
            return "smart " + command.partition("/dev/")[2].partition(";")[0]
        for line, key in _BOXES.items():
            if line.replace("'", "'\"'\"'") in command:
                other = re.search(r"(?:sudo -n|runuser) -u (\w+)", command)
                return f"{key} {other[1]}" if other else key
        if "sudo -n -l" in command:
            return "rules"
        for line, key in _LINES[self.system].items():
            # Quoted for the shell that every command is given to.
            if line.replace("'", "'\"'\"'") in command:
                return key
        return None

    async def _answer(self, process: asyncssh.SSHServerProcess) -> None:
        key = self._find(process.command or "")
        self.asked.append(key or f"UNKNOWN {process.command}")
        found = f"{self.system}\n" if key == "system" else self.answers.get(key)
        if key == "greeting":
            found = f"{self.system} {self.answers.get('host', '')}"
        for_root = ("smart", "dmidecode", "security", "docker", "podman", "incus")
        if key and key.startswith(for_root) and not self.root:
            found = ("", 1)
        if callable(found):
            found = await found(process)
        out, status = found if isinstance(found, tuple) else (found, 0)
        if out is None:
            out, status = "", 1
        process.stdout.write(out)
        process.exit(status)

    async def _stop(self) -> None:
        self._server.close()
        await self._server.wait_closed()
        for task in asyncio.all_tasks() - {asyncio.current_task()}:
            task.cancel()

    def install_again(self) -> None:
        """The same address, with another host key."""
        self._run(self._stop())
        self.host_key = asyncssh.generate_private_key("ssh-ed25519")
        self._start(self.port)

    def close(self) -> None:
        if self._thread.is_alive():
            self._run(self._stop())
            self._loop.call_soon_threadsafe(self._loop.stop)
            self._thread.join(5)

    @property
    def login(self) -> dict[str, str]:
        return {"username": "reader", "private_key": self.user_key.export_private_key().decode()}

    @property
    def settings(self) -> dict[str, object]:
        shown = self.host_key.export_public_key().decode().strip()
        return {
            "host": "127.0.0.1",
            "port": self.port,
            "host_key": shown,
            "interval_minutes": 1440,
        }
