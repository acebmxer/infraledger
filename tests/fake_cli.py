"""A pretend switch, router or firewall behind a real SSH server, with a command line as such
devices have: a prompt, commands that are repeated, and long answers a page at a time.

What it answers is made up, in the way that each system writes it.
"""

from __future__ import annotations

import asyncio
import threading

import asyncssh

PASSWORD = "S3cret-password"


class FakeCli:
    def __init__(
        self,
        answers: dict[str, str],
        prompt: str = "sw1#",
        *,
        page: int = 0,
        more: str = " --More-- ",
        greeting: str = "",
        refusal: str = "% Invalid input detected at '^' marker.",
        version: str = "",
    ) -> None:
        self.answers, self.prompt, self.page, self.more = answers, prompt, page, more
        self.greeting, self.refusal, self.version = greeting, refusal, version
        self.asked: list[str] = []
        self.sign_ins = 0
        # A command that never gets an answer.
        self.stuck = ""
        self.host_key = asyncssh.generate_private_key("ssh-ed25519")
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._thread.start()
        self._server = self._run(self._listen())
        self.port = self._server.sockets[0].getsockname()[1]

    def _run(self, work):
        return asyncio.run_coroutine_threadsafe(work, self._loop).result(10)

    async def _listen(self):
        fake = self

        class Door(asyncssh.SSHServer):
            def password_auth_supported(self) -> bool:
                return True

            def validate_password(self, username: str, password: str) -> bool:
                fake.sign_ins += 1
                return (username, password) == ("reader", PASSWORD)

        more = {"server_version": self.version} if self.version else {}
        return await asyncssh.create_server(
            Door,
            "127.0.0.1",
            0,
            server_host_keys=[self.host_key],
            process_factory=self._session,
            line_editor=False,
            **more,
        )

    def _answer(self, command: str) -> str:
        self.asked.append(command)
        return self.answers.get(command, self.refusal)

    async def _session(self, process: asyncssh.SSHServerProcess) -> None:
        if process.command:
            process.stdout.write(self._answer(process.command))
            process.exit(0)
            return
        out = process.stdout
        if self.greeting:
            out.write(self.greeting)
            await process.stdin.read(1)
        out.write(f"\r\n{self.prompt}")
        typed = ""
        while key := await process.stdin.read(1):
            if key not in "\r\n":
                typed += key
                continue
            command, typed = typed, ""
            out.write(f"{command}\r\n")
            text = self._answer(command)
            if command == self.stuck:
                out.write("Working")
                continue
            lines = text.split("\n")
            for number, line in enumerate(lines, 1):
                out.write(f"{line}\r\n")
                if self.page and number % self.page == 0 and number < len(lines):
                    out.write(self.more)
                    assert await process.stdin.read(1) == " "
                    out.write("\b" * len(self.more) + " " * len(self.more) + "\b" * len(self.more))
            out.write(self.prompt)
        process.exit(0)

    async def _stop(self) -> None:
        self._server.close()
        await self._server.wait_closed()
        for task in asyncio.all_tasks() - {asyncio.current_task()}:
            task.cancel()

    def close(self) -> None:
        self._run(self._stop())
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(5)

    @property
    def login(self) -> dict[str, str]:
        return {"username": "reader", "password": PASSWORD}

    @property
    def settings(self) -> dict[str, object]:
        shown = self.host_key.export_public_key().decode().strip()
        return {"host": "127.0.0.1", "port": self.port, "host_key": shown}


IOS = {
    "show version": """Cisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), \
Version 17.9.4, RELEASE SOFTWARE (fc5)
Copyright (c) 1986-2023 by Cisco Systems, Inc.

sw1 uptime is 3 weeks, 1 day
cisco C9300-24T (X86) processor with 1343703K/6147K bytes of memory.
Processor board ID FOC0000X001
Base Ethernet MAC Address          : 3c:ec:ef:10:00:00""",
    "show inventory": """NAME: "c93xx Stack", DESCR: "c93xx Stack"
PID: C9300-24T         , VID: V02  , SN: FOC0000X001

NAME: "Switch 1 - Power Supply A", DESCR: "Switch 1 - Power Supply A"
PID: PWR-C1-350WAC-P   , VID: V01  , SN: ART0000X001

NAME: "Te1/1/1", DESCR: "SFP-10GBase-SR"
PID: SFP-10G-SR        , VID: V03  , SN: AVD0000X001""",
    "show interfaces": """Vlan10 is up, line protocol is up
  Hardware is Ethernet SVI, address is 3cec.ef10.0047 (bia 3cec.ef10.0047)
  Internet address is 192.0.2.2/24
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
GigabitEthernet1/0/1 is up, line protocol is up (connected)
  Hardware is Gigabit Ethernet, address is 3cec.ef10.0001 (bia 3cec.ef10.0001)
  Description: to the office
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
  Full-duplex, 1000Mb/s, media type is 10/100/1000BaseTX
GigabitEthernet1/0/2 is administratively down, line protocol is down (disabled)
  Hardware is Gigabit Ethernet, address is 3cec.ef10.0002 (bia 3cec.ef10.0002)
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
TenGigabitEthernet1/1/1 is up, line protocol is up (connected)
  Hardware is Ten Gigabit Ethernet, address is 3cec.ef10.0019 (bia 3cec.ef10.0019)
  MTU 1500 bytes, BW 10000000 Kbit/sec, DLY 10 usec,""",
    "show vlan brief": """VLAN Name                             Status    Ports
---- -------------------------------- --------- -------------------------------
1    default                          active    Gi1/0/2
10   Office LAN                       active    Gi1/0/1
1002 fddi-default                     act/unsup""",
    "show lldp neighbors detail": """------------------------------------------------
Local Intf: Te1/1/1
Chassis id: 3cec.ef20.0000
Port id: Eth1/48
Port Description: uplink
System Name: core1.example.com

System Description:
Cisco Nexus Operating System (NX-OS) Software

Management Addresses:
    IP: 192.0.2.3

------------------------------------------------
Local Intf: Gi1/0/1
Chassis id: 3cec.ef30.0001
Port id: 3cec.ef30.0001
Port Description - not advertised
System Name - not advertised

Total entries displayed: 2""",
    "show cdp neighbors detail": """-------------------------
Device ID: core1.example.com(FDO0000X009)
Platform: N9K-C93180YC-FX,  Capabilities: Router Switch
Interface: TenGigabitEthernet1/1/1,  Port ID (outgoing port): Ethernet1/48""",
    "show mac address-table": """ Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
 All    0100.0ccc.cccc    STATIC      CPU
  10    3cec.ef30.0001    DYNAMIC     Gi1/0/1""",
    "show ip arp": """Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  192.0.2.77              3   3cec.ef30.0001  ARPA   Vlan10""",
    "show ip dhcp binding": """Bindings from all pools not associated with VRF:
IP address       Client-ID/              Lease expiration        Type
                 Hardware address/
                 User name
192.0.2.77       013c.ecef.3000.01       Mar 01 2030 12:00 AM    Automatic
192.0.2.78       3cec.ef30.0002          Infinite                Manual
192.0.2.79       0063.6973.636f.2d33.    Mar 01 2030 12:00 AM    Automatic
                 6365.632d.5669.31""",
}
ROUTEROS = {
    "/system resource print": "    version: 7.15.3 (stable)\r\n  board-name: RB5009UG+S+\r\n",
    "/system routerboard print": "  model: RB5009UG+S+\r\n  serial-number: HF00000X001\r\n",
    "/system identity print": "  name: edge router\r\n",
    "/interface print terse without-paging": (
        " 0 R  comment=to the provider name=ether1 type=ether mac-address=3C:EC:EF:40:00:01\r\n"
        " 1    name=ether2 type=ether mac-address=3C:EC:EF:40:00:02\r\n"
        " 2 R  name=guests type=vlan mac-address=3C:EC:EF:40:00:02\r\n"
    ),
    "/interface vlan print terse without-paging": (
        " 0 R  name=guests mtu=1500 vlan-id=30 interface=ether2\r\n"
    ),
    "/ip address print terse without-paging": (
        " 0   address=198.51.100.1/24 network=198.51.100.0 interface=guests\r\n"
        " 1 X address=203.0.113.9/24 network=203.0.113.0 interface=ether1\r\n"
    ),
    "/ip neighbor print terse without-paging": (
        " 0 interface=ether2,bridge address=192.0.2.2 address4=192.0.2.2 "
        "mac-address=3C:EC:EF:10:00:00 identity=sw1 platform=cisco "
        "interface-name=GigabitEthernet1/0/2\r\n"
    ),
    "/ip dhcp-server lease print terse without-paging": (
        " 0 D address=198.51.100.7 mac-address=3C:EC:EF:30:00:01 server=guests status=bound "
        "host-name=phone\r\n"
        " 1   address=198.51.100.8 mac-address=3C:EC:EF:30:00:02 server=guests status=waiting\r\n"
    ),
}
FORTIOS = {
    "get system status": """Version: FortiGate-60F v7.4.4,build2662,240514 (GA.F)
Serial-Number: FGT60F0000X001
Hostname: fw1""",
    "get system interface physical": """== [onboard]
        ==[wan1]
                mode: static
                ip: 203.0.113.2 255.255.255.0
                status: up
                speed: 1000Mbps (Duplex: full)""",
    "get system interface": """== [ wan1 ]
name: wan1   mode: static    ip: 203.0.113.2 255.255.255.0   status: up    type: physical
== [ ssl.root ]
name: ssl.root   ip: 0.0.0.0 0.0.0.0   status: up    type: tunnel""",
}
