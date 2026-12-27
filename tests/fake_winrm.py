"""A pretend Windows for tests, over real HTTP(S) with the real sign-in and encryption.

That is NTLM, or Kerberos when tests/fake_kdc.py gives the tickets.

What it answers is made up, in the way that Windows Server 2022 writes it.
"""

from __future__ import annotations

import base64
import re
import ssl
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from xml.sax.saxutils import escape, unescape

import spnego
from spnego.exceptions import SpnegoError

from app.collectors import kerberos, tls
from tests.fake_web import FakeWeb

LOGIN = {"username": "reader", "password": "Kiezel-Straat-48"}
_SHELL = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
_SEALED = "application/HTTP-SPNEGO-session-encrypted"

_SID = "S-1-5-21-1111111111-222222222-333333333"


def _member(domain: str, name: str) -> dict[str, object]:
    chosen = {"SelectorSet": {"Domain": domain, "Name": name}}
    return {"PartComponent": {"Address": "anonymous", "ReferenceParameters": chosen}}


SERVER: dict[str, list[dict[str, object]]] = {
    "Win32_ComputerSystem": [
        {
            "Name": "FILES01",
            "DNSHostName": "FILES01",
            "Domain": "ad.example.test",
            "PartOfDomain": "true",
            "DomainRole": "3",
            "Manufacturer": "Dell Inc.",
            "Model": "PowerEdge R640",
            "PCSystemType": "4",
            "TotalPhysicalMemory": "68383891456",
            "NumberOfLogicalProcessors": "24",
        }
    ],
    "Win32_OperatingSystem": [
        {
            "Caption": "Microsoft Windows Server 2022 Standard",
            "Version": "10.0.20348",
            "InstallDate": "2025-03-04T10:00:00-08:00",
            "LastBootUpTime": "2026-12-20T03:10:37.06464-08:00",
            "OSArchitecture": "64-bit",
        }
    ],
    "Win32_BIOS": [{"SerialNumber": "7ABC123", "SMBIOSBIOSVersion": "2.21.2"}],
    "Win32_ComputerSystemProduct": [{"UUID": "4C4C4544-0041-1010-8042-B7C04F313233"}],
    "Win32_BaseBoard": [
        {"Manufacturer": "Dell Inc.", "Product": "0X45NX", "SerialNumber": ".7ABC123.CNFCP00001."}
    ],
    "Win32_SystemEnclosure": [{"ChassisTypes": ["23"], "SMBIOSAssetTag": "RACK-7"}],
    "Win32_Processor": [
        {
            "DeviceID": "CPU0",
            "Name": "Intel(R) Xeon(R) Gold 6126 CPU @ 2.60GHz",
            "NumberOfLogicalProcessors": "24",
        }
    ],
    "Win32_PhysicalMemory": [
        {
            "DeviceLocator": slot,
            "Capacity": "34359738368",
            "ConfiguredClockSpeed": "2666",
            "Manufacturer": "Samsung",
            "PartNumber": "M393A4K40BB2-CTD    ",
            "SerialNumber": serial,
            "SMBIOSMemoryType": "26",
        }
        for slot, serial in (("A1", "00MEM001"), ("A2", "00MEM002"))
    ],
    "Win32_DiskDrive": [
        {
            "Index": "0",
            "InterfaceType": "SCSI",
            "MediaType": "Fixed hard disk media",
            "Model": "Dell Ent NVMe P5600 SCSI Disk Device",
            "SerialNumber": "5CD2_E43B_0000_0001.",
            "Size": "1600321314816",
        },
        {
            "Index": "1",
            "InterfaceType": "USB",
            "MediaType": "Removable Media",
            "Model": "USB Stick",
            "Size": "64000000000",
        },
    ],
    "MSFT_PhysicalDisk": [
        {
            "DeviceId": "0",
            "AdapterSerialNumber": "NVME0001",
            "BusType": "17",
            "HealthStatus": "0",
            "MediaType": "4",
            "Size": "1600321314816",
        },
        # In a storage pool, so no longer a disk of its own.
        {
            "DeviceId": "5",
            "Model": "ST600MM0069",
            "SerialNumber": "WAF00001",
            "BusType": "10",
            "HealthStatus": "1",
            "MediaType": "3",
            "Size": "600127266816",
        },
    ],
    "Win32_LogicalDisk": [
        {
            "DeviceID": "C:",
            "FileSystem": "NTFS",
            "FreeSpace": "1099511627776",
            "Size": "1599511627776",
            "VolumeName": "Windows",
        }
    ],
    "MSFT_NetAdapter": [
        {
            "Name": "Ethernet",
            "HardwareInterface": "true",
            "Virtual": "false",
            "InterfaceAdminStatus": "1",
            "InterfaceIndex": "4",
            "InterfaceOperationalStatus": "1",
            "PermanentAddress": "3CECEF000301",
            "Speed": "10000000000",
            "VlanID": "0",
        },
        {
            "Name": "Ethernet 2",
            "HardwareInterface": "true",
            "Virtual": "false",
            "InterfaceAdminStatus": "1",
            "InterfaceIndex": "5",
            "InterfaceOperationalStatus": "2",
            "PermanentAddress": "3CECEF000302",
        },
        {
            "Name": "vEthernet (nat)",
            "HardwareInterface": "false",
            "Virtual": "true",
            "InterfaceAdminStatus": "1",
            "InterfaceIndex": "9",
            "InterfaceOperationalStatus": "1",
            "PermanentAddress": "00155D000001",
        },
    ],
    "Win32_NetworkAdapterConfiguration": [
        {
            "InterfaceIndex": "4",
            "IPAddress": ["192.0.2.31", "fe80::1"],
            "IPSubnet": ["255.255.255.0", "64"],
        },
        {"InterfaceIndex": "9", "IPAddress": "172.20.0.1", "IPSubnet": "255.255.240.0"},
    ],
    "Win32_VideoController": [
        {"Name": "Matrox G200eW3", "PNPDeviceID": "PCI\\VEN_102B"},
        {"Name": "Microsoft Remote Display Adapter", "PNPDeviceID": "SWD\\REMOTE"},
    ],
    "Win32_ServerFeature": [{"ID": "7", "Name": "Print and Document Services", "ParentID": "0"}],
    "Win32_InstalledWin32Program": [
        {"Name": name, "Vendor": "Example", "Version": "1.2"} for name in ("backup", "Agent <1>")
    ],
    "Win32_QuickFixEngineering": [
        {"HotFixID": "KB5011497", "Description": "Security Update", "InstalledOn": "3/3/2022"}
    ],
    "Win32_Service": [
        {
            "Name": "Spooler",
            "DisplayName": "Print Spooler",
            "DelayedAutoStart": "false",
            "StartMode": "Auto",
            "StartName": "LocalSystem",
            "State": "Running",
        },
        {
            "Name": "UsoSvc",
            "DisplayName": "Update Orchestrator Service",
            "DelayedAutoStart": "true",
            "StartMode": "Auto",
            "StartName": "localSystem",
            "State": "Running",
        },
        {
            "Name": "RemoteAccess",
            "DisplayName": "Routing and Remote Access",
            "DelayedAutoStart": "false",
            "StartMode": "Disabled",
            "StartName": "NT Authority\\LocalService",
            "State": "Stopped",
        },
        # A copy for someone who is signed in.
        {"Name": "cbdhsvc_1168be", "DisplayName": "Clipboard_1168be", "StartMode": "Auto"},
    ],
    "MSFT_ScheduledTask": [
        {
            "TaskName": "Nightly backup",
            "TaskPath": "\\",
            "State": "3",
            "Actions": {
                "type": "MSFT_TaskExecAction",
                "Execute": "C:\\Tools\\backup.exe",
                "Arguments": "--password Geheim-3",
            },
            "Principal": {"type": "MSFT_TaskPrincipal2", "Id": "Author", "UserId": "SYSTEM"},
            "Settings": {"type": "MSFT_TaskSettings3", "Enabled": "true"},
            "Triggers": {
                "type": "MSFT_TaskDailyTrigger",
                "DaysInterval": "1",
                "Enabled": "true",
                "Repetition": {"type": "MSFT_TaskRepetitionPattern", "StopAtDurationEnd": "false"},
                "StartBoundary": "2026-12-25T03:00:00-08:00",
            },
        },
        {
            "TaskName": "Schedule Scan",
            "TaskPath": "\\Microsoft\\Windows\\UpdateOrchestrator\\",
            "State": "3",
        },
    ],
    "Win32_UserAccount": [
        {"Domain": "FILES01", "Name": name, "SID": f"{_SID}-{number}", "Disabled": off}
        for name, number, off in (
            ("Administrator", 500, "false"),
            ("Guest", 501, "true"),
            ("eva", 1001, "false"),
            ("jan", 1002, "false"),
        )
    ],
    "Win32_Group": [
        {"Domain": "FILES01", "Name": "Administrators", "SID": "S-1-5-32-544"},
        {"Domain": "FILES01", "Name": "Remote Desktop Users", "SID": "S-1-5-32-555"},
        {"Domain": "FILES01", "Name": "Users", "SID": "S-1-5-32-545"},
    ],
    "Win32_GroupUser Administrators": [
        _member("FILES01", "Administrator"),
        _member("FILES01", "eva"),
        _member("EXAMPLE", "Domain Admins"),
    ],
    "Win32_GroupUser Remote Desktop Users": [_member("FILES01", "jan")],
    "Win32_Share": [{"Name": "Projects", "Path": "D:\\Projects", "Description": ""}],
    "SoftwareLicensingProduct": [{"Name": "Windows(R)", "LicenseStatus": "1"}],
}

WEB01 = "A0E42889-87B8-4991-B326-B86A633472C6"
OLD01 = "1ECFDC0F-E3F7-4708-871A-ECD48ED09041"
_LAN = "5D2A7A50-0B6F-4B7F-9B3E-0F7B2E2F3A11"
_CARD = "2A6D8F0E-31C4-4C55-9E0B-6A2F1D9B7C01"


def _told(**values: str) -> list[str]:
    return [
        f'<INSTANCE CLASSNAME="Msvm_KvpExchangeDataItem"><PROPERTY NAME="Data"><VALUE>{value}'
        f'</VALUE></PROPERTY><PROPERTY NAME="Name"><VALUE>{name}</VALUE></PROPERTY></INSTANCE>'
        for name, value in values.items()
    ]


# What a server with Hyper-V tells besides: a running virtual machine, and one that is off.
HYPERV: dict[str, list[dict[str, object]]] = {
    "Msvm_ComputerSystem": [
        {"Name": "FILES01", "ElementName": "FILES01", "EnabledState": "2"},
        {
            "Name": WEB01,
            "ElementName": "web01",
            "EnabledState": "2",
            "InstallDate": "2026-02-03T20:03:31Z",
        },
        {"Name": OLD01, "ElementName": "old01", "EnabledState": "3"},
    ],
    "Msvm_VirtualSystemSettingData": [
        {"InstanceID": "Microsoft:Definition\\VirtualSystem\\Default", "ElementName": "Example"},
        {
            "InstanceID": f"Microsoft:{WEB01}",
            "VirtualSystemType": "Microsoft:Hyper-V:System:Realized",
            "VirtualSystemSubType": "Microsoft:Hyper-V:SubType:2",
            "BIOSGUID": "{0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0}",
            "SecureBootEnabled": "true",
            "AutomaticStartupAction": "4",
            "Notes": "The web shop",
        },
        # Its checkpoints: made by hand, by Windows itself, and by a backup.
        *(
            {
                "InstanceID": f"Microsoft:{number}AAAAAAA-0000-4000-8000-000000000001",
                "VirtualSystemIdentifier": WEB01,
                "VirtualSystemType": f"Microsoft:Hyper-V:Snapshot:{kind}",
                "IsAutomaticSnapshot": automatic,
                "ElementName": name,
                "CreationTime": "2025-12-05T10:00:00Z",
                "Notes": "Works well",
                "BIOSGUID": "{0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0}",
            }
            for number, kind, automatic, name in (
                (1, "Realized", "false", "before-upgrade"),
                (2, "Realized", "true", "Automatic Checkpoint"),
                (3, "Recovery", "false", "web01 - Backup"),
            )
        ),
        {
            "InstanceID": f"Microsoft:{OLD01}",
            "VirtualSystemType": "Microsoft:Hyper-V:System:Realized",
            "VirtualSystemSubType": "Microsoft:Hyper-V:SubType:1",
            "BIOSGUID": "{1F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0}",
        },
    ],
    "Msvm_ProcessorSettingData": [
        {"InstanceID": f"Microsoft:{WEB01}\\cpu", "VirtualQuantity": "4"},
        {"InstanceID": f"Microsoft:{OLD01}\\cpu", "VirtualQuantity": "1"},
    ],
    "Msvm_MemorySettingData": [
        {
            "InstanceID": f"Microsoft:{WEB01}\\memory",
            "VirtualQuantity": "8192",
            "DynamicMemoryEnabled": "true",
        },
        {"InstanceID": f"Microsoft:{OLD01}\\memory", "VirtualQuantity": "512"},
    ],
    "Msvm_SyntheticEthernetPortSettingData": [
        {
            "InstanceID": f"Microsoft:{WEB01}\\{_CARD}",
            "ElementName": "Network Adapter",
            "Address": "00155D010203",
        }
    ],
    "Msvm_EmulatedEthernetPortSettingData": [
        # Until it first starts, it has no address.
        {
            "InstanceID": f"Microsoft:{OLD01}\\{_CARD}",
            "ElementName": "Legacy Network Adapter",
            "Address": "000000000000",
        }
    ],
    "Msvm_EthernetPortAllocationSettingData": [
        {
            "InstanceID": f"Microsoft:{WEB01}\\{_CARD}\\C",
            "HostResource": f'\\\\X\\root:Msvm_VirtualEthernetSwitch.Name="{_LAN}"',
        }
    ],
    "Msvm_EthernetSwitchPortVlanSettingData": [
        {
            "InstanceID": f"Microsoft:{WEB01}\\{_CARD}\\C\\vlan",
            "OperationMode": "1",
            "AccessVlanId": "30",
        }
    ],
    "Msvm_StorageAllocationSettingData": [
        {
            "InstanceID": f"Microsoft:{WEB01}\\disk",
            "ResourceSubType": "Microsoft:Hyper-V:Virtual Hard Disk",
            "HostResource": "D:\\VMs\\web01.vhdx",
        },
        {
            "InstanceID": f"Microsoft:{WEB01}\\dvd",
            "ResourceSubType": "Microsoft:Hyper-V:Virtual CD/DVD Disk",
            "HostResource": "D:\\ISO\\setup.iso",
        },
    ],
    "Msvm_VirtualEthernetSwitch": [{"Name": _LAN, "ElementName": "Office"}],
    "Msvm_KvpExchangeComponent": [
        {
            "SystemName": WEB01,
            "GuestIntrinsicExchangeItems": _told(
                OSName="Microsoft Windows Server 2025 Standard",
                NetworkAddressIPv4="192.0.2.80;127.0.0.1",
                NetworkAddressIPv6="fe80::1%4;2001:db8::80",
            ),
        },
        {"SystemName": OLD01},
    ],
}


class FakeWinrm(FakeWeb):
    """``tls_dir``: with HTTPS. The library reads the login of its other side from a file."""

    def __init__(self, folder: Path, monkeypatch, answers=SERVER, with_tls: bool = False) -> None:
        super().__init__(folder / "tls" if with_tls else None)
        # The sign-in belongs to a connection, so that has to stay open.
        self.server.RequestHandlerClass.protocol_version = "HTTP/1.1"
        users = folder / "users"
        users.write_text(f":{LOGIN['username']}:{LOGIN['password']}\n")
        monkeypatch.setenv("NTLM_USER_FILE", str(users))
        self.answers, self.with_tls = dict(answers), with_tls
        # By kind: a code of Windows in place of its answer.
        self.errors: dict[str, str] = {}
        # By command line: what it prints and how it ends. None: no program may be run.
        self.programs: dict[str, tuple[str, int]] | None = None
        self.steps: list[str] = []
        self.lines: list[str] = []
        self.page = 2
        self.queries: list[str] = []
        self.signed_in = self.refused = 0
        self.plain: list[bytes] = []
        # What it calls its sign-in, whether NTLM is one, and what was used each time.
        self.offers, self.ntlm = "Negotiate", True
        self.ways: list[str] = []
        # Insists that a sign-in is tied to its certificate.
        self.strict = False

    @property
    def settings(self) -> dict[str, object]:
        found = {"host": "127.0.0.1", "port": self.server.server_port}
        return found | ({"certificate": tls.fetch(self.url).pem} if self.with_tls else {})

    def _post(self, handler: BaseHTTPRequestHandler) -> None:
        body = handler.rfile.read(int(handler.headers.get("Content-Length") or 0))
        self.asked.append(("POST", handler.path))
        self.plain.append(body)
        given = handler.headers.get("Authorization", "")
        if given:
            return self._sign_in(handler, base64.b64decode(given.partition(" ")[2]))
        context = getattr(handler, "context", None)
        if not context or not context.complete:
            # Windows ends the connection here.
            told = {"WWW-Authenticate": self.offers, "Connection": "close"}
            return self._send(handler, 401, "", **told)
        sealed_as = _SEALED.replace("SPNEGO", "Kerberos") if self.offers == "Kerberos" else _SEALED
        assert sealed_as.encode() in body
        start = body.index(b"octet-stream\r\n") + 14
        packed = body[start:].removesuffix(b"--Encrypted Boundary--\r\n")
        size = int.from_bytes(packed[:4], "little")
        words = context.unwrap_winrm(packed[4 : 4 + size], packed[4 + size :]).decode()
        status, answer = self._answer(words)
        raw = answer.encode()
        sealed = context.wrap_winrm(raw)
        content = (
            f"--Encrypted Boundary\r\n\tContent-Type: {sealed_as}\r\n\tOriginalContent: "
            f"type=application/soap+xml;charset=UTF-8;Length={len(raw)}\r\n"
            "--Encrypted Boundary\r\n\tContent-Type: application/octet-stream\r\n"
        ).encode()
        content += len(sealed.header).to_bytes(4, "little") + sealed.header + sealed.data
        content += b"--Encrypted Boundary--\r\n"
        handler.send_response(status)
        handler.send_header("Content-Type", f'multipart/encrypted;protocol="{sealed_as}"')
        handler.send_header("Content-Length", str(len(content)))
        handler.end_headers()
        handler.wfile.write(content)

    def _sign_in(self, handler: BaseHTTPRequestHandler, token: bytes) -> None:
        with_ntlm = token.startswith(b"NTLMSSP")
        if not with_ntlm or token[8:9] == b"\x01":
            self.ways.append("ntlm" if with_ntlm else "kerberos")
            handler.context = self._context_for(with_ntlm)
        try:
            if with_ntlm and not self.ntlm:
                raise SpnegoError
            answer = handler.context.step(token)
        except SpnegoError:
            self.refused += 1
            return self._send(handler, 401, "", **{"WWW-Authenticate": self.offers})
        told = {"WWW-Authenticate": f"{self.offers} {base64.b64encode(answer or b'').decode()}"}
        if handler.context.complete:
            self.signed_in += 1
            return self._send(handler, 200, "", **told if answer else {})
        self._send(handler, 401, "", **told)

    def _context_for(self, with_ntlm: bool) -> spnego.ContextProxy:
        tie = None
        if self.strict:
            tie = kerberos.bindings(ssl.PEM_cert_to_DER_cert(tls.fetch(self.url).pem))
        kind = "ntlm" if with_ntlm else self.offers.lower()
        return spnego.server(
            hostname="localhost", service="http", protocol=kind, channel_bindings=tie
        )

    def _program(self, words: str, action: str) -> tuple[int, str]:
        """The steps of running a program. It prints in pieces, after having been busy once."""
        self.steps.append(action)
        if action == "Create":
            if self.programs is None:
                return 500, _fault("5")
            return 200, _envelope("<r:Shell><r:ShellId>SH-1</r:ShellId></r:Shell>")
        assert '<w:Selector Name="ShellId">SH-1</w:Selector>' in words
        if action == "Command":
            self.lines.append(unescape(re.search(r"<r:Command>([^<]*)<", words)[1]))
            return 200, _envelope("<r:CommandId>C-1</r:CommandId>")
        if action == "Receive":
            if self.steps.count("Receive") == 1:
                return 500, _fault("2150858793")
            out, status = self.programs.get(self.lines[-1], ("", 1))
            raw = out.encode()
            pieces = "".join(
                f'<r:Stream Name="{name}" CommandId="C-1">{base64.b64encode(part).decode()}'
                "</r:Stream>"
                for name, part in (("stdout", raw[:7]), ("stderr", b"careful"), ("stdout", raw[7:]))
            )
            return 200, _envelope(
                f'{pieces}<r:CommandState CommandId="C-1" State="{_SHELL}/CommandState/Done">'
                f"<r:ExitCode>{status}</r:ExitCode></r:CommandState>"
            )
        return 200, _envelope("")

    def _answer(self, words: str) -> tuple[int, str]:
        action = re.search(r"/(Create|Command|Receive|Delete)</a:Action>", words)
        if action:
            return self._program(words, action[1])
        asked = re.search(r">SELECT (\S+) FROM (\w+)( WHERE [^<]+)?</w:Filter>", words)
        if asked:
            self.queries.append(asked[0][1:].partition("<")[0])
            kind, start, names = asked[2], 0, asked[1]
            if kind == "Win32_GroupUser":
                kind += " " + re.search(r"Name='([^']+)'", asked[3])[1]
        else:
            told = re.search(r"EnumerationContext>([\w ]+)\|(\d+)\|(\S+?)<", words)
            kind, start, names = told[1], int(told[2]), told[3]
        if code := self.errors.get(kind) or ("" if kind in self.answers else "2150858752"):
            return 500, _fault(code)
        rows = self.answers[kind][start : start + self.page]
        after = start + self.page
        done = after >= len(self.answers[kind])
        wanted = None if names == "*" else names.split(",")
        tag = kind.partition(" ")[0]
        items = "".join(f'<p:{tag} xmlns:p="p">{_values(row, wanted)}</p:{tag}>' for row in rows)
        more = "" if done else f"{kind}|{after}|{names}"
        end = "<w:EndOfSequence/>" if done else ""
        return 200, _envelope(
            f"<n:EnumerationContext>{more}</n:EnumerationContext><w:Items>{items}</w:Items>{end}"
        )


def _values(row: dict[str, object], wanted: list[str] | None) -> str:
    found = ""
    for name in wanted or row:
        value = row.get(name)
        if value is None:
            found += f'<p:{name} xsi:nil="true"/>'
        for one in value if isinstance(value, list) else [value] if value is not None else []:
            # Dates are one level deeper.
            if name == "SelectorSet":
                chosen = "".join(
                    f'<w:Selector Name="{key}">{escape(told)}</w:Selector>'
                    for key, told in one.items()
                )
                found += f"<w:{name}>{chosen}</w:{name}>"
                continue
            if isinstance(one, dict):
                rest = {key: inner for key, inner in one.items() if key != "type"}
                kind = f' xsi:type="q:{one["type"]}_Type"' if "type" in one else ""
                found += f"<p:{name}{kind}>{_values(rest, None)}</p:{name}>"
                continue
            text = f"<c:Datetime>{one}</c:Datetime>" if "Date" in name else escape(str(one))
            found += f"<p:{name}>{text}</p:{name}>"
    return found


def _fault(code: str) -> str:
    return _envelope(f'<s:Fault><f:WSManFault xmlns:f="f" Code="{code}"/></s:Fault>')


def _envelope(body: str) -> str:
    return (
        '<s:Envelope xmlns:s="s" xmlns:n="n" xmlns:w="w" xmlns:c="c" xmlns:r="r" '
        'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        f"<s:Body>{body}</s:Body></s:Envelope>"
    )
