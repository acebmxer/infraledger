"""Reading firewalls, switches and routers over the web API of their own system."""

from __future__ import annotations

import json
from urllib.parse import parse_qsl

import pytest
from sqlalchemy import select

from app.collectors import api, device
from app.collectors.api_systems import SYSTEMS
from app.collectors.base import CollectorError, Listing, Observed, Refused
from app.collectors.tls import NotTrusted
from app.collectors.values import maker_key
from app.collectors.ways import WAYS
from app.models import Asset, Source
from tests import fake_api
from tests.fake_api import LOGIN, TOKEN, FakeApi, Reply, basic, bearer
from tests.fake_web import in_the_past
from tests.test_devices import add_login, work  # noqa: F401


@pytest.fixture
def start(tmp_path):
    made = []

    def make(answers, signed=basic, refusal=None) -> FakeApi:
        made.append(FakeApi(tmp_path / f"api{len(made)}", dict(answers), signed, refusal))
        return made[-1]

    yield make
    for one in made:
        one.close()


def listing(fake: FakeApi, system: str, **login: str) -> Listing:
    login = login or ({"token": TOKEN} if "token" in SYSTEMS[system].logins else LOGIN)
    return api.read(api.connect(fake.settings | {"system": system}, login))


def read(fake: FakeApi, system: str) -> tuple[Observed, dict[str, list], list[Observed]]:
    found = listing(fake, system)
    assert found.complete, found.problems
    one, *others = found.objects
    return one, {table.title: table.rows for table in one.tables}, others


def lines(one: Observed) -> list[tuple]:
    return [(n.port, n.name, n.remote_port, n.identifiers) for n in one.neighbours]


SW1 = frozenset({("mac", "3c:ec:ef:10:00:00")})


# ---- each system ----


def test_fortios(start):
    fake = start(fake_api.FORTIOS, bearer)
    one, tables, others = read(fake, "fortios")
    assert one.kind == "device" and one.fields == {
        "name": "fw1",
        "device_type": "Firewall",
        "manufacturer": "Fortinet",
        "model": "FortiGate 60F",
        "serial_number": "FGT60F0000X001",
        "os": "FortiOS 7.4.4",
        "firmware": "v7.4.4,build2662",
        "ip_address": "203.0.113.2, 198.51.100.1",
        "mac_address": "3c:ec:ef:50:00:01, 3c:ec:ef:50:00:02",
    }
    assert [(p.kind, p.serial_number) for p in one.parts if p.kind != "port"] == [
        ("transceiver", "XCV0000X001")
    ]
    assert tables["Port status"][0][:3] == ("wan1", "Up", "1 Gb/s")
    assert [row[0] for row in tables["Port status"]] == ["wan1", "internal1"]
    assert lines(one) == [("internal1", "sw1", "GigabitEthernet1/0/2", SW1)]
    assert tables["IP addresses seen"] == [("203.0.113.1", "3c:ec:ef:60:00:01", "wan1")]
    assert tables["DHCP leases"] == [("198.51.100.7", "3c:ec:ef:30:00:01", "phone")]
    assert "198.51.100.0/24" in {net.fields.get("subnet") for net in others}
    # The settings of its ports can hold passwords, so only named columns are asked for.
    (asked,) = [given for _, path, given, _ in fake.questions if "/cmdb/" in path]
    assert asked["format"] == "name|type|vlanid|interface|alias|description"


@pytest.mark.parametrize("login", [{"token": TOKEN}, LOGIN])
def test_panos(start, login):
    fake = start(fake_api.PANOS, lambda *_: True)
    found = listing(fake, "panos", **login)
    assert found.complete, found.problems
    one = found.objects[0]
    assert (one.fields["name"], one.fields["model"]) == ("pa1", "PA-440")
    assert one.fields["os"] == "PAN-OS 11.1.2" and one.fields["serial_number"] == "0000X0000001"
    assert one.fields["ip_address"] == "203.0.113.5, 198.51.100.1, 192.0.2.5"
    ports = [part.name for part in one.parts if part.kind == "port"]
    assert ports == ["ethernet1/1", "ethernet1/2", "management"]
    assert lines(one) == [("ethernet1/1", "sw1", "Gi1/0/2", SW1)]
    # A server may write down addresses, so nothing secret is in one.
    assert all(not given for _, _, given, _ in fake.questions)
    commands = [dict(parse_qsl(body)).get("cmd", "") for *_, body in fake.questions]
    assert all(command.startswith("<show>") for command in commands if command)


def test_opnsense(start):
    one, tables, others = read(start(fake_api.OPNSENSE), "opnsense")
    assert one.kind == "device" and one.fields["os"] == "OPNsense 25.7.3"
    assert one.fields["name"] == "gw.example.com" and one.fields["memory"] == "8 GiB"
    assert one.fields["ip_address"] == "203.0.113.8, 198.51.100.1"
    (chip,) = [part for part in one.parts if part.kind == "cpu"]
    assert (chip.model, chip.details) == ("Intel(R) N100", "4 threads")
    ports = [row[:4] for row in tables["Port status"]]
    assert ports == [("igc0", "Up", "2.5 Gb/s", "WAN"), ("igc1", "Down", "", "")]
    assert lines(one) == [("igc1", "sw1", "Gi1/0/2", SW1)]
    assert one.neighbours[0].address == "192.0.2.2"
    # From two of its DHCP servers, and without the lease that was given back.
    assert tables["DHCP leases"] == [
        ("198.51.100.7", "3c:ec:ef:30:00:01", "phone"),
        ("198.51.100.8", "3c:ec:ef:30:00:02", ""),
    ]
    assert {"203.0.113.0/24", "198.51.100.0/24"} == {net.fields["subnet"] for net in others}


def test_an_older_opnsense(start):
    """It lets a user without all rights ask only at the addresses that it knows itself."""
    answers = dict(fake_api.OPNSENSE)
    for new, old in (
        ("system/system_information", "system/systemInformation"),
        ("system/system_resources", "system/systemResources"),
        ("interface/get_arp", "interface/getArp"),
    ):
        answers[f"/api/diagnostics/{old}"] = answers[f"/api/diagnostics/{new}"]
        answers[f"/api/diagnostics/{new}"] = Reply("", 403)
    one, tables, _ = read(start(answers), "opnsense")
    assert one.fields["os"] == "OPNsense 25.7.3" and one.fields["memory"] == "8 GiB"
    assert len(tables["IP addresses seen"]) == 1


def test_opnsense_as_a_virtual_machine(start):
    words = json.dumps(fake_api.OPNSENSE).replace("igc", "vtnet").replace("3c:ec:ef", "bc:24:11")
    one, *_ = read(start(json.loads(words)), "opnsense")
    assert one.kind == "vm" and one.fields["cpus"] == "4" and "model" not in one.fields


def test_pfsense(start):
    fake = start(fake_api.PFSENSE, lambda headers, _: headers.get("X-API-Key") == TOKEN)
    one, tables, others = read(fake, "pfsense")
    assert one.fields["name"] == "gw.example.com" and one.fields["os"] == "pfSense 2.8.0"
    assert (one.fields["manufacturer"], one.fields["model"]) == ("Netgate", "4200")
    assert one.fields["serial_number"] == "NG0000X001"
    assert [row[0] for row in tables["Port status"]] == ["igc0"]
    assert tables["DHCP leases"] == [("198.51.100.7", "3c:ec:ef:30:00:01", "phone")]
    assert {"203.0.113.0/24", "198.51.100.0/24"} == {net.fields["subnet"] for net in others}


def test_routeros(start):
    one, tables, _ = read(start(fake_api.ROUTEROS), "routeros")
    assert one.fields["name"] == "edge router" and one.fields["os"] == "RouterOS 7.15.3"
    assert one.fields["serial_number"] == "HF00000X001"
    assert one.fields["ip_address"] == "198.51.100.1"  # the other one is turned off
    assert [row[:2] for row in tables["Port status"]] == [("ether1", "Up"), ("ether2", "Down")]
    assert lines(one)[0][:3] == ("ether2", "sw1", "GigabitEthernet1/0/2")
    assert tables["IP addresses seen"] == [("198.51.100.7", "3c:ec:ef:30:00:01", "guests")]
    assert one.neighbours[0].address == "192.0.2.2"
    assert tables["DHCP leases"] == [("198.51.100.7", "3c:ec:ef:30:00:01", "phone")]


def test_nxos(start):
    def answer(given, body):
        asked = json.loads(body)["ins_api"]
        assert asked["type"] == "cli_show_ascii"
        found = []
        for command in asked["input"].split(" ;"):
            shown = fake_api.NXOS.get(command)
            good = {"code": "200", "msg": "Success", "body": shown}
            found.append(good if shown else {"code": "400", "msg": "Input CLI command error"})
        return {"ins_api": {"outputs": {"output": found}}}

    fake = start({"/ins": answer})
    one, tables, _ = read(fake, "nxos")
    assert one.fields["name"] == "core1" and one.fields["os"] == "NX-OS 10.3(4a)"
    assert one.fields["model"] == "N9K-C93180YC-FX"
    assert ("serial", "cisco:FDO0000X009") in one.identifiers
    assert tables["Port status"][0][:4] == ("Ethernet1/48", "Up", "10 Gb/s", "uplink")
    assert tables["VLANs"] == [("10", "Office LAN")]
    assert len(fake.asked) == 1


def test_eos(start):
    def answer(given, body):
        found = []
        for command in json.loads(body)["params"]["cmds"]:
            if command not in fake_api.EOS:
                wrong = [*found, {"output": "", "errors": ["Unavailable command"]}]
                error = {"code": 1002, "message": f"CLI command '{command}' failed", "data": wrong}
                return {"jsonrpc": "2.0", "id": "1", "error": error}
            found.append({"output": fake_api.EOS[command]})
        return {"jsonrpc": "2.0", "id": "1", "result": found}

    fake = start({"/command-api": answer})
    one, tables, _ = read(fake, "eos")
    assert one.fields["name"] == "leaf1.example.com" and one.fields["os"] == "EOS 4.31.2F"
    assert one.fields["serial_number"] == "JPE0000X001"
    # What comes after commands that this model does not have is there all the same.
    assert tables["Port status"][0][:4] == ("Ethernet1", "Up", "10 Gb/s", "to the server")
    assert tables["IP addresses seen"] == [("192.0.2.77", "3c:ec:ef:30:00:01", "Ethernet1")]


@pytest.mark.parametrize("together", [True, False])
def test_junos(start, together):
    def answer(given, body):
        asked = [one for one in fake_api.JUNOS if one in body]
        if len(asked) == 1 and body == asked[0]:
            return Reply(fake_api.JUNOS[body], 200, **{"Content-Type": "text/plain"})
        if not together or body.count("<get-") != 7:
            return Reply("<rpc-error/>", 200, **{"Content-Type": "text/plain"})
        parts = [fake_api.JUNOS.get(f"<get-{one}", "error: ") for one in body.split("<get-")[1:]]
        whole = "".join(f"--xyz\r\nContent-Type: text/plain\r\n\r\n{one}\r\n" for one in parts)
        kind = {"Content-Type": "multipart/mixed; boundary=xyz"}
        return Reply(f"{whole}--xyz--\r\n", 200, **kind)

    fake = start({"/rpc": answer})
    one, tables, _ = read(fake, "junos")
    assert one.fields["name"] == "ex1" and one.fields["os"] == "Junos 23.4R2.13"
    assert (one.fields["model"], one.fields["serial_number"]) == ("EX3400-24T", "NX0000X0001")
    assert tables["Port status"][0][:4] == ("ge-0/0/0", "Up", "1 Gb/s", "to the office")
    assert tables["VLANs"] == [("10", "office")]
    assert len(fake.asked) == (1 if together else 8)


def _with_session(headers, body):
    return TOKEN in headers.get("Cookie", "") or body == "username=reader&password=S3cret-password"


def test_aos_cx(start):
    fake = start(fake_api.cx(), _with_session, Reply("no", 401))
    # Of another version: the login is refused before it is told that this one is not there.
    fake.answers["/rest/v10.04/login"] = Reply("", 404)
    one, tables, _ = read(fake, "aoscx")
    assert one.fields["name"] == "agg1" and one.fields["os"] == "AOS-CX FL.10.10.1010"
    assert (one.fields["model"], one.fields["serial_number"]) == ("JL668A 6300F", "SG00X00001")
    kinds = [(p.kind, p.serial_number) for p in one.parts if p.kind != "port"]
    assert kinds == [("psu", "CN00X00001"), ("transceiver", "XCV0000X002")]
    assert one.fields["ip_address"] == "192.0.2.6"
    assert lines(one) == [("1/1/1", "sw1", "Gi1/0/2", SW1)]
    assert tables["MAC addresses seen"] == [("10", "3c:ec:ef:30:00:01", "1/1/1")]
    assert tables["IP addresses seen"] == [("192.0.2.77", "3c:ec:ef:30:00:01", "vlan10")]
    # Its few sessions are not used up.
    assert fake.asked[-1] == ("POST", "/rest/v10.10/logout")


# ---- what goes wrong ----

_FIRST = {
    "aoscx": "/rest/v10.04/login",
    "eos": "/command-api",
    "nxos": "/ins",
    "fortios": "/api/v2/monitor/system/status",
    "junos": "/rpc",
    "routeros": "/rest/system/resource",
    "opnsense": "/api/diagnostics/system/system_information",
    "panos": "/api/",
    "pfsense": "/api/v2/status/system",
}


@pytest.mark.parametrize("system", SYSTEMS)
def test_a_refused_login_is_tried_once(start, system):
    refusal = Reply('<response status="error" code="403"/>', 403) if system == "panos" else None
    fake = start({}, lambda *_: False, refusal)
    with pytest.raises(Refused, match="does not accept the login") as told:
        listing(fake, system)
    assert [path for _, path in fake.asked] == [_FIRST[system]]
    assert TOKEN not in str(told.value) and LOGIN["password"] not in str(told.value)


@pytest.mark.parametrize("system", SYSTEMS)
@pytest.mark.parametrize("answer", ["<html>Welcome</html>", [], {}, None])
def test_another_system_answers(start, system, answer):
    fake = start({}, lambda *_: True)
    if answer is not None:
        fake.answers = dict.fromkeys([_FIRST[system]], answer)
    try:
        found = listing(fake, system)
    except CollectorError as exc:
        assert not isinstance(exc, Refused) and "right system" in str(exc)
    else:
        # Nothing of what it is not is made up.
        assert not found.objects[0].identifiers


def test_a_login_with_too_few_rights(start):
    no = Reply("", 403)
    ports = "/api/v2/monitor/system/interface"
    fake = start(fake_api.FORTIOS | {ports: no, "/api/v2/monitor/network/arp": no}, bearer)
    found = listing(fake, "fortios")
    assert not found.complete and len(found.objects) == 1  # its networks stay as they are
    assert found.problems == [
        "Network ports: the login may not read it.",
        "IP addresses seen: the login may not read it.",
    ]
    assert "port" in found.objects[0].keep_parts
    rows, _ = api.check(api.connect(fake.settings | {"system": "fortios"}, {"token": TOKEN}))
    assert rows[0] == ("Fortinet FortiOS", 1, "")
    assert ("Network ports", None, "the login may not read it") in rows


def test_leases_that_the_login_may_not_read_are_no_problem(start):
    no = Reply("", 403)
    leases = [path for path in fake_api.OPNSENSE if "leases" in path]
    assert len(leases) == 3
    _, tables, _ = read(start(fake_api.OPNSENSE | dict.fromkeys(leases, no)), "opnsense")
    assert "DHCP leases" not in tables or not tables["DHCP leases"]


def test_what_a_model_does_not_have_is_no_problem(start):
    answers = dict(fake_api.OPNSENSE)
    del answers["/api/lldpd/service/neighbor"]
    assert read(start(answers), "opnsense")[0].neighbours == []


def test_a_certificate_must_be_trusted_and_a_redirect_is_not_followed(start):
    fake = start(fake_api.OPNSENSE)
    with pytest.raises(NotTrusted):
        listing_of = fake.settings | {"certificate": None, "system": "opnsense"}
        api.read(api.connect(listing_of, LOGIN))
    assert fake.asked == []
    other = start(fake_api.OPNSENSE)
    fake.answers[_FIRST["opnsense"]] = Reply("", 302, Location=f"{other.url}/api")
    with pytest.raises(CollectorError, match="sends visitors on"):
        listing(fake, "opnsense")
    assert other.asked == []


def test_a_trusted_certificate_may_have_ended_but_no_other(start, monkeypatch):
    """#14: some equipment keeps using a certificate that was valid for a day."""
    in_the_past(monkeypatch)
    fake, other = start(fake_api.OPNSENSE), start(fake_api.OPNSENSE)
    assert listing(fake, "opnsense").complete
    asked = len(fake.asked)
    for trusted in (None, other.settings["certificate"]):
        with pytest.raises(NotTrusted):
            given = fake.settings | {"certificate": trusted, "system": "opnsense"}
            api.read(api.connect(given, LOGIN))
    assert len(fake.asked) == asked


# ---- which system fits ----


def one(kind: str = "device", **fields: str) -> Observed:
    return Observed("self", kind, "x", fields=fields)


def test_the_form_offers_only_systems_that_fit():
    way = WAYS["api"]

    def fitting(*given: Observed) -> set[str]:
        return set(device.choices(way, *given))

    assert fitting(None) == set(SYSTEMS)
    assert fitting(one(device_type="Switch", manufacturer="Cisco Systems, Inc.")) == {"nxos"}
    assert fitting(one(device_type="Switch", manufacturer="Cisco", os="IOS XE 17.9.4")) == set()
    assert fitting(one(os="FortiOS 7.4.4", manufacturer="Fortinet")) == {"fortios"}
    assert fitting(one("vm", os="OPNsense 25.7")) == {"opnsense"}
    assert fitting(one(device_type="Firewall", os="FreeBSD")) == {"opnsense", "pfsense"}
    ubiquiti = one(device_type="Firewall", manufacturer="Ubiquiti")
    for other in (one(os="Debian 13"), one(os="Linux"), one(device_type="Printer"), ubiquiti):
        assert not device.fits(way, other)


def test_it_is_advised_only_for_what_the_system_tells():
    def advice(**fields: str) -> dict[str, str]:
        told = one(**fields)
        return {row.label: str(row.how) for row in device.origins([("snmp", told, True)])}

    found = advice(device_type="Firewall", os="OPNsense 25.7")
    assert "Web API" in found["Processors"] and "Web API" not in found["Serial number"]
    assert "Web API" not in str(advice(device_type="Switch", manufacturer="Netgear"))


def test_every_system_is_written_like_its_maker():
    for key, system in SYSTEMS.items():
        assert system.maker == maker_key(system.maker), key
        assert set(system.logins) <= set(WAYS["api"].logins), key
        assert system.tells <= set(device.DETAILS), key


# ---- the pages ----


def test_from_the_form_to_what_is_recorded(admin, db, work, start):  # noqa: F811
    fake = start(fake_api.OPNSENSE)
    login = add_login(admin, db, "password", **LOGIN)
    page = admin.get("/sources/new?kind=device").text
    assert "Web API" in page and "Juniper Junos (Username and password)" in page
    assert 'placeholder="443 or 3443"' in page and "docs/api.md" in page
    given = {"kind": "device", "name": "gw", "address": "127.0.0.1", "interval_minutes": "1440"}
    given |= {"api_credential_id": login, "api_port": str(fake.settings["port"])}
    for system, words in (
        ("", "Choose the system"),
        ("windows", "Choose the system"),
        ("fortios", "needs a stored login of the kind &#34;API token or key&#34;"),
    ):
        answer = admin.submit("/sources/new", **given, api_system=system)
        assert answer.status_code == 400 and words in answer.text
    assert admin.submit("/sources/new", **given, api_system="opnsense").status_code == 303
    # The login is not sent before someone has looked at the certificate.
    page = admin.get("/sources/1/test").text
    assert "Unknown certificate" in page and fake.asked == []
    fingerprint = page.split('name="fingerprint" value="')[1].split('"')[0]
    admin.submit("/sources/1/trust", way="api", fingerprint=fingerprint)
    page = admin.get("/sources/1/test").text
    assert "Over Web API" in page and "OPNsense" in page
    admin.submit("/sources/1/sync")
    work()
    asset = db.scalar(select(Asset).where(Asset.kind == "device"))
    assert asset.name == "gw.example.com"
    assert "Web API for OPNsense" in admin.get("/sources/1").text

    # Known to be an OPNsense, it is offered nothing else.
    page = admin.get("/sources/1/edit").text
    assert '<option value="opnsense" selected>' in page and 'value="fortios"' not in page
    source = db.scalar(select(Source))
    admin.submit("/sources/1/edit", **given | {"name": "gw2"}, api_system="opnsense")
    db.expire_all()
    assert source.ways[0].settings["certificate"] and source.ways[0].said
    # For another system the login goes elsewhere, so it is looked at again.
    admin.submit("/sources/1/edit", **given, api_system="nxos")
    db.expire_all()
    assert source.ways[0].settings == {"port": fake.settings["port"], "system": "nxos"}


def test_the_usual_port_is_that_of_the_system(admin, db):
    login = add_login(admin, db, "password", **LOGIN)
    given = {"kind": "device", "name": "ex", "address": "192.0.2.1", "interval_minutes": "1440"}
    given |= {"api_credential_id": login}
    admin.submit("/sources/new", **given, api_system="junos")
    source = db.scalar(select(Source))
    assert source.ways[0].settings == {"port": 3443, "system": "junos"}
    page = admin.get("/sources/1/edit").text
    assert 'name="api_port" type="text" value=""' in page
