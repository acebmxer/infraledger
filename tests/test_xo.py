"""Reading Xen Orchestra: what is made of its answers, and what happens without them."""

from __future__ import annotations

import datetime as dt
import ssl

import httpx
import pytest

from app.collectors import tls
from app.collectors import xo as collector
from app.collectors.base import CollectorError
from tests.fake_xo import TOKEN, FakeXo


def read(fake: FakeXo):
    with collector.Client(fake.url, TOKEN) as client:
        return collector.read(client)


def named(listing) -> dict:
    return {item.name: item for item in listing.objects}


def test_everything_that_counts_is_listed_and_nothing_else(xo):
    listing = read(xo)
    assert listing.complete and listing.problems == []
    kinds: dict[str, list[str]] = {}
    for item in listing.objects:
        kinds.setdefault(item.kind, []).append(item.name)
    assert {kind: sorted(names) for kind, names in kinds.items()} == {
        "device": ["host-1", "host-2"],
        "vm": ["build", "desk", "files", "mail"],
        # Not the internal management network, the disc drives or the tools image.
        "network": ["Pool-wide network 0", "desks", "servers", "storage"],
        "storage": ["Local storage", "Local storage", "fast", "iso", "slow"],
        "template": ["Debian Bookworm 12", "debian-13-base"],
        "backup_job": ["nightly"],
    }
    assert listing.status["pools"] == ["pool-1"]
    assert listing.status["not_connected"] == ["192.0.2.99"]
    assert abs(dt.datetime.fromisoformat(listing.status["token_expires"]) - xo.expires).seconds < 1


def test_a_running_virtual_machine(xo):
    vm = named(read(xo))["mail"]
    assert vm.fields == {
        "name": "mail",
        "os": "Debian GNU/Linux 13 (trixie)",
        "cpus": "4",
        "memory": "8 GiB",
        "disk": "35 GiB",
        "ip_address": "192.0.2.12, 198.51.100.13",
        "mac_address": "02:00:00:00:00:01, 02:00:00:00:00:04",
        "uuid": vm.external_id,
        "description": "A virtual machine",
        "tags": "backup",
    }
    assert [(p.kind, p.name, p.details) for p in vm.parts] == [
        ("disk", "xvda", "35 GiB on fast"),
        ("port", "0", "02:00:00:00:00:01 on servers"),
        ("port", "1", "02:00:00:00:00:04 on storage"),
        ("snapshot", "before-upgrade", "Works well"),
        ("snapshot", "mail_2025-12-06", ""),
    ]
    assert sorted(kind for kind, _ in vm.links) == [
        "connected_to",
        "connected_to",
        "runs_on",
        "stored_on",
    ]
    assert vm.installed == dt.date(2026, 9, 20)
    assert not vm.keep_fields and not vm.keep_links


def test_a_switched_off_virtual_machine_keeps_what_only_a_running_one_tells(xo):
    vm = named(read(xo))["build"]
    assert vm.keep_fields == {"os", "ip_address"} and vm.keep_links == {"runs_on"}
    assert vm.installed == dt.date(2026, 12, 19)
    assert dict(vm.facts)["Created by"].startswith("user")


def test_ipv6_is_only_a_stand_in_for_ipv4(xo):
    row = xo.one("vms", "mail")
    row["addresses"] = {"0/ipv6/0": "2001:db8::5", "0/ipv6/1": "fe80::1"}
    vm = named(read(xo))["mail"]
    assert vm.fields["ip_address"] == "2001:db8::5" and vm.fill_fields == {"ip_address"}
    row["addresses"]["0/ipv4/0"] = "192.0.2.77"
    vm = named(read(xo))["mail"]
    assert vm.fields["ip_address"] == "192.0.2.77" and not vm.fill_fields
    assert dict(vm.facts)["All addresses"] == "192.0.2.77, 2001:db8::5"


def test_a_host_and_its_hardware_without_placeholders(xo):
    host = named(read(xo))["host-2"]
    assert host.fields["manufacturer"] == "ASUS"
    # "System Product Name" and "System Serial Number" are what the maker left in.
    assert host.fields["model"] == "ROG STRIX Z690-E GAMING WIFI"
    assert host.fields["serial_number"] == "BOARD-0001"  # so the mainboard's own are used
    assert (host.fields["os"], host.fields["memory"]) == ("XCP-ng 8.3.0", "64 GiB")
    assert host.fields["ip_address"].startswith("192.0.2.10, ")
    assert not any(kind == "serial" for kind, _ in host.identifiers)
    assert ("mac", "fe:ff:ff:ff:ff:ff") not in host.identifiers
    parts = {(part.kind, part.name): part for part in host.parts}
    assert parts["other", "Mainboard"].serial_number == "BOARD-0001"
    assert parts["cpu", "1"].model == "13th Gen Intel(R) Core(TM) i7-13700K"
    assert ("port", "eth0") in parts
    assert not any("USB" in name for _, name in parts)


@pytest.mark.parametrize(
    ("raw", "kept"),
    [
        ("Default string", ""),
        ("To be filled by O.E.M.", ""),
        ("Not Specified", ""),
        ("00000000", ""),
        ("  ", ""),
        (None, ""),
        ("ABC-123", "ABC-123"),
        ("PowerEdge R730", "PowerEdge R730"),
        ("Systems Inc", "Systems Inc"),
    ],
)
def test_placeholders(raw, kept):
    assert collector.real(raw) == kept


@pytest.mark.parametrize(
    ("size", "words"),
    [(0, ""), (-1, ""), (None, ""), (10485760, "10 MiB"), (1931016667136, "1.8 TiB")],
)
def test_sizes_in_words(size, words):
    assert collector.size_text(size) == words


def test_networks_and_storage(xo):
    found = named(read(xo))
    assert found["storage"].fields == {
        "name": "storage",
        "vlan": "253",
        "subnet": "198.51.100.0/24",
    }
    assert found["Pool-wide network 0"].fields["subnet"] == "192.0.2.0/24"
    assert found["slow"].fields["storage_type"] == "NFS"
    assert found["slow"].fields["address"].endswith(":/export/slow")
    assert found["iso"].fields["address"].endswith(":/export/iso")
    assert found["Local storage"].fields["address"] == ""


def test_passwords_in_a_storage_connection_go_nowhere(xo):
    target = xo.one("srs", "slow")["id"]
    for row in xo.data["pbds"]:
        if row["SR"] == target:
            row["device_config"] = {
                "location": "//user:S3cret@192.0.2.9/share",
                "cifspassword": "S3cret",
                "chappassword": "S3cret",
            }
    listing = read(xo)
    assert named(listing)["slow"].fields["address"] == "//192.0.2.9/share"
    assert "S3cret" not in repr(listing)


def test_backup_copies_and_half_imported_machines_do_not_count(xo):
    replica, clone = xo.one("vms", "mail"), xo.one("vms", "desk")
    marks = {"xo:backup:sr": "x", "xo:backup:vm": "y"}
    replica |= {"other": marks, "blockedOperations": {"start": "clone it if you want to use it"}}
    clone["other"] = marks  # one that was cloned to be used, so it can be started
    xo.one("vms", "files")["name_label"] = "[Importing…] files"
    listing = read(xo)
    assert sorted(i.name for i in listing.objects if i.kind == "vm") == ["build", "desk"]
    assert replica["id"] in listing.also_present and listing.complete


def test_one_odd_object_does_not_stop_the_rest(xo):
    odd = xo.one("vms", "mail")
    odd["CPUs"], odd["creation"], odd["installTime"] = "many", [], 10**30
    odd["addresses"] = {"0/ipv4/0": "nonsense"}
    before = read(xo)
    assert "mail" in named(before)
    odd["tags"] = [{}, 3, "ok"]
    xo.data["vbds"][0]["VDI"] = ["a", "list"]
    listing = read(xo)
    # Whichever machine that disk belongs to is named, and is not taken for deleted.
    assert len(listing.problems) == 1 and len(listing.also_present - before.also_present) == 1
    assert len([i for i in listing.objects if i.kind == "vm"]) == 3


@pytest.mark.parametrize("fault", [403, 404, 500, "junk"])
def test_a_list_that_cannot_be_read_makes_it_incomplete(xo, fault):
    xo.faults["vdis"] = fault
    listing = read(xo)
    assert not listing.complete and "Disks: " in listing.problems[0]
    vm = named(listing)["mail"]
    assert vm.keep_parts == {"disk"} and "disk" in vm.keep_fields and "stored_on" in vm.keep_links


def test_a_missing_extra_is_mentioned_but_harmless(xo):
    xo.faults["users"] = 403
    listing = read(xo)
    assert listing.complete and "User names: this account may not read it." in listing.problems


def test_a_pool_that_drops_out_halfway_does_not_count_as_read(xo):
    def drop() -> None:
        for rows in xo.data.values():
            rows.clear()

    xo.faults["vms"] = drop
    listing = read(xo)
    assert listing.scopes == set() and listing.complete


@pytest.mark.parametrize("fault", ["cut", 401])
def test_a_broken_line_or_refused_token_ends_it(xo, fault):
    xo.faults["vifs"] = fault
    with pytest.raises(CollectorError) as caught:
        read(xo)
    assert TOKEN not in str(caught.value)


def test_when_it_cannot_be_reached_the_message_says_so():
    with pytest.raises(CollectorError, match="cannot be reached"):
        with collector.Client("http://127.0.0.1:1", TOKEN) as client:
            collector.read(client)


def test_a_redirect_is_named_and_never_followed(xo):
    xo.faults["pools"] = 302
    with pytest.raises(CollectorError, match="Use the address it ends up at"):
        read(xo)
    assert len(xo.asked) == 1


@pytest.mark.parametrize("token", ["", "a b", "a\nb", "a;b", "é"])
def test_a_token_that_cannot_be_one_is_not_sent_or_repeated(token):
    with pytest.raises(CollectorError) as caught:
        collector.Client("http://127.0.0.1:1", token)
    assert not token or token not in str(caught.value).replace("a b", "")


def test_only_reads_are_ever_sent(xo):
    with collector.Client(xo.url, TOKEN) as client:
        collector.check(client)
        collector.read(client)
        assert next(client.events()) == ("ready", "")
    others = {(method, path) for method, path in xo.asked if method != "GET"}
    assert others == {("POST", "/rest/v0/events/conn-1/subscriptions")}


def test_the_connection_test_lists_what_cannot_be_read(xo):
    xo.faults["srs"] = 403
    with collector.Client(xo.url, TOKEN) as client:
        found, expires = collector.check(client)
    result = {what: (number, problem) for what, number, problem in found}
    assert result["Virtual machines"] == (4, "")
    assert result["Storage"] == (None, "this account may not read it")
    assert abs((expires - xo.expires).total_seconds()) < 1


def test_snapshots_templates_and_a_backup_job(xo):
    listing = read(xo)
    assert listing.told == {"template", "backup_job"}
    found = named(listing)
    mail, base, usual = (found[name] for name in ("mail", "debian-13-base", "Debian Bookworm 12"))
    made = [part.model for part in mail.parts if part.kind == "snapshot"]
    assert made == ["2025-12-05 10:00 UTC", "2025-12-06 10:00 UTC"]
    assert mail.listed_parts == {"snapshot"}
    assert dict(mail.facts)["Snapshots made by backup jobs"] == "1"
    assert (
        found["files"].listed_parts
        and not dict(found["files"].facts)["Snapshots made by backup jobs"]
    )
    # A virtual machine that is made a template keeps its ID.
    assert base.external_id == f"template:{xo.one('vm-templates', 'debian-13-base')['id']}"
    assert dict(base.facts) == {
        "Description": "With our own keys",
        "Where": "pool-1",
        "Built in": "",
    }
    assert dict(usual.facts)["Built in"] == "Yes"
    job = found["nightly"]
    assert job.noted == {
        "Name": "nightly",
        "Mode": "delta",
        "Virtual machines": "All that match vm:(tags:backup)",
        "Schedule": "0 13,22 * * * (Etc/UTC)",
        "Other settings": "",
    }
    # What else it is set to can hold addresses, so nothing of that is kept.
    assert "example" not in str(job)
    assert {found[name].noted["Power"] for name in ("mail", "host-1")} == {"Running"}


def test_lists_that_may_not_be_read_say_nothing(xo):
    for name in ("vm-snapshots", "vm-templates", "schedules"):
        xo.faults[name] = 403
    xo.one("hosts", "host-1")["power_state"] = "Unknown"
    listing = read(xo)
    assert listing.complete and listing.told == {"backup_job"}
    found = named(listing)
    assert found["mail"].keep_parts == {"snapshot"} and not found["mail"].listed_parts
    assert dict(found["mail"].facts)["Snapshots"] == "3"
    assert found["nightly"].keep_facts == {"Schedule"} and "Schedule" not in found["nightly"].noted
    assert not found["host-1"].noted


def test_what_backups_are_making_is_left_out(xo):
    """Between making a snapshot and marking it, it only has a name."""
    first = xo.data["vm-snapshots"][0]
    first["name_label"] = "xo-backup-temp-snapshot-name"
    parts = named(read(xo))["mail"].parts
    assert [part.name for part in parts if part.kind == "snapshot"] == ["mail_2025-12-06"]
    template = xo.one("vm-templates", "debian-13-base")
    template["name_label"] = "[Importing...] debian-13-base"
    listing = read(xo)
    assert f"template:{template['id']}" in listing.also_present


def test_an_older_version_reports_less_as_it_happens(xo):
    xo.unknown = {"VM-snapshot", "backup-job"}
    with collector.Client(xo.url, TOKEN) as client:
        events = client.events()
        assert next(events) == ("ready", "")
        assert "schedule" in {sub["collection"] for sub in xo.subscriptions}
        xo.drop_streams()
        assert list(events) == []
    xo.unknown = {"VM"}
    with collector.Client(xo.url, TOKEN) as client:
        with pytest.raises(CollectorError, match="refused to report"):
            next(client.events())


def test_events_of_templates_and_snapshots(xo):
    marked = {"xo:backup:job": "x"}
    with collector.Client(xo.url, TOKEN) as client:
        events = client.events()
        assert next(events) == ("ready", "")
        for event, about in (
            ("add", {"$subscription": "VM-snapshot", "name_label": "xo-backup-temp-snapshot-name"}),
            ("update", {"$subscription": "VM-snapshot", "name_label": "a", "other": marked}),
            ("remove", {"$subscription": "VM-snapshot", "name_label": "a", "other": marked}),
            ("add", {"$subscription": "VM-snapshot", "name_label": "by hand", "other": {}}),
            ("remove", {"$subscription": "VM-template", "name_label": "old"}),
            ("remove", {"$subscription": "backup-job", "name": "nightly"}),
        ):
            xo.tell(event, about | {"id": "x"})
        assert [next(events) for _ in range(3)] == [
            ("changed", ""),
            ("removed", "template:x"),
            ("removed", "x"),
        ]


def test_events(xo):
    with collector.Client(xo.url, TOKEN) as client:
        events = client.events()
        assert next(events) == ("ready", "")
        assert {sub["collection"] for sub in xo.subscriptions} >= {"VM", "host", "SR", "network"}
        xo.tell("ping", {"ping": 1})
        xo.tell("update", {"id": "a", "$subscription": "VM"})
        xo.tell("remove", {"id": "b", "$subscription": "VDI"})  # backups do this all day
        xo.tell("remove", {"id": "c", "$subscription": "VM"})
        assert [next(events) for _ in range(3)] == [
            ("ping", ""),
            ("changed", ""),
            ("removed", "c"),
        ]
        xo.drop_streams()
        assert list(events) == []


# ---- certificates ----


@pytest.fixture
def secure(tmp_path):
    fake = FakeXo(tmp_path / "first")
    yield fake
    fake.close()


def test_an_unknown_certificate_is_refused_before_the_token_is_sent(secure):
    with pytest.raises(tls.NotTrusted, match="is not trusted"):
        read(secure)
    assert secure.asked == []


def test_exactly_the_trusted_certificate_is_accepted(secure, tmp_path):
    offered = tls.fetch(secure.url)
    assert len(offered.fingerprint) == 95 and "InfraLedger" in offered.subject
    with collector.Client(secure.url, TOKEN, offered.pem) as client:
        assert collector.read(client).complete
    secure.new_certificate(tmp_path / "second")
    assert tls.fetch(secure.url).fingerprint != offered.fingerprint
    asked = len(secure.asked)
    with pytest.raises(tls.NotTrusted):
        with collector.Client(secure.url, TOKEN, offered.pem) as client:
            collector.read(client)
    assert len(secure.asked) == asked


def test_no_certificate_to_fetch():
    with pytest.raises(CollectorError, match="No certificate"):
        tls.fetch("https://127.0.0.1:1")


def test_proxy_settings_of_the_computer_are_not_used(xo, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    assert read(xo).complete
    with pytest.raises(httpx.HTTPError):
        httpx.get(xo.url)


def test_no_old_tls_whatever_the_system_allows(secure, monkeypatch):
    pem, usual = tls.fetch(secure.url).pem, ssl.create_default_context

    def lax(**given) -> ssl.SSLContext:
        found = usual(**given)
        found.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        return found

    monkeypatch.setattr(ssl, "create_default_context", lax)
    for one in (tls.context(None), tls.context(pem), tls.unchecked()):
        assert one.minimum_version == ssl.TLSVersion.TLSv1_2
    # Without a certificate of its own, a name and an authority are still asked for.
    assert tls.context(None).check_hostname
    assert tls.context(None).verify_mode == ssl.CERT_REQUIRED
