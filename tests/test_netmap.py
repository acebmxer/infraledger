"""The network map: which cables there are, from what devices, people and switches say."""

from __future__ import annotations

import datetime as dt
import html
import json
import re

import pytest
from sqlalchemy import select

from app import assets as ledger
from app import netmap
from app.assets import Actor
from app.collectors import snmp
from app.collectors.base import Neighbour, Table
from app.models import Asset, MapView, Relationship
from tests.fake_snmp import COMMUNITY, FakeSnmp
from tests.test_assets import add
from tests.test_matching import CARD, thing


def near(port: str, name: str, to: str, card: int | None = None) -> Neighbour:
    ids = {("mac", f"{CARD}{card}")} if card is not None else set()
    return Neighbour(port, name, to, frozenset(ids))


def box(name: str, card: int, *neighbours: Neighbour, seen=(), **more):
    """A device with one network card, which has seen (card, port) lately."""
    rows = [("1", f"{CARD}{other}", port) for other, port in seen]
    tables = [Table("MAC addresses seen", ("VLAN", "MAC address", "Port"), rows)] if rows else []
    ids = ("mac", f"{CARD}{card}")
    return thing(name, ids, neighbours=list(neighbours), tables=tables, **more)


def lines(db) -> list[tuple[str, str, str, str, str]]:
    db.expire_all()
    return sorted(
        (one.a.name, one.a_port, one.b.name, one.b_port, one.how) for one in netmap.build(db).lines
    )


@pytest.fixture
def lab(make, say):
    """Each device from a source of its own, read twice so that all know each other."""

    def run(*things) -> None:
        made = [(make(f"source {one.name}"), one) for one in things]
        for _ in range(2):
            for source, one in made:
                say(source, one)

    return run


@pytest.mark.parametrize(
    ("one", "other", "same"),
    [
        ("Ethernet1/47", "Eth1/47", True),
        ("Te1/0/1", "TenGigabitEthernet1/0/1", True),
        ("Port 11", "11", True),
        ("0/11", "Port 11", True),
        ("0/11", "Port 12", False),
        ("1/11", "Port 11", False),
        ("mgmt0", "MGMT0", True),
        ("enp1s0", "enp1s0", True),
        ("Ethernet1/4", "Ethernet1/47", False),
        ("Port 1", "Eth1", False),
        ("enp1s0", "enp1s1", False),
        ("", "", False),
        ("uplink", "Port 1", False),
    ],
)
def test_names_of_a_port(one, other, same):
    assert netmap.same_port(one, other) is netmap.same_port(other, one) is same


# ---- reported ----


def test_a_cable_that_both_ends_report_is_one_line(db, lab):
    lab(
        box(
            "core",
            1,
            near("Ethernet1/47", "access", "Port 25", 2),
            near("mgmt0", "access", "11", 2),
        ),
        box(
            "access", 2, near("Port 11", "core", "mgmt0", 1), near("Port 25", "core", "Eth1/47", 1)
        ),
    )
    assert lines(db) == [
        ("access", "Port 11", "core", "mgmt0", "reported"),
        ("access", "Port 25", "core", "Ethernet1/47", "reported"),
    ]


def test_ends_that_name_ports_differently(db, lab):
    lab(
        box("core", 1, near("1", "access", "to core", 2)),
        box("access", 2, near("9", "core", "to access", 1)),
    )
    assert lines(db) == [("access", "9", "core", "1", "reported")]


def test_no_cable_is_made_up_when_names_do_not_fit(db, lab):
    lab(
        box("core", 1, near("1", "access", "x", 2), near("2", "access", "y", 2)),
        box("access", 2, near("8", "core", "z", 1), near("9", "core", "w", 1)),
    )
    assert lines(db) == [
        ("access", "x", "core", "1", "reported"),
        ("access", "y", "core", "2", "reported"),
    ]


def test_one_end_is_enough_and_two_neighbours_on_a_port_are_both_there(db, lab):
    lab(
        box("core", 1, near("5", "phone", "", 2), near("5", "desk", "", 3)),
        box("phone", 2),
        box("desk", 3),
    )
    assert lines(db) == [
        ("core", "5", "desk", "", "reported"),
        ("core", "5", "phone", "", "reported"),
    ]


def test_a_neighbour_that_is_not_recorded(db, lab, viewer):
    lab(
        box("core", 1, near("1", "stranger", "eth0", 9), near("2", "by name", "")),
        box("other", 2, near("7", "stranger", "eth1", 9), near("8", "by name", "")),
    )
    found = netmap.build(db)
    # The same one on two switches is one, but a name alone does not say that.
    assert [n.name for n in found.nodes if not n.asset_id] == ["by name", "by name", "stranger"]
    assert len(found.lines) == 4
    page = viewer.get("/map").text
    assert "stranger" in page and "Not recorded" in page


@pytest.mark.parametrize("recorded", [False, True])
def test_two_sources_that_name_a_neighbour_by_other_addresses(db, make, say, recorded):
    """One reads the address of its port and of its card, the other only that of its card."""
    both = Neighbour("48", "pc", "p0", frozenset({("mac", f"{CARD}5"), ("mac", f"{CARD}6")}))
    if recorded:
        say(make("pc"), box("pc", 5))
    for name, line in (("snmp", both), ("cli", near("48", "other name", "p0", 6))):
        say(make(name), box("core", 1, line))
    kind = {node.name: node.type for node in netmap.build(db).nodes}
    ((*ends, how),) = lines(db)
    assert how == "reported"
    assert {tuple(ends[:2]), tuple(ends[2:])} == {("core", "48"), ("pc", "p0")}
    assert kind["pc"] == ("Device" if recorded else "")


def test_two_neighbours_on_one_port_stay_two(db, make, say):
    for name in ("snmp", "cli"):
        say(make(name), box("core", 1, near("48", "a", "p0", 5), near("48", "b", "p0", 6)))
    assert [line[2] for line in lines(db)] == ["a", "b"]


def test_a_neighbour_recorded_after_the_device_that_names_it(db, make, say):
    core = box("core", 1, near("Ethernet1/47", "access", "Port 25", 2))
    say(make("one"), core)
    assert lines(db) == [("access", "Port 25", "core", "Ethernet1/47", "reported")]
    # The core is not read again.
    say(make("two"), box("access", 2, near("0/25", "core", "Ethernet1/47", 1)))
    assert lines(db) == [("access", "0/25", "core", "Ethernet1/47", "reported")]
    assert all(node.asset_id for node in netmap.build(db).nodes)


def test_a_cable_stays_while_the_other_end_is_off(db, make, say):
    core, access = make("a"), make("b")
    say(access, box("access", 2))
    say(core, box("core", 1, near("1", "access", "9", 2)))
    say(core, box("core", 1, quiet_ports={"1"}))
    assert lines(db) == [("access", "", "core", "1", "reported")]
    assert "no signal now" in netmap.build(db).lines[0].note
    say(core, box("core", 1))
    assert lines(db) == []


def test_neighbours_that_could_not_be_read_stay(db, make, say):
    core, access = make("a"), make("b")
    say(access, box("access", 2))
    say(core, box("core", 1, near("1", "access", "9", 2)))
    say(core, box("core", 1, keep_links={"connected_to"}))
    assert lines(db) == [("access", "9", "core", "1", "reported")]


def test_two_sources_that_tell_of_the_same_cables(db, make, say, reads):
    """A controller and the switch itself, each with its own names of the ports."""
    own, controller, other = make("own"), make("controller", "unifi"), make("other")
    say(other, box("access", 2))
    switch = box("core", 1, near("0/11", "access", "9", 2), near("0/12", "access", "10", 2))
    told = [near("Port 11", "access", "Port 9", 2), near("", "access", "", 2)]
    for _ in range(2):
        say(own, switch)
        say(controller, box("core", 1, *told, near("Port 3", "stranger", "eth0", 9), key="c"))
        say(own, switch)
    assert lines(db) == [
        ("core", "0/11", "access", "9", "reported"),
        ("core", "0/12", "access", "10", "reported"),
        ("core", "Port 3", "stranger", "eth0", "reported"),
    ]


def test_retired_and_joined_devices(db, lab, editor):
    lab(box("core", 1, near("1", "access", "9", 2)), box("access", 2))
    twin = add(editor, "twin")
    ids = dict(db.execute(select(Asset.name, Asset.id)).all())
    editor.submit(f"/assets/{twin}/join", other=str(ids["access"]))
    assert len(lines(db)) == 1
    editor.submit(f"/assets/{ids['core']}/retire", removed_on="2099-01-01")
    assert len(lines(db)) == 1
    day = db.get(Asset, ids["core"]).periods[-1].installed_on.isoformat()
    assert editor.submit(f"/assets/{ids['core']}/retire", removed_on=day).status_code == 303
    assert lines(db) == []


def test_the_ports_of_a_switch_are_listed_together_in_their_order(db, make, say):
    for number, name in enumerate(("pc a", "pc b", "pc c"), 5):
        say(make(name), box(name, number))
    say(make("router"), box("z router", 2, fields={"device_type": "Router"}))
    say(
        make("z switch"),
        box(
            "z switch",
            1,
            near("Ethernet1/10", "pc a", "", 5),
            near("mgmt0", "stranger", "", 9),
            near("Ethernet1/9", "pc c", "", 7),
            near("Ethernet1/33", "pc b", "", 6),
            near("Ethernet1/47", "z router", "Port 11", 2),
            fields={"device_type": "Switch"},
        ),
    )
    assert [(one.a.name, one.a_port, one.b.name) for one in netmap.build(db).lines] == [
        ("z router", "Port 11", "z switch"),
        ("z switch", "Ethernet1/9", "pc c"),
        ("z switch", "Ethernet1/10", "pc a"),
        ("z switch", "Ethernet1/33", "pc b"),
        ("z switch", "mgmt0", "stranger"),
    ]


# ---- by hand ----


def test_a_link_by_hand_adds_a_line_where_none_is(db, lab, editor):
    lab(box("core", 1, near("1", "access", "9", 2)), box("access", 2))
    ids = dict(db.execute(select(Asset.name, Asset.id)).all())
    ups = add(editor, "ups")
    network = add(editor, "lan", "network")
    for one, other in ((ups, ids["core"]), (ids["core"], ids["access"]), (ups, network)):
        editor.submit(f"/assets/{one}/links/new", kind="connected_to", other=str(other))
    editor.submit(f"/assets/{ups}/links/new", kind="related_to", other=str(ids["access"]))
    assert lines(db) == [
        ("core", "", "ups", "", "typed"),
        ("core", "1", "access", "9", "reported"),
    ]


# ---- suggested ----


def test_the_only_device_seen_on_a_port_is_suggested(db, lab, editor, viewer):
    lab(
        box("switch", 1, seen=[(2, "3"), (3, "4"), (4, "4")]),
        box("nas", 2),
        box("a", 3),
        box("b", 4),
    )
    assert lines(db) == [("nas", "", "switch", "3", "suggested")]
    page = viewer.get("/map").text
    assert "nas was seen behind 3 of switch" in page and "Yes, link them" not in page
    assert "Not on the map (2)" in page

    assert "Yes, link them" in editor.get("/map").text
    ids = dict(db.execute(select(Asset.name, Asset.id)).all())
    form = {"kind": "connected_to", "other": str(ids["nas"]), "back": "map"}
    answer = editor.submit(f"/assets/{ids['switch']}/links/new", **form)
    assert answer.headers["location"] == "/map"
    # The port is still known.
    assert lines(db) == [("nas", "", "switch", "3", "typed")]


def test_nothing_is_suggested_where_a_cable_explains_it(db, lab):
    lab(
        box("core", 1, near("1", "access", "9", 2), seen=[(3, "Po1"), (2, "1")]),
        box("access", 2, near("9", "core", "1", 1), near("4", "nas", "", 3), seen=[(3, "4")]),
        box("nas", 3),
    )
    assert all(line[4] == "reported" for line in lines(db)) and len(lines(db)) == 2


def two_cards(name: str, one: int, other: int):
    return thing(name, ("mac", f"{CARD}{one}"), ("mac", f"{CARD}{other}"))


def test_a_second_cable_is_suggested_beside_one_that_is_known(db, lab, editor):
    # One card in each switch. The access switch sees the card in the other on its way there.
    lab(
        box("core", 1, near("47", "access", "25", 2), seen=[(2, "47"), (3, "Po41"), (4, "47")]),
        box("access", 2, near("25", "core", "47", 1), seen=[(3, "25"), (4, "2")]),
        two_cards("nas", 3, 4),
    )
    # The core sees the nas on two ports, and only one is its own.
    uplink = ("access", "25", "core", "47", "reported")
    direct = ("core", "Po41", "nas", "", "suggested")
    assert lines(db) == [("access", "2", "nas", "", "suggested"), uplink, direct]

    ids = dict(db.execute(select(Asset.name, Asset.id)).all())
    for switch in ("access", "core"):
        form = {"kind": "connected_to", "other": str(ids["nas"]), "back": "map"}
        editor.submit(f"/assets/{ids[switch]}/links/new", **form)
        assert ("access", "2", "nas", "", "typed") in lines(db) and uplink in lines(db)
        assert len(lines(db)) == 3
        assert ("core", "Po41", "nas", "", "typed" if switch == "core" else "suggested") in lines(
            db
        )


@pytest.mark.parametrize(
    ("core", "access"),
    [
        # The switch between them is on the same port, or nobody knows where.
        ([(2, "Po1"), (3, "Po1")], []),
        ([(3, "Po1")], []),
        # It says itself that the device is behind it.
        ([(2, "1"), (3, "Po1")], [(3, "2")]),
        # Not alone on that port: there is another switch.
        ([(2, "1"), (3, "Po1"), (5, "Po1")], []),
    ],
)
def test_no_second_cable_is_suggested_when_that_is_not_clear(db, lab, core, access):
    lab(
        box("core", 1, near("1", "access", "9", 2), seen=core),
        box("access", 2, near("9", "core", "1", 1), near("2", "nas", "", 4), seen=access),
        two_cards("nas", 3, 4),
        box("desk", 5),
    )
    assert [line for line in lines(db) if line[4] == "suggested"] == []


def test_a_chain_of_switches_that_report_no_neighbours(db, lab):
    # first - second - third, with a device on the first and the last.
    lab(
        box("first", 1, seen=[(4, "1"), (2, "9"), (3, "9"), (5, "9")]),
        box("second", 2, seen=[(1, "1"), (4, "1"), (3, "2"), (5, "2")]),
        box("third", 3, seen=[(1, "8"), (2, "8"), (4, "8"), (5, "3")]),
        box("nas", 4),
        box("desk", 5),
    )
    assert lines(db) == [
        ("first", "1", "nas", "", "suggested"),
        ("first", "9", "second", "1", "suggested"),
        ("second", "2", "third", "8", "suggested"),
        ("third", "3", "desk", "", "suggested"),
    ]


def test_a_virtual_machine_leads_to_its_host(db, make, say):
    xo = make("xo", "xo", url="https://xo.example.com")
    host = thing("host", ("mac", CARD + "2"), key="h")
    machine = thing("vm", ("mac", CARD + "3"), key="v", kind="vm", links={("runs_on", "h")})
    say(xo, host, machine)
    say(make("s"), box("switch", 1, seen=[(2, "3"), (3, "3")]))
    assert [(a, p, b, how) for a, p, b, _, how in lines(db)] in (
        [("switch", "3", "host", "suggested")],
        [("host", "", "switch", "suggested")],
    )


def test_the_cable_of_a_management_board_leads_to_its_server(db, make, say):
    server, switch = make("server"), make("switch")
    say(server, thing("db01", ("mac", f"{CARD}1"), ("board", f"{CARD}9")))
    say(switch, box("sw", 5, seen=[(9, "Gi1/0/3")]))
    assert lines(db) == [("db01", "", "sw", "Gi1/0/3", "suggested")]
    # A switch that names it as its neighbour means the server as well.
    say(switch, box("sw", 5, near("Gi1/0/3", "idrac-db01", "", 9)))
    ((one, _, other, _, how),) = lines(db)
    assert {one, other} == {"db01", "sw"} and how != "suggested"


def test_a_card_that_two_have_says_nothing(db, make, say):
    xo = make("xo", "xo", url="https://xo.example.com")
    say(xo, thing("x", ("mac", CARD + "2"), key="1"), thing("y", ("mac", CARD + "2"), key="2"))
    say(make("s"), box("switch", 1, seen=[(2, "3")]))
    assert lines(db) == []


# ---- the page ----


def test_the_page_draws_what_it_lists(db, lab, viewer):
    name = "</script><b>'\"&"
    lab(box("core", 1, near("1", name, "9", 2)), box(name, 2))
    page = viewer.get("/map").text
    assert "<b>" not in page
    drawn = json.loads(html.unescape(re.search(r'data-map="([^"]*\{[^"]*)"', page)[1]))
    assert {node["name"] for node in drawn["nodes"]} == {"core", name}
    assert drawn["lines"][0]["how"] == "reported"
    for url in re.findall(r'<script src="([^"]+)"', page):
        assert viewer.get(url).status_code == 200


def drawn(browser) -> dict:
    page = browser.get("/map").text
    return json.loads(html.unescape(re.search(r'data-map="([^"]*\{[^"]*)"', page)[1]))


def test_what_is_moved_stays_there_for_that_person(db, lab, viewer, editor):
    lab(box("core", 1, near("1", "nas", "9", 2)), box("nas", 2))
    core, nas = (f"a{db.scalar(select(Asset.id).where(Asset.name == n))}" for n in ("core", "nas"))
    assert drawn(viewer)["places"] == {}
    assert re.search(r'id="map-arrange-button" hidden', viewer.get("/map").text)

    def move(layout: str = "cables", **places):
        return viewer.submit("/map/places", layout=layout, places=json.dumps(places))

    assert move(**{core: [10, -20], nas: [5, 5], "a999": [1, 1]}).status_code == 204
    assert move(**{nas: [30, 40]}).status_code == 204
    assert drawn(viewer)["places"] == {core: [10, -20], nas: [30, 40]}
    assert not re.search(r'id="map-arrange-button" hidden', viewer.get("/map").text)
    assert drawn(editor)["places"] == {}, "everyone has a map of their own"

    viewer.submit("/map/layout", layout="tree")
    assert drawn(viewer)["layout"] == "tree" and drawn(viewer)["places"] == {}
    assert move("tree", **{core: [1, 2]}).status_code == 204
    assert viewer.submit("/map/arrange", layout="tree").status_code == 303
    assert drawn(viewer)["places"] == {}
    viewer.submit("/map/layout", layout="cables")
    assert drawn(viewer)["places"] == {core: [10, -20], nas: [30, 40]}


@pytest.mark.parametrize(
    "places",
    [
        "",
        "[]",
        "{",
        "[" * 50_000,
        '{"a1": 5}',
        '{"a1": [1]}',
        '{"a1": [1, 2, 3]}',
        '{"a1": [NaN, 1]}',
        '{"a1": [true, 1]}',
        '{"a1": ["1", 1]}',
        '{"a1": [1000001, 1]}',
    ],
)
def test_places_that_are_none_are_refused(viewer, db, places):
    assert viewer.submit("/map/places", layout="cables", places=places).status_code == 400
    assert db.scalar(select(MapView)) is None


def test_other_requests_to_the_map_are_refused(viewer, open_browser):
    assert viewer.submit("/map/places", layout="other", places="{}").status_code == 400
    assert viewer.submit("/map/layout", layout="other").status_code == 400
    assert viewer.submit("/map/arrange").status_code == 400
    assert viewer.post("/map/places", data={"layout": "cables", "places": "{}"}).status_code == 403
    assert open_browser().post("/map/places", data={}).headers["location"].startswith("/login")


def test_a_joined_device_keeps_its_place_on_the_map(db, lab, viewer):
    lab(box("core", 1, near("1", "nas", "9", 2)), box("nas", 2), box("other", 3))
    ids = {asset.name: asset.id for asset in db.scalars(select(Asset))}
    viewer.submit("/map/places", layout="cables", places=json.dumps({f"a{ids['nas']}": [7, 8]}))
    ledger.join(
        db,
        db.get(Asset, ids["other"]),
        db.get(Asset, ids["nas"]),
        Actor("someone"),
        reason="",
        today=dt.date(2026, 12, 1),
    )
    db.commit()
    kept = f"a{db.get(Asset, ids['nas']).joined_to_id or ids['nas']}"
    assert drawn(viewer)["places"] == {kept: [7, 8]}


def hangs(db, browser) -> list[tuple[str, str]]:
    names = {f"a{asset.id}": asset.name for asset in db.scalars(select(Asset))} | {"": ""}
    return [(names[key], names[under]) for key, under, _ in drawn(browser)["tree"]]


def test_the_tree_starts_at_the_router_and_follows_the_rack(db, lab, editor):
    def of(kind, *args):
        return box(*args, fields={"device_type": kind})

    lab(
        of("NAS", "nas", 1),
        of("Router", "gate", 2, near("1", "switch", "8", 3), near("2", "pdu", "", 9)),
        of(
            "Switch",
            "switch",
            3,
            near("2", "nas", "", 1),
            near("10", "pc10", "", 5),
            near("9", "pc9", "", 4),
        ),
        of("Computer", "pc9", 4, near("x", "phone", "", 6)),
        box("pc10", 5),
        box("phone", 6),
        box("far", 7, near("1", "end", "", 8)),
        box("end", 8),
        of("PDU", "pdu", 9),
    )
    ids = {asset.name: asset.id for asset in db.scalars(select(Asset))}
    rack = str(add(editor, "rack a", "rack"))

    def put(name: str, unit: int) -> None:
        editor.submit(f"/assets/{ids[name]}/rack", rack=rack, unit=str(unit), height="1")

    for name, unit in (("nas", 1), ("switch", 5), ("gate", 3), ("pdu", 9)):
        put(name, unit)
    editor.submit("/map/layout", layout="tree")
    assert hangs(db, editor) == [
        # At the top because it is the router, though others are higher in the rack.
        ("gate", ""),
        ("pdu", "gate"),
        ("switch", "gate"),
        # What is in no rack comes after what is, by port.
        ("nas", "switch"),
        ("pc9", "switch"),
        ("pc10", "switch"),
        ("phone", "pc9"),
        # Leads to none of these.
        ("end", ""),
        ("far", "end"),
    ]
    # The other view has the order of the rack itself.
    editor.submit("/map/layout", layout="rack-tree")
    names = {f"a{number}": name for name, number in ids.items()} | {"": ""}
    rows = [(names[a], names[b], row) for a, b, row in drawn(editor)["tree"]]
    assert rows[:4] == [("pdu", "", 0), ("switch", "", 1), ("gate", "pdu", 2), ("nas", "switch", 3)]
    assert rows[4:7] == [("pc9", "switch", 2), ("pc10", "switch", 2), ("phone", "pc9", 3)]
    assert {row[0] for row in rows[7:]} == {"end", "far"}
    assert drawn(editor)["racked"][f"a{ids['nas']}"] == "rack a, unit 1"
    editor.submit("/map/layout", layout="tree")
    put("pdu", 4)
    assert hangs(db, editor)[1:3] == [("switch", "gate"), ("pdu", "gate")]


def test_the_second_rack_hangs_from_the_first(db, lab, editor):
    lab(
        box("core", 1, near("1", "access", "", 3)),
        box("server", 2, near("1", "core", "2", 1)),
        box("access", 3, near("5", "desk", "", 5), near("7", "nas", "", 4)),
        box("nas", 4),
        box("desk", 5),
    )
    ids = {asset.name: asset.id for asset in db.scalars(select(Asset))}
    for rack, inside in (("rack a", ("server", "core")), ("rack b", ("nas", "access"))):
        number = str(add(editor, rack, "rack"))
        for unit, name in enumerate(inside, 1):
            editor.submit(f"/assets/{ids[name]}/rack", rack=number, unit=str(unit), height="1")
    editor.submit("/map/layout", layout="rack-tree")
    names = {f"a{number}": name for name, number in ids.items()} | {"": ""}
    assert [(names[a], names[b], row) for a, b, row in drawn(editor)["tree"]] == [
        ("core", "", 0),
        ("server", "core", 1),
        ("access", "core", 1),
        ("nas", "access", 2),
        ("desk", "access", 2),
    ]


def test_a_tree_of_a_ring(db, lab, viewer):
    lab(
        box("a", 1, near("1", "b", "", 2)),
        box("b", 2, near("2", "c", "", 3)),
        box("c", 3, near("3", "a", "", 1)),
    )
    viewer.submit("/map/layout", layout="tree")
    assert hangs(db, viewer) == [("a", ""), ("c", "a"), ("b", "a")]


def test_every_type_of_device_has_its_picture(viewer):
    script = viewer.get("/static/map.js").text
    pictures = script.split("PICTURES = {")[1].split("}")[0]
    for name in {*re.findall(r': "([a-z-]+)"', pictures), "device"}:
        assert viewer.get(f"/static/devices/{name}.svg").headers["content-type"] == "image/svg+xml"


def test_an_empty_map(viewer, editor):
    assert "No connections are known yet" in viewer.get("/map").text
    add(editor, "alone")
    page = viewer.get("/map").text
    assert "Not on the map (1)" in page and "data-map=" not in page


def test_the_answers_of_two_real_switches(db, make, say):
    """Their neighbours as read over SNMP, against what is known to be plugged in."""
    for name in ("switch-cisco", "switch-unifi") * 2:
        fake = FakeSnmp(name)
        try:
            found = snmp.read(snmp.connect(fake.settings, {"community": COMMUNITY})).objects[0]
        finally:
            fake.close()
        source = db.scalar(select(netmap.Source).where(netmap.Source.name == name))
        say(source or make(name), found)
    ids = {asset.shown["manufacturer"]: asset.id for asset in db.scalars(select(Asset))}
    both = set(ids.values())
    between = {
        frozenset((line.a_port, line.b_port))
        for line in netmap.build(db).lines
        if {line.a.asset_id, line.b.asset_id} == both
    }
    assert between == {
        frozenset(("Ethernet1/47", "0/25")),
        frozenset(("mgmt0", "0/11")),
    }
    assert db.scalar(select(Relationship.kind).limit(1)) == "connected_to"
