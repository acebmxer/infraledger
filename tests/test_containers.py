"""Containers as assets: what every way has in common, reading them over SSH, and what a sync
makes of them."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest
from sqlalchemy import select, update

from app import sources, sync
from app.collectors import containers, ssh, ssh_containers
from app.collectors.base import Listing, Observed
from app.collectors.containers import Box, Port
from app.models import Asset, Change, Source, SourceRecord, SyncRun
from app.security import utcnow
from tests.fake_ssh import SERVER, FakeSsh
from tests.test_ways import Pretend, go, pretend, two  # noqa: F401

ONE, TWO, THREE = "11" * 32, "22" * 32, "33" * 32
OLD, NEW = "sha256:" + "aa" * 32, "sha256:" + "bb" * 32


def box(name: str = "web", number: str = ONE, image: str = "nginx:latest", **more) -> Box:
    more = {"image_id": OLD, "state": "running", "project": "shop"} | more
    return Box(name, number, image, **more)


def seen(*boxes: Box, prefix: str = containers.DOCKER, **more) -> list[Observed]:
    return containers.observe(boxes, prefix, **more)


def computer(name: str = "apps01", mac: str = "3c:ec:ef:00:00:01") -> Observed:
    return Observed("self", "device", name, fields={"name": name}, identifiers={("mac", mac)})


# ---- what every way has in common ----


def test_the_ports_that_can_be_reached():
    def words(*ports: Port) -> str:
        return containers.ports_words(ports)

    both = [Port(8080, 80, address="0.0.0.0"), Port(8080, 80, address="::")]
    assert words(*both, Port(0, 443)) == "8080 to 80/tcp"
    assert words(Port(53, 53, "udp"), Port(53, 53)) == "53 to 53/tcp, 53 to 53/udp"
    assert words(*(Port(n, n) for n in (9001, 9000, 9002))) == "9000-9002 to 9000-9002/tcp"
    assert words(Port(1, 5), Port(2, 7)) == "1 to 5/tcp, 2 to 7/tcp"
    assert words(Port(80, 80, address="127.0.0.1")) == "127.0.0.1:80 to 80/tcp"
    assert words(Port(80, 80, address="2001:db8::5")) == "[2001:db8::5]:80 to 80/tcp"

    told = "0.0.0.0:9000-9002->9000-9002/tcp, [::]:9000-9002->9000-9002/tcp, :::80->80/tcp, 443/tcp"
    assert words(*containers.ports_in(told)) == "80 to 80/tcp, 9000-9002 to 9000-9002/tcp"
    assert words(*containers.ports_in("127.0.0.1:5353->53/udp")) == "127.0.0.1:5353 to 53/udp"
    assert containers.ports_in("0.0.0.0:1-65535->1-65535/tcp, nonsense")[-1].outside == 2001


@pytest.mark.parametrize(
    ("raw", "name"),
    [
        ("docker.io/library/nginx:1.29", "nginx:1.29"),
        ("docker.io/fnsys/dockhand:latest", "fnsys/dockhand:latest"),
        ("ghcr.io/a/b:2@sha256:" + "ab" * 32, "ghcr.io/a/b:2"),
        ("sha256:" + "ab" * 32, ""),
        ("abababababab", ""),
        ("registry.example.com:5000/a", "registry.example.com:5000/a"),
    ],
)
def test_the_name_of_an_image(raw, name):
    assert containers.image_name(raw) == name


def test_a_name_that_nobody_gave_is_known():
    names = {
        "boring_wozniak": True,
        "nice_euler3": True,
        "shop-web-run-0123456789ab": True,
        "my_database": False,
        "boring": False,
        "web": False,
    }
    assert {name: seen(box(name))[0].passing for name in names} == names
    one_off = box("shop-web", labels={"com.docker.compose.oneoff": "True"})
    assert seen(one_off)[0].passing


def test_what_is_left_out_and_what_a_swarm_makes_anew():
    task = "com.docker.swarm.task.name"
    found = seen(
        box("k8s_POD_web"),
        box("pod", labels={"io.kubernetes.pod.name": "web"}),
        box("3f-infra", image="localhost/podman-pause:5.4"),
        box("web.1.old", state="exited", labels={task: "web.1.old"}),
        box("web.1.new", number=TWO, labels={task: "web.1.new"}),
        box("web.1.older", state="exited", labels={task: "web.1.older"}),
    )
    ((name, ids),) = [(one.external_id, one.identifiers) for one in found]
    assert name == "container:docker:web.1" and ids == {("container", TWO)}


def test_an_image_that_lost_its_name():
    """Another image has it by now, but it is what this one was made from."""
    (one,) = seen(box(image=OLD))
    assert one.fields["image"] == one.fields["image_id"] == "aa" * 6
    assert one.fill_fields == {"image"}


# ---- over SSH ----

_ROW = "{}|{}|{}|{}|{}|2026-12-01 10:00:00 +0000 UTC|{}|||"
DOCKER = "\n".join(
    [
        _ROW.format(ONE, "shop-web-1", "nginx:alpine", "running", "0.0.0.0:80->80/tcp", "shop"),
        _ROW.format(TWO, "job", "busybox", "exited", "", ""),
        "a line that is something else",
    ]
)
IMAGES = f"{OLD}|nginx:alpine|<none>\n{NEW}|busybox:latest|{NEW}\n"
_PODMAN = "{}|{}|docker.io/library/alpine:3|{}|running|0.0.0.0:{}->80/tcp|2026-12-01 10|{}|{}|||"
PODMAN = "\n".join(
    [
        _PODMAN.format(THREE, "web", "cc" * 32, 8081, "tools", "false"),
        _PODMAN.format("44" * 32, "0f-infra", "dd" * 32, 8081, "tools", "true"),
    ]
)
ALICE = _PODMAN.format("55" * 32, "web", "cc" * 32, 8090, "", "false")
UID = "0804d547-b98a-4d54-81e1-97abf2798296"
INCUS = (
    f"web,RUNNING,CONTAINER,default,2026/12/01 10:00 UTC,{UID},Alpine,3.22,{'ee' * 32}\n"
    "desk,RUNNING,VIRTUAL-MACHINE,default,2026/12/01 10:00 UTC,x,Debian,13,ff\n"
)
PROGRAMS = (
    "program docker /usr/bin/docker\nprogram podman /usr/bin/podman\n"
    "program incus /usr/bin/incus\nuser 1000 reader\npodman root\n"
)
RULES = (
    "User reader may run the following commands on apps01:\n"
    "    (root) NOPASSWD: /usr/bin/docker ps --all --no-trunc\n"
    "    (alice) NOPASSWD: /usr/bin/podman ps --all --no-trunc --format x\n"
    "    (bob) NOPASSWD: /usr/bin/true\n"
)
ANSWERS = SERVER | {
    "programs": PROGRAMS,
    "docker ps": DOCKER,
    "docker images": IMAGES,
    "podman ps": PODMAN,
    "podman ps alice": ALICE,
    "incus list": INCUS,
    "rules": RULES,
}


@pytest.fixture
def start():
    made = []

    def make(answers) -> FakeSsh:
        made.append(FakeSsh(answers))
        return made[-1]

    yield make
    for one in made:
        one.close()


def over_ssh(fake: FakeSsh) -> Listing:
    return ssh.read(ssh.connect(fake.settings, fake.login))


def boxes(listing: Listing) -> dict[str, Observed]:
    return {one.external_id: one for one in listing.objects if one.kind == "container"}


def test_every_program_over_ssh(start):
    fake = start(ANSWERS)
    listing = over_ssh(fake)
    found = boxes(listing)
    assert listing.complete and not listing.unread
    assert listing.whole == {"container:docker:", "container:podman:", "container:incus:"}
    assert sorted(found) == [
        "container:docker:job",
        "container:docker:shop-web-1",
        "container:incus:default/web",
        "container:podman:web",
        "container:podman:web@alice",
    ]
    web = found["container:docker:shop-web-1"]
    assert web.identifiers == {("container", ONE)} and str(web.installed) == "2026-12-01"
    assert {key: value for key, value in web.fields.items() if value} == {
        "name": "shop-web-1",
        "container_type": "Container",
        "project": "shop",
        "image": "nginx:alpine",
        "image_id": "aa" * 6,
        "open_ports": "80 to 80/tcp",
    }
    # An image without a tag has the usual one.
    assert found["container:docker:job"].fields["image_id"] == "bb" * 6
    pod, alice = found["container:podman:web"], found["container:podman:web@alice"]
    assert (pod.fields["project"], pod.fields["image"]) == ("tools", "alpine:3")
    assert ("Of the user", "alice") in alice.facts
    assert alice.fields["open_ports"] == "8090 to 80/tcp"
    incus = found["container:incus:default/web"]
    assert incus.identifiers == {("container", UID)} and incus.fields["image"] == "Alpine 3.22"
    assert not any(name.startswith("UNKNOWN") for name in fake.asked)
    # What only another user may do is asked as that user, and nobody else is tried.
    assert "podman ps bob" not in fake.asked


def test_without_the_rule_for_sudo(start):
    fake = start(ANSWERS)
    fake.root = False
    listing = over_ssh(fake)
    assert not boxes(listing) and not listing.whole
    assert listing.unread == {"container:docker:", "container:podman:", "container:incus:"}
    assert dict(listing.objects[0].facts)["Containers that could not be listed"].startswith(
        "Docker, Podman, Podman, alice, Incus. The guide"
    )
    rows = {row[0]: row[1:] for row in ssh.check(ssh.connect(fake.settings, fake.login))[0]}
    number, why = rows["Containers of Docker"]
    assert number is None and "see the guide" in why


def test_a_computer_without_containers(start):
    """Nothing is asked of a program that is not there, and nothing is said about it."""
    fake = start(SERVER)
    listing = over_ssh(fake)
    assert not boxes(listing) and "docker ps" not in fake.asked
    assert "Containers that could not be listed" not in dict(listing.objects[0].facts)


def test_the_rule_in_the_guide_allows_exactly_what_is_asked():
    guide = Path(__file__).parent.parent.joinpath("docs/ssh.md").read_text()
    rule = guide.partition("Cmnd_Alias INFRALEDGER_DOCKER")[2].partition("```")[0]
    # What sudo needs in a file, and a shell does not.
    allowed = rule.replace("\\\n", "").replace("\\", "")
    for program, line in (
        ("docker", ssh_containers.DOCKER_LIST),
        ("docker", ssh_containers.DOCKER_IMAGES),
        ("podman", ssh_containers.PODMAN_LIST),
        ("incus", ssh_containers.INCUS_LIST),
    ):
        assert f"/usr/bin/{program} {line.replace(chr(39), '')}" in allowed


def test_only_lists_are_asked_for():
    for line in (
        ssh_containers.DOCKER_LIST,
        ssh_containers.DOCKER_IMAGES,
        ssh_containers.PODMAN_LIST,
        ssh_containers.INCUS_LIST,
    ):
        assert not {"exec", "inspect", "rm", "run", "config"} & set(line.split())
        for word in ("Command", "Env", "Labels}}", "Mounts"):
            assert word not in line


# ---- what a sync makes of them ----


def assets(db, kind: str = "container") -> dict[str, Asset]:
    rows = db.scalars(select(Asset).where(Asset.kind == kind, Asset.status != "joined"))
    return {one.name: one for one in rows}


def told(db, asset: Asset) -> list[tuple[str, str, str, str]]:
    rows = db.scalars(select(Change).where(Change.asset_id == asset.id).order_by(Change.id))
    return [(row.action, row.subject, row.old_value, row.new_value) for row in rows]


def test_an_update_is_a_changed_image_and_not_another_container(db, make, say):
    source = make("apps01")
    say(source, computer(), *seen(box()))
    say(source, computer(), *seen(box(number=TWO, image_id=NEW)))
    (web,) = assets(db).values()
    # Also when the name of the image stays the same.
    assert told(db, web)[1:] == [("changed", "Image ID", "aa" * 6, "bb" * 6)]
    say(source, computer(), *seen(box(number=THREE, image="nginx:2", image_id=OLD)))
    assert told(db, web)[2:] == [("changed", "Image", "nginx:latest", "nginx:2")]
    assert web.status == "active" and len(assets(db)) == 1


def test_starts_and_stops_are_not_history(db, make, say):
    source = make("apps01")
    ports = [Port(80, 80)]
    say(source, computer(), *seen(box(ports=ports)))
    say(source, computer(), *seen(box(state="exited")))
    (web,) = assets(db).values()
    assert len(told(db, web)) == 1 and web.shown["open_ports"] == "80 to 80/tcp"
    say(source, computer(), *seen(box(ports=[Port(81, 80)])))
    assert told(db, web)[1:] == [("changed", "Open ports", "80 to 80/tcp", "81 to 80/tcp")]


def test_one_that_is_gone_is_removed_at_the_next_reading(db, make, say):
    source = make("apps01")
    say(source, computer(), *seen(box(), box("db", TWO), box("old", THREE)))
    # Not when something could not be read.
    say(source, computer(), *seen(box()), complete=False)
    assert {one.status for one in assets(db).values()} == {"active"}
    # All of them are gone: that is no reason for a second look, as it is with other things.
    run = say(source, computer())
    assert run.counts["retired"] == 3 and not run.counts.get("held")
    assert {one.status for one in assets(db).values()} == {"retired"}
    # The same name again is the same container.
    say(source, computer(), *seen(box(number="99" * 32)))
    found = assets(db)
    assert found["web"].status == "active" and len(found) == 3


def test_a_moment_leaves_no_trace(db, make, say):
    source = make("apps01")
    say(source, computer(), *seen(box("boring_wozniak")))
    assert not assets(db)
    say(source, computer())
    assert not assets(db)
    # One that stays is there after all.
    say(source, computer(), *seen(box("happy_euler", TWO)))
    say(source, computer(), *seen(box("happy_euler", TWO)))
    assert list(assets(db)) == ["happy_euler"]


def test_one_that_is_read_in_two_ways_is_there_once(db, make, say):
    computer_itself, manager = make("apps01"), make("Portainer", "portainer", url="https://x")
    say(computer_itself, computer(), *seen(box()))
    say(manager, *seen(box(), prefix="container:1:", computer="local"))
    (web,) = assets(db).values()
    # The better source says where it runs, and the other name of that is not history.
    assert len(db.scalars(select(SourceRecord).where(SourceRecord.asset_id == web.id)).all()) == 2
    assert not [row for row in told(db, web) if row[1] == "Runs on"]

    # Gone at one of them: the other has not looked again yet, and decides.
    say(computer_itself, computer())
    db.expire_all()
    assert web.status == "active"
    say(manager)
    db.expire_all()
    assert web.status == "retired"


def test_a_source_that_is_not_read_any_more_keeps_nothing(db, make, say):
    computer_itself, manager = make("apps01"), make("Portainer", "portainer", url="https://x")
    say(computer_itself, computer(), *seen(box()))
    say(manager, *seen(box(), prefix="container:1:", computer="local"))
    long_ago = utcnow() - dt.timedelta(days=9)
    db.execute(update(Source).where(Source.id == manager.id).values(last_success_at=long_ago))
    db.execute(update(SyncRun).where(SyncRun.source_id == manager.id).values(finished_at=long_ago))
    db.commit()
    assert sources.overdue(db.get(Source, manager.id), utcnow())
    say(computer_itself, computer())
    assert assets(db)["web"].status == "retired"


def test_a_computer_that_does_not_answer_a_manager(admin, db, make, reads, engine, settings):
    """It says nothing about its containers, and those of the others go on."""
    manager = make("Portainer", "portainer", url="https://x")

    def report(*objects: Observed, scopes: set[str], silent: set[str] = frozenset()) -> None:
        reads[manager.id] = Listing(list(objects), scopes=scopes, silent=set(silent))
        sync.request(db, manager.id, "request", "someone")
        db.commit()
        (run_id,) = sync.claim(db)
        sync.run(engine, settings, run_id)
        db.expire_all()
        assert db.get(SyncRun, run_id).state != "failed", db.get(SyncRun, run_id).error

    first = seen(box("a"), prefix="container:1:", scope="1", computer="one")
    second = seen(box("b", TWO), prefix="container:2:", scope="2", computer="two")
    report(*first, *second, scopes={"1", "2"})
    report(scopes={"1"}, silent={"2"})
    assert {name: one.status for name, one in assets(db).items()} == {"a": "retired", "b": "active"}
    # Nor does one that the manager does not look after any more: it can run all the same.
    report(scopes={"1"})
    assert assets(db)["b"].status == "active"
    page = admin.get(f"/sources/{manager.id}").text
    assert ">b<" in page


def test_the_same_name_on_two_computers(db, make, say):
    here, there = make("apps01"), make("apps02")
    say(here, computer(), *seen(box()))
    say(there, computer("apps02", "3c:ec:ef:00:00:02"), *seen(box(number=TWO)))
    found = db.scalars(select(Asset).where(Asset.kind == "container")).all()
    assert len(found) == 2 and {row.status for row in found} == {"active"}


def test_another_computer_at_the_address(db, make, say):
    """Its containers are its own, though they are called the same."""
    source = make("apps01")

    def of(serial: str) -> Observed:
        one = computer()
        one.identifiers = {("serial", f"dell:{serial}"), ("smbios", f"0000-{serial}")}
        return one

    say(source, of("AAA1"), *seen(box()))
    say(source, of("BBB2"), *seen(box(number=TWO)))
    rows = db.scalars(select(Asset).where(Asset.kind == "container").order_by(Asset.id)).all()
    assert len(rows) == 2
    records = db.scalars(select(SourceRecord).order_by(SourceRecord.id)).all()
    assert sum(bool(row.raw.get("replaced")) for row in records) == 2


# ---- a computer that is read in several ways ----


def test_two_ways_that_tell_of_the_same_containers(two, db, go, pretend, admin):  # noqa: F811
    """Each is there once, on that computer. When one way does not get at them, the other one
    still says which are gone."""
    source, _ = two
    ports = [Port(80, 80)]
    first = Pretend(computer(), *seen(box(ports=ports), box("db", TWO)))
    second = Pretend(computer(), *seen(box(ports=ports), box("db", TWO)))
    pretend(ssh=first, snmp=second)
    go(source)
    found = assets(db)
    assert sorted(found) == ["db", "web"] and found["web"].shown["computer"] == "apps01"
    host = assets(db, "device")["apps01"]
    assert "Containers on it (2)" in admin.get(f"/assets/{host.id}").text
    assert [row[0] for row in told(db, found["web"])] == ["created"]

    first.objects, second.objects = [computer()], [computer()]
    first.whole = second.whole = {containers.DOCKER}
    first.objects += seen(box())
    second.whole, second.unread = set(), {containers.DOCKER}
    # What the second way told before is older than what the first one says now.
    first.objects[1].fields["image"] = "nginx:2"
    run = go(source)
    found = assets(db)
    assert (found["web"].status, found["db"].status) == ("active", "retired")
    assert found["web"].shown["image"] == "nginx:2" and run.state == "ok"


def test_when_they_cannot_be_listed_they_stay(two, db, go, pretend):  # noqa: F811
    source, _ = two
    first, second = Pretend(computer(), *seen(box())), Pretend(computer())
    pretend(ssh=first, snmp=second)
    go(source)
    first.objects, first.unread = [computer()], {containers.DOCKER}
    run = go(source)
    assert assets(db)["web"].status == "active"
    assert "Not all containers could be listed" in (run.error or "")


def test_an_app_of_truenas_is_not_there_a_second_time(two, db, go, pretend):  # noqa: F811
    """It is made of containers of Docker, which another way lists one by one."""
    source, _ = two
    app = seen(box("jellyfin", project=""), prefix=containers.APP)
    inside = box("ix-jellyfin-jellyfin-1", TWO, project="ix-jellyfin")
    others = seen(inside, box("own", THREE))
    pretend(ssh=Pretend(computer(), *app), snmp=Pretend(computer(), *others))
    go(source)
    assert sorted(assets(db)) == ["jellyfin", "own"]


# ---- the pages ----


def linked(*found: Observed) -> list[Observed]:
    for one in found:
        one.links = {("runs_on", "self")}
        one.fields["computer"] = "apps01"
    return list(found)


def test_the_list_and_the_page(admin, db, make, say, viewer):
    source = make("apps01")
    ports = [Port(8443, 443)]
    off = box("db", TWO, project="", state="exited")
    say(source, computer(), *linked(*seen(box(ports=ports), off)))
    manager = make("Komodo", "komodo", url="https://x")
    say(manager, *seen(box("far", THREE), prefix="container:9:", computer="other01"))

    page = viewer.get("/assets?kind=container").text
    host = assets(db, "device")["apps01"]
    assert f'On <a href="/assets/{host.id}">apps01</a> (2)' in page and "On other01 (1)" in page
    assert "8443 to 443/tcp" in page and "Running" in page and "Stopped" in page
    # By project first, and those without one last.
    assert page.index(">web<") < page.index(">db<")
    assert "Add a container" not in admin.get("/assets?kind=container").text
    assert admin.get("/assets/new?kind=container").status_code in (200, 404)
    assert "Containers on it (2)" in viewer.get(f"/assets/{host.id}").text
    web = assets(db)["web"]
    page = viewer.get(f"/assets/{web.id}").text
    assert "Added" in page and "nginx:latest" in page and f"/assets/{host.id}" in page
    assert ">web<" in viewer.get("/assets?q=nginx").text
    assert "Containers" in viewer.get("/").text
    # What people write about one stays, like with everything else.
    form = {"name": "web", "revision": str(web.revision), "purpose": "The shop"}
    assert admin.submit(f"/assets/{web.id}/edit", **form).status_code == 303


def test_nobody_adds_one_by_hand(admin, db):
    assert admin.submit("/assets/new", kind="container", name="mine").status_code in (400, 404)
    assert not assets(db)
