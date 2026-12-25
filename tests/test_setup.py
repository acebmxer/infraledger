"""How a computer is set up: what is understood of its services, startup disks, scheduled jobs
and network settings, over SSH."""

from __future__ import annotations

import time

import pytest

from app.collectors import setup, ssh
from app.collectors.base import Part
from tests.fake_ssh import SERVER, FakeSsh


def rows(parts: list[Part] | None) -> list[tuple[str, str, str]]:
    assert parts is not None
    assert len({part.key for part in parts}) == len(parts)
    return [(part.name, part.model, part.details) for part in parts]


def test_a_server_tells_how_it_is_set_up():
    fake = FakeSsh(SERVER)
    try:
        client = ssh.connect(fake.settings, fake.login)
        (found,) = [one for one in ssh.read(client).objects if one.external_id == "self"]
        checked, _ = ssh.check(client)
    finally:
        fake.close()
    assert rows([part for part in found.parts if part.kind == "service"]) == [
        ("cron", "Automatic", ""),
        ("postgresql@", "When needed", ""),
        ("rsync", "Off", ""),
        ("ssh", "Automatic", ""),
        ("systemd-fsck@", "When needed", ""),
        ("telnet", "Blocked", ""),
        ("postgresql@17-main", "Automatic", ""),
    ]
    disk = "UUID=0a1b2c3d-0000-4000-8000-00000000000"
    assert rows([part for part in found.parts if part.kind == "mount"]) == [
        ("/", f"{disk}1", "ext4, errors=remount-ro"),
        ("swap", f"{disk}2", "swap, sw"),
        ("/mnt/backup disk", "nas.example.com:/backup", "nfs, ro, _netdev"),
        (
            "/mnt/data",
            "//nas.example.com/data",
            "cifs, username=db, password=(hidden), vers=3.1.1",
        ),
    ]
    assert rows([part for part in found.parts if part.kind == "job"]) == [
        ("fstrim", "every Monday at 00:00", "fstrim.service"),
        (
            "systemd-tmpfiles-clean",
            "every 1d, 15min after startup",
            "systemd-tmpfiles-clean.service",
        ),
        ("dpkg-db-backup", "Off", "dpkg-db-backup.service"),
        ("/etc/crontab", "every hour at minute 17", "root: run-parts /etc/cron.hourly"),
        (
            "/etc/cron.d/backup",
            "every day at 02:30",
            "backup: /usr/local/bin/dump with options 95b",
        ),
        ("/etc/cron.daily/logrotate", "every day", "root: version 71c"),
    ]
    assert rows([part for part in found.parts if part.kind == "network"]) == [
        ("Name servers", "", "192.0.2.53, 192.0.2.54"),
        ("Search domains", "", "example.com"),
        ("Gateway", "eno1", "192.0.2.1"),
        ("Route to 198.51.100.0/24", "eno1", "192.0.2.2"),
    ]
    assert "Geheim" not in str(found)
    assert {"service", "mount", "job", "network"} <= found.listed_parts
    counts = {what: number for what, number, _ in checked}
    assert (counts["Services"], counts["Disks at startup"]) == (7, 4)
    assert (counts["Scheduled jobs"], counts["Network settings"]) == (6, 4)
    assert not any(name.startswith("UNKNOWN") for name in fake.asked)


def test_what_a_computer_cannot_tell_stays_as_it_was():
    fake = FakeSsh(SERVER | {key: ("", 1) for key in ("services", "mounts", "timers", "network")})
    try:
        (found, *_) = ssh.read(ssh.connect(fake.settings, fake.login)).objects
        checked, _ = ssh.check(ssh.connect(fake.settings, fake.login))
    finally:
        fake.close()
    kinds = {"service", "mount", "job", "network"}
    # The jobs of cron alone are not all of them.
    assert kinds <= found.keep_parts and not kinds & found.listed_parts
    assert not kinds & {part.kind for part in found.parts}
    # A small system has no services of its own, so that is not a problem to solve.
    assert not {"Services", "Scheduled jobs"} & {what for what, _, _ in checked}


# ---- services ----


def test_services_of_alpine_and_freebsd():
    out = "openrc\n                 cron |      default                 \n             devfs |\n"
    assert rows(setup.services(out)) == [("cron", "Automatic", ""), ("devfs", "Off", "")]
    out = "freebsd\nsshd\nntpd\nhostid\n==\n/etc/rc.d/hostid\n/etc/rc.d/sshd\n"
    assert rows(setup.services(out)) == [
        ("sshd", "Automatic", ""),
        ("ntpd", "Off", ""),
        ("hostid", "Automatic", ""),
    ]


def test_a_service_that_is_blocked_for_now():
    out = "a.service masked-runtime enabled\nb.service bad -\nc.service transient -\n"
    assert rows(setup.services(out)) == [("a", "Blocked until restart", ""), ("b", "Bad", "")]
    assert setup.services("") is None


# ---- disks at startup ----


@pytest.mark.parametrize(
    ("line", "source", "about"),
    [
        ("//nas/a /a cifs user=eva%Geheim,rw", "//nas/a", "cifs, user=eva%(hidden), rw"),
        ("//eva:Geheim@nas/a /a cifs rw", "//eva:(hidden)@nas/a", "cifs, rw"),
        ("https://eva:Geheim@nas/a /a davfs defaults", "https://eva:(hidden)@nas/a", "davfs"),
        ("nas:/a /a nfs4 defaults", "nas:/a", "nfs4"),
        ("10.0.0.1:6789:/ /a ceph name=eva,secret=Geheim", "10.0.0.1:6789:/", None),
        ("//nas/a /a cifs password=/Geheim,rw", "//nas/a", "cifs, password=(hidden), rw"),
        ("/dev/sdb /a ext4 credentials=/root/.nas,passno=1", "/dev/sdb", None),
    ],
)
def test_no_password_of_a_startup_disk_is_kept(line, source, about):
    ((name, model, details),) = rows(setup.mounts(f"{line} 0 0\n"))
    assert (name, model) == ("/a", source) and "Geheim" not in details
    assert about is None or details == about


def test_two_disks_at_the_same_place():
    out = "/dev/sda1 /a ext4\n/dev/sdb1 /a xfs\n/dev/sda2 none swap\n/dev/sdb2 none swap\nbad\n"
    assert [row[:2] for row in rows(setup.mounts(out))] == [
        ("/a", "/dev/sda1"),
        ("/a", "/dev/sdb1"),
        ("swap", "/dev/sda2"),
        ("swap", "/dev/sdb2"),
    ]
    assert setup.mounts("# nothing\n") == []


# ---- scheduled jobs ----


@pytest.mark.parametrize(
    ("words", "plain"),
    [
        ("*/5 * * * *", "every 5 minutes"),
        ("* * * * *", "every minute"),
        ("0 */6 * * *", "every 6 hours at minute 0"),
        ("5 4 * * *", "every day at 04:05"),
        ("5 4 * * 0", "every Sunday at 04:05"),
        ("5 4 * * sat", "every Saturday at 04:05"),
        ("5 4 1 * *", "day 1 of every month at 04:05"),
        ("5 4 1 * 1", "5 4 1 * 1"),
        ("5 4 1 1 *", "5 4 1 1 *"),
        ("0 9-17 * * 1-5", "0 9-17 * * 1-5"),
        ("@reboot", "at startup"),
        ("@daily", "every day"),
        ("0 0 31-32 * 9", "0 0 31-32 * 9"),
        ("99 99 * * *", "99 99 * * *"),
    ],
)
def test_when_cron_runs_a_job(words, plain):
    ((_, when, about),) = rows(setup.cron(f"== /etc/cron.d/x\n{words} root /bin/true\n"))
    assert (when, about) == (plain, "root: /bin/true")


@pytest.mark.parametrize(
    ("words", "plain"),
    [
        ("*-*-* *:00:00", "every hour"),
        ("*-*-* 03:30:00", "every day at 03:30"),
        ("Sun *-*-* 03:30:00", "every Sunday at 03:30"),
        ("*-*-01 00:00:00", "day 1 of every month at 00:00"),
        ("Mon *-*-01 00:00:00", "Mon *-*-01 00:00:00"),
        ("*-*-* 06,18:00:00", "*-*-* 06,18:00:00"),
    ],
)
def test_when_a_timer_runs(words, plain):
    out = f"Id=x.timer\nTimersCalendar={{ OnCalendar={words} ; next_elapse=n/a }}\nUnit=x.service\n"
    assert rows(setup.timers(out)) == [("x", plain, "x.service")]


@pytest.mark.parametrize(
    ("command", "program"),
    [
        ("/opt/backup", "/opt/backup"),
        ("test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }", None),
        ("PGPASSWORD=Geheim nice -n 5 pg_dump all", "5 with"),
        ("bash /opt/run.sh Geheim", "/opt/run.sh with options"),
        ("[ -x /etc/init.d/a ] && if [ -d /run ]; then /usr/sbin/a start >/dev/null; fi", None),
        ("curl -u eva:Geheim https://example.com", "curl with options"),
        ("echo 'Geheim", "echo with options"),
    ],
)
def test_no_password_of_a_job_is_kept(command, program):
    ((_, _, about),) = rows(setup.cron(f"== /etc/cron.d/x\n0 0 * * * eva {command}\n"))
    assert about.startswith("eva: ") and "Geheim" not in about
    if program:
        assert program in about


def test_another_command_or_time_is_seen_as_a_change():
    def one(line: str) -> Part:
        (part,) = setup.cron(f"== /etc/cron.d/x\n{line}\n")
        return part

    first, later = one("0 1 * * * eva /opt/a -x 1"), one("0 2 * * * eva /opt/a -x 1")
    assert first.key == later.key and first.model != later.model
    other = one("0 1 * * * eva /opt/a -x 2")
    assert other.model == first.model and other.details != first.details


def test_jobs_that_make_no_sense_take_no_long_time():
    before = time.process_time()
    alike = "0 1 * * * eva /opt/a\n" * 200_000
    assert len(setup.cron(f"== /etc/cron.d/x\n{alike}")) == 100
    (part,) = setup.cron("== /etc/cron.d/x\n0 1 * * * eva " + "-a " * 200_000 + "/opt/a\n")
    assert part.details.startswith("eva: /opt/a")
    assert time.process_time() - before < 10


def test_other_files_of_cron():
    out = (
        "=! /etc/crontabs/root\n"
        "== /etc/anacrontab\nRANDOM_DELAY=45\n1\t5\tcron.daily\tnice run-parts /etc/cron.daily\n"
        "7 25 cron.weekly nice run-parts /etc/cron.weekly\n@monthly 45 m nice run-parts /etc/x\n\n"
        "== /etc/cron.d/x.rpmsave\n0 0 * * * root /bin/a\n\n"
        "== /etc/crontabs/root\n0 2 * * * run-parts /etc/periodic/daily\n\n"
        "=- /etc/periodic/15min/check 1 2\n=- /etc/cron.weekly/.placeholder 1 2\n"
        "=- /etc/cron.monthly/hidden \n"
    )
    assert rows(setup.cron(out)) == [
        ("/etc/crontabs/root", "Only root may read it", ""),
        ("/etc/anacrontab cron.daily", "every day", "root: run-parts /etc/cron.daily"),
        ("/etc/anacrontab cron.weekly", "every 7 days", "root: run-parts /etc/cron.weekly"),
        ("/etc/anacrontab m", "every month", "root: run-parts /etc/x"),
        ("/etc/crontabs/root", "every day at 02:00", "root: run-parts /etc/periodic/daily"),
        ("/etc/periodic/15min/check", "every 15 minutes", "root: version 6b8"),
        ("/etc/cron.monthly/hidden", "every month", ""),
    ]


# ---- network settings ----


def test_routes_that_come_and_go_by_themselves_are_left_out():
    out = (
        "nameserver 192.0.2.53\nnameserver fe80::1%2\nsearch .\n\n==\n"
        "default via 192.0.2.1 dev eth0 proto dhcp src 192.0.2.9 metric 100 \n"
        "192.0.2.1 dev eth0 proto dhcp scope link src 192.0.2.9 metric 100 \n"
        "10.42.1.0/24 via 10.42.1.0 dev flannel.1 onlink \n"
        "10.0.0.0/8 via 192.0.2.3 dev eth0 proto bird \n"
        "blackhole 203.0.113.0/24 proto static \n"
        "198.51.100.0/24 dev wg0 scope link \n"
        "2001:db8:1::/64 dev eth0 proto kernel metric 256 expires 100sec pref medium\n"
        "2001:db8:2::/64 proto ra metric 100 pref medium\n"
        "\tnexthop via fe80::1 dev eth0 weight 1 \n\tnexthop via fe80::2 dev eth0 weight 1 \n"
        "default proto ra metric 1024 expires 1500sec pref medium\n"
        "\tnexthop via fe80::2 dev eth0 weight 1 \n\tnexthop via fe80::1 dev eth0 weight 1 \n"
    )
    assert rows(setup.network(out)) == [
        ("Name servers", "", "192.0.2.53, fe80::1"),
        ("Gateway", "eth0", "192.0.2.1 (metric 100)"),
        ("IPv6 gateway", "eth0", "fe80::1, fe80::2"),
        ("Route to 198.51.100.0/24", "wg0", "directly"),
        ("Route to 203.0.113.0/24", "", "blackhole"),
    ]


def test_routes_of_freebsd():
    out = (
        "nameserver 192.0.2.53\n\n==\nRouting tables\n\nInternet:\n"
        "Destination        Gateway            Flags     Netif Expire\n"
        "default            192.0.2.1          UGS         ix0\n"
        "192.0.2.0/24       link#1             U           ix0\n"
        "198.51.100.0/24    192.0.2.2          UGS         ix0\n"
        "127.0.0.1          link#2             UH          lo0\n\nInternet6:\n"
        "Destination                       Gateway                       Flags     Netif Expire\n"
        "::/96                             ::1                           URS         lo0\n"
        "default                           fe80::1%ix0                   UGS         ix0\n"
    )
    assert rows(setup.network(out)) == [
        ("Name servers", "", "192.0.2.53"),
        ("Gateway", "ix0", "192.0.2.1"),
        ("IPv6 gateway", "ix0", "fe80::1"),
        ("Route to 198.51.100.0/24", "ix0", "192.0.2.2"),
    ]
