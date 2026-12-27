# Computers over SSH

InfraLedger signs in to a computer with SSH and reads its hardware, disks, ZFS pools,
network ports, addresses, [networks](devices.md#networks), operating system, installed
packages, [containers](#containers), [local accounts](#local-accounts) and [how it is set up](#services-startup-disks-jobs-and-network-settings).
It runs a fixed list of commands that only read, and changes nothing.

Tested with Debian 13, Fedora 45, Alpine 3.25, TrueNAS 27.0.1 with its ZFS pools, and XCP-ng
hosts. Made for Synology and FreeBSD too, but not yet tried on real ones.

The volumes of a Synology are read over [its API](synology.md), not over SSH.

SSH is one of the ways to read a [device](devices.md). It can be combined with others,
such as [SNMP](snmp.md). Switches, routers and firewalls have commands of their own: see
[SSH command line](cli.md).

## 1. Make a key

On any computer with SSH:

```bash
ssh-keygen -t ed25519 -C infraledger -f infraledger-key
```

This makes two files: `infraledger-key`, the private key for InfraLedger, and
`infraledger-key.pub`, for the computers it reads. One key can serve them all.

## 2. Make a user on each computer

Do not use root or your own account. As root on the computer to be read:

```bash
useradd --create-home --shell /bin/sh infraledger
mkdir -m 700 /home/infraledger/.ssh
nano /home/infraledger/.ssh/authorized_keys
```

Put the word `restrict` and then the line from `infraledger-key.pub` in that file.
`restrict` turns off everything that InfraLedger does not need, such as tunnels:

```
restrict ssh-ed25519 AAAA... infraledger
```

Then make the files the user's own:

```bash
chown -R infraledger: /home/infraledger/.ssh
chmod 600 /home/infraledger/.ssh/authorized_keys
```

On Alpine, `adduser -D infraledger` and then `passwd -u infraledger` replace the
first command. On a NAS, make the user on its own web pages.

## 3. Allow three programs, for what only root may read

This step can be left out. Everything else is read without it, but the serial
number of the computer, its memory modules, the health of its disks and its
[security settings](#security-settings) are for root alone. A rule for `sudo` allows
exactly the three commands that read them.

A self-built computer often has no serial number of its own. It then gets the model and
serial number of its mainboard.

Install the programs, for example with `apt install sudo dmidecode smartmontools`.
Then run `visudo -f /etc/sudoers.d/infraledger` as root and paste this:

```
Cmnd_Alias INFRALEDGER = /usr/sbin/dmidecode "", \
  /usr/sbin/smartctl --json\=c -n standby -i -H -A /dev/sd[a-z], \
  /usr/sbin/smartctl --json\=c -n standby -i -H -A /dev/sd[a-z][a-z], \
  /usr/sbin/smartctl --json\=c -n standby -i -H -A /dev/nvme[0-9], \
  /usr/sbin/smartctl --json\=c -n standby -i -H -A /dev/nvme[0-9][0-9], \
  /usr/bin/grep -rI . /etc/sudoers /etc/sudoers.d /etc/ssh/sshd_config \
  /etc/ssh/sshd_config.d /etc/default/ufw /etc/ufw /etc/firewalld \
  /etc/firewalld/firewalld.conf /etc/iptables /etc/nftables.conf /etc/nftables \
  /etc/sysconfig/iptables /etc/sysconfig/ip6tables /etc/sysconfig/nftables.conf
infraledger ALL=(root) NOPASSWD: INFRALEDGER
```

Keep it word for word. The `""` matters: with options, `dmidecode` can write files.
A `*` in the names of the disks would let other options through as well. The last command
prints the files that are named in it, and no others: not the private keys in `/etc/ssh`.
If the rule is from an older version, replace it with this one to have those settings read.

On Alpine, `grep` is in `/bin`.

On FreeBSD the programs are in `/usr/local/sbin`, and the disks are named
`/dev/ada[0-9]` and `/dev/da[0-9]`.

A disk that is asleep is not woken up for this.

## 4. Add it to InfraLedger

As an admin:

1. **Stored logins > Add a login**, kind **SSH key**: the username `infraledger`
   and the contents of the file `infraledger-key`. A username and password works
   too, but a key is safer.
2. **Sources > Add a source > Device**, with the address, and that login under **SSH**.
3. The next page shows the computer's host key. Compare its fingerprint with the
   one that the computer itself gives, then trust it:

   ```bash
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

   Nothing is sent to a computer before its key is trusted. If it ever shows
   another one, reading stops until an admin has looked at it.
4. The page then lists what can be read, and what would give the rest.

## Containers

InfraLedger can list the [containers](containers.md) of Docker, Podman and Incus on a Linux computer.
Who may use those programs can do anything on it, so **do not** put the user `infraledger` in the group
`docker` or `incus-admin`. A rule for `sudo` allows exactly the commands that list the containers.

Tested with Docker 26.1 and 29.10, Podman 5.4 and Incus 6.0.4.

This shows where the programs are:

```bash
command -v docker podman incus
```

Then run `visudo -f /etc/sudoers.d/infraledger-containers` as root and paste this:

```
Cmnd_Alias INFRALEDGER_DOCKER = \
  /usr/bin/docker ps --all --no-trunc --format {{.ID}}|{{.Names}}|{{.Image}}|{{.State}}|{{.Ports}}|{{.CreatedAt}}|{{.Label "com.docker.compose.project"}}|{{.Label "com.docker.compose.oneoff"}}|{{.Label "com.docker.swarm.task.name"}}|{{.Label "io.kubernetes.pod.name"}}, \
  /usr/bin/docker image ls --all --digests --no-trunc --format {{.ID}}|{{.Repository}}\:{{.Tag}}|{{.Digest}}
Cmnd_Alias INFRALEDGER_PODMAN = \
  /usr/bin/podman ps --all --no-trunc --format {{.ID}}|{{.Names}}|{{.Image}}|{{.ImageID}}|{{.State}}|{{.Ports}}|{{.CreatedAt}}|{{.PodName}}|{{.IsInfra}}|{{.Label "com.docker.compose.project"}}|{{.Label "io.podman.compose.project"}}|{{.Label "com.docker.compose.oneoff"}}
Cmnd_Alias INFRALEDGER_INCUS = \
  /usr/bin/incus --force-local list --all-projects --format csv --columns nstec\,volatile.uuid\,image.os\,image.release\,volatile.base_image
infraledger ALL=(root) NOPASSWD: INFRALEDGER_DOCKER, INFRALEDGER_PODMAN, INFRALEDGER_INCUS
```

Keep the commands word for word. When a program is in another folder, change only the path in front of
its command. Programs that you do not have can stay in the list.

**Containers of a single user in Podman** are only seen as that user. For someone called `alice`, add
this line below the others, and one more for each other user:

```
infraledger ALL=(alice) NOPASSWD: INFRALEDGER_PODMAN
```

They are read while something of that user runs. `loginctl enable-linger alice` makes that always so,
which containers that start with the computer need anyway.

**Test connection** on the page of the source then says how many each program lists. Without the rule,
the page of the computer says which containers could not be listed.

- With a login as root, no rule is needed.
- On a Synology, Docker is `/usr/local/bin/docker`. On a QNAP it is in the folder of Container
  Station, such as `/share/CACHEDEV1_DATA/.qpkg/container-station/bin/docker`. Not yet tried on either.
- Virtual machines of Incus are not listed.

## Local accounts

The page of a computer lists the user accounts that it keeps itself, each with its rights,
number, shell and groups. The history tells when one was added or removed, and when its
rights, groups or shell changed. The accounts that are there at the first read are not
written to the history.

- **Administrator** is root, any other account with number 0, and whoever is in the group
  `wheel`, `sudo`, `admin` or `administrators`. **System** accounts belong to the system
  and its services. The others are **Normal**.
- Rights that a rule for `sudo` gives to one account by name are not in this list, but
  under [security settings](#security-settings). Whether an account is locked is not seen,
  and passwords are never read.
- Accounts of a domain or another directory are not in this list. For Active Directory,
  see [its guide](active-directory.md), and for Windows computers [that of
  WinRM](windows.md#accounts-services-and-scheduled-tasks).
- Only editors and admins see the accounts, also in the history and in exports.

## Services, startup disks, jobs and network settings

When something stops working, the question is what was changed before that. The page of a
computer lists these, and the history tells when one was added, removed or changed. As with
accounts, what is there at the first read is not written to the history. A change is seen at
the next read, so its time is that of the read.

- **Services**, and whether each starts by itself: **Automatic**, **When needed** (something
  else starts it), **Off** or **Blocked** (masked). Whether one runs at this moment is not
  looked at.
- **Disks at startup**: the disks and shares in `/etc/fstab`, with their options.
- **Scheduled jobs**: the timers of systemd, and what cron runs for the system. A simple time
  is written in words, and any other as cron or systemd writes it. Jobs of a single user are
  not seen: only root may read those.
- **Network settings**: the name servers, search domains, gateways and other routes. What
  Docker and other programs make for themselves is left out, and so are routes that a routing
  program keeps.

Passwords are not kept. In `/etc/fstab` they are replaced by `(hidden)`. Of a job only the
program is shown and not its options, as those can hold a password. The three letters or
digits behind **with options** or **version** only serve to notice that the options, or the
script itself, changed.

Services are read from systemd, OpenRC and FreeBSD. The FreeBSD part is not yet tried on a
real computer.

## Security settings

With the rule from [step 3](#3-allow-three-programs-for-what-only-root-may-read), the page of a
Linux computer also lists these, and the history tells when a line was added, removed or
changed:

- **SSH settings**: how the computer can be signed in to, from `sshd_config`. What applies only
  to some users has them behind its name.
- **Firewall rules** of ufw, firewalld, nftables and iptables. Of firewalld, only what differs
  from the lists it comes with.
- **Sudo rules**: who may do what as root.

They are read from the files in `/etc`, so a rule that was added by hand and not saved is not
seen, and neither are those that Docker adds by itself. A setting that is left at its default is
not in a file, and so not in the list.

Without the rule, a list is still shown when every user may read all of its files. On Debian
that is so for SSH. Only editors and admins see the settings of SSH and sudo, because they can
name people. This is not read from FreeBSD.

## Software and restarts

The history also tells, from one read to the next:

- **Packages** that were installed, updated or removed, as one line for each read. It names
  them when there are up to three. Otherwise it gives the numbers, and **Show which** opens
  the names and versions, up to 500.
- **Restarts**, with the moment the computer started. Of several restarts between two reads,
  only the last one is seen.
- **Another kernel**, from the moment the computer runs it. That is after the restart, and not
  when its package was installed.

No logs are read, so it does not tell who did it or why. A container has no restarts and no
kernel of its own, so these are not recorded for one.

## Good to know

- A computer that Xen Orchestra or another source already reports becomes one
  asset with it, not a second one. See [duplicates](duplicates.md).
- When a disk, memory module or network port is replaced, the old one gets an end
  date and the new one a start date, and both show in the history.
- A wifi card often uses a made-up MAC address, for privacy, and gets another one every few
  minutes. InfraLedger records the one it was made with, and shows the one in use beside it,
  without a history. This needs `ip` of iproute2 5.6 or newer on the computer.
- A computer that gives out addresses with dnsmasq, Pi-hole, ISC DHCP or Kea shows them
  on its page, where the user may read the file they are in.
- When the computer does not answer, nothing about it changes.
- A login that was refused is not tried over and over. See
  [locks and alarms](devices.md#locks-and-alarms).
- When another computer answers at the same address, it is recorded as a new one.
  The old one waits on the source's page until someone says whether it is gone.
- When you sign in to a container itself, such as one of Proxmox VE, it is recorded as a virtual
  machine, without the disks and serial numbers of the computer it runs on.
