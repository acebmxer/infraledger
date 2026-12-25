# Computers over SSH

InfraLedger signs in to a computer with SSH and reads its hardware, disks, ZFS pools,
network ports, addresses, [networks](devices.md#networks), operating system, installed
packages and [local accounts](#local-accounts). It runs a fixed list of commands that only read, and changes nothing.

Tested with Debian 13, Fedora 45, Alpine 3.25 and TrueNAS 27.0.1. Made for XCP-ng hosts,
Synology and FreeBSD too, but not yet tried on real ones. Reading ZFS pools over SSH is
not yet tried on a real computer either.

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

## 3. Allow two programs, for serial numbers and the health of disks

This step can be left out. Everything else is read without it, but the serial
number of the computer, its memory modules and the health of its disks are for
root alone. A rule for `sudo` allows exactly the two commands that read them.

A self-built computer often has no serial number of its own. It then gets the model and
serial number of its mainboard.

Install both programs, for example with `apt install sudo dmidecode smartmontools`.
Then run `visudo -f /etc/sudoers.d/infraledger` as root and paste this:

```
Cmnd_Alias INFRALEDGER = /usr/sbin/dmidecode "", \
  /usr/sbin/smartctl --json\=c -n standby -i -H -A /dev/sd[a-z], \
  /usr/sbin/smartctl --json\=c -n standby -i -H -A /dev/sd[a-z][a-z], \
  /usr/sbin/smartctl --json\=c -n standby -i -H -A /dev/nvme[0-9], \
  /usr/sbin/smartctl --json\=c -n standby -i -H -A /dev/nvme[0-9][0-9]
infraledger ALL=(root) NOPASSWD: INFRALEDGER
```

Keep it word for word. The `""` matters: with options, `dmidecode` can write files.
A `*` in the names of the disks would let other options through as well.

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

## Local accounts

The page of a computer lists the user accounts that it keeps itself, each with its rights,
number, shell and groups. The history tells when one was added or removed, and when its
rights, groups or shell changed. The accounts that are there at the first read are not
written to the history.

- **Administrator** is root, any other account with number 0, and whoever is in the group
  `wheel`, `sudo`, `admin` or `administrators`. **System** accounts belong to the system
  and its services. The others are **Normal**.
- Rights that a rule for `sudo` gives to one account by name are not seen: only root may
  read those rules. The same goes for whether an account is locked, and passwords are
  never read.
- Accounts of a domain or another directory are not in this list. For Active Directory,
  see [its guide](active-directory.md).
- Only editors and admins see the accounts, also in the history and in exports.

## Good to know

- A computer that Xen Orchestra or another source already reports becomes one
  asset with it, not a second one. See [duplicates](duplicates.md).
- When a disk, memory module or network port is replaced, the old one gets an end
  date and the new one a start date, and both show in the history.
- A wifi card often uses a made-up MAC address, for privacy, and gets another one every few
  minutes. InfraLedger records the one it was made with, and shows the one in use beside it,
  without a history. This needs `ip` of iproute2 5.6 or newer on the computer.
- Updated packages are shown as they are now. They are not written to the history,
  because there would be hundreds of lines a week.
- A computer that gives out addresses with dnsmasq, Pi-hole, ISC DHCP or Kea shows them
  on its page, where the user may read the file they are in.
- When the computer does not answer, nothing about it changes.
- A login that was refused is not tried over and over. See
  [locks and alarms](devices.md#locks-and-alarms).
- When another computer answers at the same address, it is recorded as a new one.
  The old one waits on the source's page until someone says whether it is gone.
- A container is recorded as a virtual machine, without the disks and serial
  numbers of the computer it runs on.
