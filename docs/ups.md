# UPS units

InfraLedger reads UPS units from **Network UPS Tools** (NUT), the program that Linux, FreeBSD and
most NAS systems use for a UPS on a USB port. One server can look after several of them. It only
reads, and needs no login.

Tested with NUT 2.8.1 and its pretend UPS units. Not yet tried with a real one.

A UPS with a network card of its own is read over [SNMP](snmp.md) instead, as a device.

## 1. Let NUT answer over the network

- **On Linux or FreeBSD**: in `nut.conf`, set `MODE=netserver`. In `upsd.conf`, add a line with
  the computer's own address, such as `LISTEN 192.0.2.5 3493`, and leave the one for
  `127.0.0.1` in place. Both files are usually in `/etc/nut`. Then restart the service, which is
  `nut-server` on Debian and Ubuntu.
- **On a NAS**: look for the setting that shares the UPS with other computers, often called a
  network UPS server. Some of these ask for the address of each computer that may read it: enter
  that of the server that InfraLedger runs on.

NUT tells the state of the UPS to anyone who can reach port 3493. Let the firewall allow only
the computers that need it.

## 2. Add it to InfraLedger

As an admin:

1. **Sources > Add a source > UPS units (NUT)**, with the address of that computer. Add the port
   behind it only if it is not 3493.
2. The next page tries it, and lists the UPS units.
3. Choose **Sync now**, or wait: the first sync starts by itself.

## What it shows

Each UPS becomes a device with its maker, model, serial number and firmware, as far as it tells
them. The battery is a part of it, with its type and the date it was put in, when the UPS
knows that. As of the last reading, its page also shows the state, charge, time left on battery,
load, voltages and the last self-test.

InfraLedger documents and does not watch: it gives no alarm when the power fails.

## When something disappears

A UPS that NUT no longer lists is shown as missing, and
[retired after 15 days](devices.md#when-something-disappears). The source has a setting for another
number of days.
One that is only unplugged from the computer stays as it was.
