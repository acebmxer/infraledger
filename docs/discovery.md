# Looking for devices in a network

InfraLedger can list what answers in a network, so that nothing is forgotten. It
does not sign in to anything it finds, and does not add anything by itself.

**Enter only networks that you may do this in.** It is a port scan, and looks like an
attack to a network that watches for one.

## Before the first search

Some firewalls and gateways cut off whatever scans the network. The first search
starts as soon as the source is added, so look at this before.

- **Decoy addresses**, also called honeypots: nobody has a reason to contact them, so
  whoever does is blocked. A search tries every address, and so it always finds them.
- What gets blocked is the whole server that InfraLedger runs on, not InfraLedger
  alone. It may lose its network until someone releases it, also after a restart.
- **UniFi**: this is **Device Guard**, under **Internal Protection**. With the response
  **Quarantine**, add the server under **Device Exclusions** first. A server that is
  already blocked is listed there under **Restricted Devices**, to be released.
- On other makes, look for honeypot, intrusion prevention or port scan detection, and
  make an exception for the server.

Without an exception, leave network discovery out. Everything else works without it.

## Set it up

As an admin: **Sources > Add a source > Network discovery**, with the ranges, such
as `192.0.2.0/24`. All ranges together can have 4096 addresses. No address outside
them is ever tried. IPv6 is not supported: its ranges are far too large to try.

Each address gets two pings and one try at each of these ports: 22, 53, 80, 135,
139, 443, 445, 3389, 5000, 8006, 8080, 8443 and 9100. A device that answers none of
that is not found. The name comes from your DNS server.

## Use what it found

The source's page lists every address that answered:

- **Found, not recorded yet**: add it as a [device](devices.md) to be read, or by hand.
  The name and address are filled in already.
- **Already recorded**: the address belongs to something InfraLedger knows.

An address that stops answering stays on the list for 30 days. Nothing is retired
because of it.
