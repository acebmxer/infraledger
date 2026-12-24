# Looking for devices in a network

InfraLedger can list what is in a network and how each device can be read, so that
nothing is forgotten. It does not sign in to anything it finds, and does not add
anything by itself.

**Enter only networks that you may do this in.** Trying every address is a port scan,
and looks like an attack to a network that watches for one. There is also a way of
looking that tries none.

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

Without an exception, choose the way of looking that tries no address.

## Set it up

As an admin: **Sources > Add a source > Network discovery**, with the ranges, such
as `192.0.2.0/24`, and how to look:

- **Try every address, and see how each can be read** finds the most. What it sends is
  listed below.
- **Try every address, and nothing more** pings and tries 13 common ports. A discovery
  that was set up before there was a choice does this, until you change it.
- **Try no address** scans nothing. It uses what the other sources know, and asks the
  server's own networks who wants to be found, as phones and computers do all the time.

All ranges together can have 4096 addresses when each is tried. Nothing outside them is
listed. IPv6 is not supported: its ranges are far too large to try.

## What it sends

No login or password is ever sent, and nothing on a device is changed.

- **To every address**, in both ways that try them: two pings and one try at each of
  the ports 22, 53, 80, 135, 139, 443, 445, 3389, 5000, 8006, 8080, 8443 and 9100.
- **To see how each can be read**, also:
  - one try at the ports 389, 631, 830, 2375, 3493, 5001, 5985, 5986 and 6443;
  - to each address that answered, one question each over mDNS, UPnP, ONVIF, SNMP and
    IPMI: what it is, and whether it knows that protocol;
  - the first web page on the ports 80, 443, 5000, 5001, 6443, 8006 and 8443 that are open, and on
    443 also the pages where Redfish and RESTCONF start.
- **To the server's own networks as a whole**, in the first and the third way: one
  question each over mDNS, UPnP and ONVIF. Routers do not pass these on. The page that a
  UPnP device in the ranges points to is opened.

The names come from your DNS server, or from the devices themselves.

**In Docker**, InfraLedger has a network of its own by default. The questions to a whole
network then reach only that one, so *Try no address* finds only what the other sources
know. Most devices also answer mDNS only in their own network. The questions to single
addresses are not affected.

## What the other sources know

This costs no traffic, and is used in all three ways of looking:

- the addresses that a switch, router or firewall has seen;
- the addresses that a DHCP server gave out: read over the web API of FortiGate,
  OPNsense, pfSense and RouterOS, over the SSH command line of Cisco IOS and RouterOS, and
  over SSH from computers with dnsmasq, Pi-hole, ISC DHCP or Kea;
- the neighbours that a device names, with the address they are managed at;
- the clients of a [UniFi](unifi.md) console.

Only what was read in the last two days counts. Something of which only the network card
is known is listed without an address, because it may be in these ranges.

## Use what it found

The source's page lists everything that was found, with **Can be read by**: every way
that fits what is known about it, such as SSH, SNMP or the web API of its system.

- **Found, not recorded yet**: add it **as a [device](devices.md)**, as a source of its own
  such as **Proxmox VE** or **UniFi**, or **by hand**. The name and address are filled in
  already, and the ways that fit are first in the form, marked **Suggested**.
- **Already recorded**: the address or network card belongs to something InfraLedger
  knows. **Read it too** and **Add a way** are there only where a way fits that is not
  used yet.

A suggestion is a good guess from what a device shows, not a promise. A way that is not
suggested may work too: SNMP, for example, is suggested only where the device answers
SNMPv3.

Something that is no longer found stays on the list for 30 days. Nothing is retired
because of it.

## What it was tried on

A real network with five ranges: it recognised a TrueNAS, a UniFi console, Xen Orchestra, a
domain controller, a printer and a Cisco switch, and suggested ways for each. Recognising other
products by their web pages, cameras over ONVIF and boards over IPMI was checked only against
made-up answers.
