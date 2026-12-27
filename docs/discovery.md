# Looking for devices in a network

InfraLedger can list what is in a network and how each device can be read, so that
nothing is forgotten. It signs in to what it finds only with the stored logins that an
admin [chose for that](#stored-logins), and does not add anything by itself.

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

All ranges together can have 4096 addresses when each is tried, and only addresses in them are.
IPv6 ranges cannot be entered, because they are far too large to try. The
[IPv6 addresses that other sources know](#what-the-other-sources-know) are listed.

## Stored logins

Under **Stored logins to try**, tick SNMP logins and SSH keys to have a search try them on what
it finds. What accepts one is listed as [ready to add](#ready-to-add). None is ticked at first,
and passwords can never be chosen: a device that only poses as one of yours would get them.

**Every device that is found gets what you tick**, also one that someone put there to collect
logins. What that one learns:

- **An SNMPv2c community**: all of it. It is a password that is sent unencrypted, to every address
  that is tried. Choose one only if it is good for nothing but reading.
- **An SNMPv3 user**: the user name, and something from which a short password could be guessed. It
  is sent only to what answers SNMPv3. Use long passwords.
- **An SSH key**: the user name and the public key. The private key is never sent. The host key of
  an unknown computer cannot be checked before, so you compare it when you add the device.

How often each is tried:

- Only on an address that answers in that search, and never on IPv6.
- One after the other: SNMPv3 users first, then communities. Once one is accepted, the others are
  not tried any more. That one is tried at every search, until you add the device.
- **What a device refuses is not tried there again** until you change that login or press
  **Sync now**. No answer counts as a refusal too, because most devices say nothing to a wrong SNMP
  login. A device is known by its network card where that was seen, and by its address otherwise.
- With a few seconds between two SSH keys, and 4 keys at most, because many computers lock out who
  fails five times. A computer that shows the same host key at several addresses gets a wrong key
  only once.
- Not over SSH or SNMP where a [device](devices.md) source reads it that way already.
- For 5 minutes in all. What is left follows at the next search, and the list of syncs says so.

An SSH key is tried where an SSH server answers, other than that of Windows. On a computer it then
only asks for the name of its system. A device that writes failed logins to a log, or raises an
alarm for them, does so for these too.

**Test connection** does not try them.

## What it sends

Without stored logins to try, no login is ever sent. Nothing on a device is changed.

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
network then reach only that one, so **Try no address** finds only what the other sources
know. Most devices also answer mDNS only in their own network. The questions to single
addresses are not affected.

## What the other sources know

This costs no traffic, and is used in all three ways of looking. With stored logins to try, **Try
no address** also pings the addresses in the ranges that are known this way, and tries port 22
there, to not take one that is switched off for one that refuses.

- the addresses that a switch, router or firewall has seen;
- the addresses that a DHCP server gave out: read over the web API of FortiGate,
  OPNsense, pfSense and RouterOS, over the SSH command line of Cisco IOS and RouterOS, and
  over SSH from computers with dnsmasq, Pi-hole, ISC DHCP or Kea;
- the neighbours that a device names, with the address they are managed at;
- the clients of a [UniFi](unifi.md) console.

Only what was read in the last two days counts. Something of which only the network card
is known is listed without an address, because it may be in these ranges.

**IPv6 addresses** are listed below the IPv4 address of the same network card, four at most.
Something that is only known by IPv6 is listed with that, because it may be in these networks. They
come from switches and routers that tell them over SNMP, and from the neighbours that a device
names. Many devices tell only IPv4 addresses.

## Ready to add

What accepted a stored login is at the top of the source's page, for admins, with the login and
what it accepts it for.

- **Add** makes it a [device](devices.md) source with that login, and reads it at once. A device
  that accepts one over SNMP and one over SSH gets both.
- **Over SSH**, the fingerprint of its host key is beside it. Compare that with the device's own
  first: adding it trusts that host key, and it is not added if it shows another one than you saw.
- Something that is read at the same address already gets the login as another way. Where it is
  read at another of its addresses, **Add a way** opens its form.

Your password is not asked for again, because the device had that login already. A login that is
changed after the search has to be tried in a new one first.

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

A real network with five ranges, without stored logins: it recognised a TrueNAS, a UniFi console, Xen Orchestra, a
domain controller, a printer and a Cisco switch, and suggested ways for each. Recognising other
products by their web pages, cameras over ONVIF and boards over IPMI was checked only against
made-up answers.

Stored logins were tried on a closed network of containers, with the SSH server of OpenSSH and the
SNMP service of Net-SNMP. IPv6 addresses were checked only against made-up answers.
