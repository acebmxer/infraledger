# UniFi

InfraLedger reads everything that one UniFi console manages with a single API key:
gateways, switches, access points and other UniFi devices, the networks, the Wi-Fi
networks and the clients that are connected. It only reads.

It needs a console or a server of your own with UniFi Network 9 or newer. Tested
with UniFi Network 11.2.

## 1. Make a key that can only read

A key may do whatever the admin who made it may do, so make it as an admin that may only
view:

1. Open the console's own page on your network, such as `https://192.0.2.1`, and go to
   its **Admins & Users**. Add an admin, for example `infraledger`, for local access
   only, with **View Only** for Network.
2. Sign in as that admin. In **Network**, open **Integrations**; in some versions it is
   under **Settings > Control Plane**. Create an API key and copy it: it is shown only
   once.

If your version does not let that admin make a key, a key of another admin works as well,
but it can do more than read. InfraLedger never uses it for anything else. A key made on
unifi.ui.com is for another service and does not work here.

## 2. Add it to InfraLedger

The page **Edit** of a UniFi device that is a source already has a button for it, **Add the
UniFi console**. Or, as an admin:

1. **Stored logins > Add a login**, kind **API token or key**, and paste the key.
2. **Sources > Add a source > UniFi**, with the address of the console and that login. A
   server of your own usually needs `:8443` at the end.
3. The next page tries the connection. Most consoles use a certificate that they made
   themselves: compare its fingerprint with the one your browser shows for the console,
   then trust it. The key is not sent before that.
4. Choose **Sync now**, or wait: the first sync starts by itself.

## What it shows

- **Devices**, each an asset of its own: model, serial number, firmware, addresses, ports
  with their speed and PoE, radios, temperatures, and what they are connected to. The
  [network map](network-map.md) draws the cables.
- **Networks**, with their VLAN, range and gateway. The Networks page has a section of its
  own for each source, so they are apart from those that Xen Orchestra reports.
- **Wi-Fi networks**, on the source's page: security, bands and the network they lead to.
  Their passwords are not read from the answers or stored.
- **Connected clients**, on the source's page and in a [network discovery](discovery.md):
  name, address, network card, and the port or access point. They do not become assets by themselves, because phones and guests come
  and go. Each has buttons to record it. One that is recorded already, by its network
  card, is listed apart. A client that has left stays in the list for a while, greyed out.
  The [network map](network-map.md#clients) shows them too, with **Clients** on.

Connections by VPN are left out: they have no network card to know them by.

## Two APIs

UniFi has an official API, and an older one that the console's own pages use. The same key
opens both. The older one adds the serial numbers, the neighbours, and the port that a
client is on. If the console does not offer it, or not for this key, everything else is
still read, and the source's page says what is missing.

## Together with SNMP or SSH

A UniFi device that is also a [source of its own](devices.md) stays one asset, recognised by
its serial number or network card. What it tells itself goes first, and the console fills
the gaps. Reading a device over SNMP adds what the console does not have, such as its power
supplies and every address that it has seen.

## Locks and alarms

- The console is only asked questions at its own web address, one after the other. Nothing
  is searched, so it is not what [Device Guard](discovery.md) looks for.
- When the console asks for patience, InfraLedger waits.
- A key that was refused is tried again a day later, and after a second refusal not any
  more, until someone changes it, or syncs or tests by hand.

## When something disappears

- **Devices and networks** that are no longer listed are shown as missing, and
  [retired after 15 days](devices.md#when-something-disappears). The source has a setting for
  another number of days. A device that was forgotten and adopted again is still the same one.
- **Never** when the console does not answer, or only in part.
