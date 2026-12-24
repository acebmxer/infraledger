# Network map

**Network map** in the menu shows which device is connected to which, as a drawing and as
a list with the ports. Everyone who can sign in can see it.

In the drawing, choose a device to see its cables, drag to move things, and turn the mouse
wheel to zoom. What you move is not saved. The page of a physical device has a link to its
place on the map.

## Where the lines come from

- **Reported.** Switches and other devices that are [read over SNMP](snmp.md) name their
  neighbours, over LLDP or CDP. A [UniFi console](unifi.md) does that for all its devices.
  When both ends report the same cable, or two sources do, it is one line. Two cables
  between the same devices are two lines.
- **Linked by hand.** A link "connected to" between two devices. Use it for what reports
  nothing, such as a switch without management. It has no port names of its own.
- **Suggested**, drawn dashed. A switch saw the network card of one known device on a port
  that reports no neighbour. There may be another switch in between that InfraLedger does
  not know, so check it. **Yes, link them** in the list makes it a link by hand.

Nothing is suggested where cables already lead from one device to the other, or where
several devices are behind a port and it is not clear which one comes first. The card of a
virtual machine counts as its host.

## When something is missing

- **Turn on LLDP** on the switches, and on servers if you can. Many devices have it off.
- **"Not recorded"** is a neighbour that matches nothing here by its network card or
  serial number. A name alone is not enough. Add it as a source, and it is
  matched as soon as it has been read.
- **"Not on the map"** lists the devices that nothing is known about. Link them by hand.
- After an update from a version without the map, port names appear with the next sync of
  each switch.
- When the device at the other end is off, its cable stays, and the list says that there
  is no signal.
- The map shows how it is now. When a cable came or went is in the history of both
  devices.
