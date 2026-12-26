# Network map

**Network map** in the menu shows which device is connected to which, as a drawing and as
a list with the ports. Everyone who can sign in can see it.

In the drawing, choose a device to see its cables, drag to move things, and turn the mouse
wheel to zoom. The page of a physical device has a link to its place on the map.

In the list, the ports of each switch and router are together, in the order of their numbers.
A cable between two switches is there once.

## Three ways to arrange it

The buttons above the drawing switch between them. Your choice is remembered.

- **By cables.** Devices that are connected are near each other.
- **Tree.** The router is at the top, and everything else hangs from the device that it is
  connected to. Without a router it starts at a firewall, or else a switch. Devices beside
  each other are in the order of their [rack](racks.md).
- **Tree by rack.** The same, but devices in a rack are below each other in the order of its
  units, the highest at the top. Each hangs from one above it that it has a cable to. A device
  that is in no rack hangs from the nearest one that is.

In a tree, the names of both ports are above the lower device: first the port of the upper
device, then its own. The round button under a device folds away what hangs from it. That is
not remembered. Networks that no cable connects are separate trees.

## Move devices

A device that you drag stays where you put it, also when you open the map again or on another
computer. Every arrangement remembers its own places. They are yours: nobody else's map
changes, and a viewer can move things too.

- By cables, the first move keeps the whole drawing as it is. A device that is found later is
  put near what it is connected to.
- In the trees, only what you moved is kept. The rest follows when a cable or a rack changes.
- **Arrange again** forgets the moves of the arrangement that you are looking at.
- A neighbour that is "Not recorded" gets a new place once it is recorded.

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

Where cables already lead from one device to the other, by way of a third, another one is
suggested only when the switch has the device alone on a port, and has the way that is known on
another port. So a server with a cable to each of two switches gets both. Nothing is suggested
when that is not clear, or where several devices are behind a port and it is not clear which one
comes first. The card of a virtual machine counts as its host.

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
