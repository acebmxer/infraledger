# Rack view

**Rack view** in the menu shows every rack in service, with its front and back beside each
other. The buttons at the top show only the front, only the back, or both. The page of a rack
shows both too.

## Fill a rack

As an editor:

1. **Rack view > Add a rack**, with a name and its height in units. Without a height it is
   drawn with 42 units. The most is 100.
2. Point at a free unit in the drawing and choose **Put a device here**, or use the button
   above it.
3. Choose the device, its lowest unit and how many units it takes. Unit 1 is at the
   bottom.
4. Choose the side of the rack. A device is only drawn on the side that it is on, and something
   else can be on the other side of the same unit. **Front and back** draws it on both.

The page of a physical device has a line **Rack**, to put it in a rack, move it or take it
out.

## Panels

Patch panels, blank panels and passthrough panels take units too. Point at a free unit and
choose **Panel**, or use **Add a panel** above the drawing. A patch panel also needs its number
of ports. A panel is on the front or the back, and leaves the other side free.

Choose a panel in the drawing to change it, move it or take it out.

A panel is part of its rack: it has no page of its own, is not in the lists or the search, and
cannot be linked to a device. Its changes are in the history of the rack.

## Good to know

- Places are only set by hand. No device reports where it is, and a sync never changes a
  place.
- One side of a unit holds one device or panel. Two small devices beside each other on a
  shelf cannot both be drawn in the same unit.
- A device that was placed before there was a view of the back is on the front.
- A device that is retired leaves its place, also when a sync retires it. The history says
  where it was. Putting it back in service does not put it back in the rack.
- A rack that is retired keeps its contents, but is not in the rack view any more.
- Moving a device is in the history of the device and of the rack.
- When two records turn out to be [the same device](duplicates.md), the one that stays
  keeps its place, or takes over that of the other if it had none.
- When two records of a rack are joined, a panel that has no room in the one that stays is not
  drawn. It is there again when they are taken apart.
- An older link "part of" to a rack does not say which unit, so it places nothing.
