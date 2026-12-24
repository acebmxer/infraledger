# Rack view

**Rack view** in the menu shows every rack in service from the front, side by side. The
page of a rack shows it too.

## Fill a rack

As an editor:

1. **Rack view > Add a rack**, with a name and its height in units. Without a height it is
   drawn with 42 units. The most is 100.
2. Point at a free unit in the drawing and choose **Put a device here**, or use the button
   above it.
3. Choose the device, its lowest unit and how many units it takes. Unit 1 is at the
   bottom.

The page of a physical device has a line **Rack**, to put it in a rack, move it or take it
out.

## Good to know

- Places are only set by hand. No device reports where it is, and a sync never changes a
  place.
- One unit holds one device. Two small devices beside each other on a shelf cannot both be
  drawn in the same unit, and there is no view of the back.
- A device that is retired leaves its place, also when a sync retires it. The history says
  where it was. Putting it back in service does not put it back in the rack.
- A rack that is retired keeps its contents, but is not in the rack view any more.
- Moving a device is in the history of the device and of the rack.
- When two records turn out to be [the same device](duplicates.md), the one that stays
  keeps its place, or takes over that of the other if it had none.
- An older link "part of" to a rack does not say which unit, so it places nothing.
