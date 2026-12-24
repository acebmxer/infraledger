# Devices

A server, NAS, switch, access point, printer or other device is added once, with every
way in which it can be read. InfraLedger reads all of them and makes one record of what
they tell. It only reads.

The ways so far:

- **[SSH](ssh.md)**, for computers, servers and NAS units.
- **[SNMP](snmp.md)**, for switches, access points, printers, power units and most other
  network devices, and for many servers and NAS units too.

## Add a device

As an admin:

1. **Stored logins > Add a login**: one for each way that the device offers. The guide of
   each way says how to make a login that may only read.
2. **Sources > Add a source > Device**, with the address. Under **Ways to read it**,
   choose the stored login for each way. The others stay on **Not used**. Fill in a port
   only when the device uses an unusual one.
3. The next page tries every way at once. For SSH, compare the host key and trust it.
4. The list **Together** shows for every detail which way it comes from. For what is
   missing, it says what would give it: another way, more rights, or typing it in.

A way can be added later, or taken away: open the source and choose **Edit**.

## How it becomes one record

- Each detail comes from the best way that has it: SSH goes before SNMP. What the first
  lacks, such as a serial number that only root may read, comes from the next.
- When a way does not answer, what it told before stays, and the others are still read.
  The source then says what went wrong.
- When a way is taken away, what it told stays too.
- When two ways turn out to reach different devices, such as behind one shared address,
  they are not mixed. Only the first is used, and the source says so.
- Two sources for the same device, one for each way, work as well: they
  [become one asset](duplicates.md). One source with both ways is less to look after.

## Locks and alarms

Devices and firewalls may lock out whoever signs in wrongly too often, or connects too
much. InfraLedger keeps away from that:

- Only the logins chosen for a device are used, and only in the ways they were chosen
  for. Nothing is guessed or tried out.
- The ways of a device are read one after the other. Each takes one connection and one
  sign-in for the whole reading.
- A login that was refused is tried again a day later, and after a second refusal not
  any more. Changing the stored login starts it again. **Sync now** and **Test
  connection** try it once each time you press them.
- SNMP cannot always tell: many devices stay silent when the login is wrong, just as when
  they are off. Those are asked again after an hour.

A device or firewall with a very strict limit can still object. Then make an exception
there for the server that InfraLedger runs on, or choose a longer time between readings.
Looking for devices in a network is something else: see
[network discovery](discovery.md).
