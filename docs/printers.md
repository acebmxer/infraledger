# Printers over IPP

IPP is a protocol that computers print with, and most network printers have it. InfraLedger uses
it to ask what the printer is. It prints nothing, and needs no login.

Tested with the pretend printer that comes with CUPS. Not yet tried on a real one.

This is one of the ways to read a [device](devices.md). [SNMP](snmp.md) tells the network
card too, and works on most printers as well. Use both for the most.

## Add a printer

As an admin:

1. **Sources > Add a source > Device**, with the address of the printer. If it is a source
   already, choose **Edit** on its page.
2. Under **IPP**, choose **Without a login**. Fill in a port only when the printer uses another
   than 631.
3. The next page tries it.

If the printer does not answer, look in its web page for **IPP** or **AirPrint** among the
network settings, and turn it on. If it only answers to people who sign in, allow IPP without a
login, or read it over SNMP instead.

## What it shows

- Name, maker, model, serial number and firmware, as far as the printer tells them.
- As of the last reading: its state and what needs attention, how much is left of each ink, toner
  or other supply, the number of pages it printed, the paper in it, and the location that is set
  there.

## Good to know

Many printers offer IPP over HTTPS only, with a certificate that they made themselves. Because
nothing secret is sent, InfraLedger does not check that certificate.
