# Servers over their management board: Redfish and IPMI

Most servers have a small computer of their own on the mainboard that looks after them: Dell
calls it iDRAC, HPE iLO, Lenovo XClarity Controller, and others BMC. It knows the parts of the
server, also while the server is off. InfraLedger can ask it in two ways, and changes nothing:

- **Redfish**, over HTTPS. Servers from about 2016 on have it, and some older ones after an
  update. Use this one where you can.
- **IPMI**, for boards without Redfish. It tells much less, and its sign-in is weaker: read
  [the note below](#ipmi-is-the-weaker-one) first.

**Neither has been tried on a real server yet.** Redfish was tried with published recordings
of servers from HPE and Lenovo, both with the open system OpenBMC in an emulator, and IPMI
with a simulator too. What is particular to Dell was made from descriptions only.

These are two of the ways to read a [device](devices.md). Together with [SSH](ssh.md) to the
server's own system they give the most: the system knows its version, packages and disks, and
the board knows the memory modules, power supplies and what is behind a RAID controller.

## 1. Make a user on the board that may only read

Do not use the account that came with the server. Make a user named, for example,
`infraledger`, with a long password that is used nowhere else. The names can differ between
versions, so check them in the maker's own guide.

- **Dell iDRAC**: the role **Read Only**, which has only the right **Login**. For IPMI, also
  the LAN privilege **User**, and **IPMI over LAN** turned on.
- **HPE iLO**: a user with only the right **Login**. For IPMI, turn on **IPMI/DCMI over LAN**.
- **Lenovo XClarity Controller**: the role **ReadOnly**.
- **Supermicro**: the role **User**. Some of its boards tell everything over Redfish only with
  a licence.
- **OpenBMC**: the role **ReadOnly**, or `priv-user`. For IPMI, the user has to be in the
  group for IPMI too.
- **Others**: the least rights that let it sign in. Redfish calls the role `ReadOnly`, IPMI
  calls the level **User**.

For IPMI, the username may have at most 16 characters and the password at most 20.

## 2. Add it to InfraLedger

As an admin:

1. **Stored logins > Add a login**, of the kind **Username and password**.
2. **Sources > Add a source > Device**, with the address of the server. For a server that is a
   source already, choose **Edit** on its page.
3. Under **Redfish** or **IPMI**, choose that login. The board mostly has an address of its
   own: enter it under **Address of the management board**. To read only the board, use its
   address for the device and leave that field empty.
4. The next page tries it. For Redfish, it first shows the certificate, which most boards made
   themselves: compare its fingerprint with the one your browser shows on the board's web page,
   then trust it. The login is not sent before that.
5. The page then says how much of each kind the board told.

The usual ports are TCP 443 for Redfish and UDP 623 for IPMI. InfraLedger has to be able to
reach them, also when the boards are in a network of their own.

## What it shows

Over **Redfish**, as far as the board tells it:

- **The server**: maker, model, serial number, asset tag, version of its BIOS and the memory
  in it. For a Dell, the serial number is the service tag. Its name, system and addresses only
  when the system has told them to the board.
- **Parts**: processors, memory modules, disks, also those behind a RAID controller, network
  ports, network and other cards, GPUs, power supplies, the mainboard and the management board.
- **Links** to the switches that its network cards or an iDRAC hear, also on the
  [network map](network-map.md).
- **Tables**: health of the disks, RAID volumes, temperatures, fans, versions of the firmware.
  These show the last reading and have no history.

Over **IPMI**: maker, model, serial number and asset tag, the mainboard, power supplies and
some cards, temperatures, fans and the power it uses. No processors, memory, disks or network
ports.

In both ways the page also has the address and MAC address of the board itself. A cable from
the board to a switch is shown as a cable of the server.

## Good to know

- While a server is off, some boards forget a part of what is in it. What was recorded before
  stays then.
- When one board has several servers, such as in a chassis with more nodes, the first is
  recorded and the others are only listed on its page.
- Redfish signs in once for a reading and out at the end. Only a board without sessions gets
  the login with each question. A big server takes some hundred questions, which can take a few
  minutes on a slow board, so once a day is often enough.
- What the login may not read is skipped, and the source says what that was. What was
  recorded of it before stays.
- A login that was refused is not tried over and over: see
  [locks and alarms](devices.md#locks-and-alarms).
- Very old boards may only offer HTTPS that is not safe any more. Those cannot be read over
  Redfish.

### IPMI is the weaker one

By its design, a board with IPMI gives anyone who can reach it and knows a username something
to guess the password from, at any speed. No setting prevents that. So:

- Turn on IPMI over LAN only where you need it, and only in a network that others cannot reach.
- Use a random password of the full 20 characters that is used nowhere else, not even for the
  web page of the same board.

InfraLedger only opens sessions that are signed and encrypted (cipher suite 17 or 3), and asks
for no more than the rights of an ordinary user. A wrong password is noticed before the board
counts a failed sign-in.
