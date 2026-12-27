# Synology over its own API

A Synology NAS can be read with a user name and password over the API that its own web pages
use: the system, its disks and volumes, its network ports, shared folders, packages and
virtual machines. InfraLedger only reads.

**This has not been tried on a real Synology yet.** It was made from recordings of the answers
of DSM 5, 6 and 7 that others published. When something is missing or wrong on yours,
[send a sample](devices.md#send-a-sample).

This is one of the ways to read a [device](devices.md). [SSH](ssh.md) and [SNMP](snmp.md)
work on a Synology too, and all three can be combined.

## 1. Make a user for it

DSM has no user that may read everything and change nothing. Users of this API report that
most of it answers only to the group **administrators**, so there are two choices:

- **A user in administrators** is told everything. Such a user can also change everything,
  so use this only with a long password that is used nowhere else.
- **An ordinary user** can change little, but is told little too. The connection test says
  what is missing. SNMP needs no such user, and gives the model, serial number, version and ports.

In DSM:

1. **Control Panel > User & Group > Create**: a user, for example `infraledger`.
2. Under the groups, tick **administrators** for the first choice.
3. Give it **No access** to all shared folders. InfraLedger reads their names, not what is
   in them.
4. Under the applications, allow **DSM** and deny the others.

Two-step sign-in cannot be used for this user, because nobody is there to type the code. If
DSM asks all administrators for one, use an ordinary user, or SNMP.

## 2. Add it to InfraLedger

As an admin:

1. **Stored logins > Add a login**, kind **Username and password**.
2. **Sources > Add a source > Device**, with the address, and that login under **Synology
   API**. For a Synology that is a source already, choose **Edit** on its page and add the
   login there. Fill in the port only when DSM uses another than 5001 for HTTPS.
3. The next page tries it. A Synology usually has a certificate that it made itself: compare
   its fingerprint with the one your browser shows, then trust it. The password is not sent
   before that, and never without HTTPS.

## What it shows

- **Parts**: the processor, the disks with their serial numbers, and the network ports. A
  disk that is replaced shows in the history.
- **Volumes**, each under **Storage** with its capacity, state, layout and disks, and with a
  link to the NAS that it is on. A storage pool without a volume is listed too.
- **Networks** it is in, with the subnet of each. See [devices](devices.md#networks).
- **Tables** on the device's page: how the disks are and how warm, shared folders,
  virtual machines, USB devices, temperatures and packages. These show the last
  reading and have no history, apart from packages that were installed, updated or removed.
  The history also tells when the NAS was restarted.

DSM that runs as a virtual machine is recorded as one.

Containers are not read over this API, because Synology does not describe that part of it. They can be
read over [SSH](ssh.md#containers).

## Good to know

- Each reading takes one connection and one sign-in, which is ended afterwards.
- DSM blocks an address after too many wrong sign-ins. A login that was refused is not tried
  over and over: see [locks and alarms](devices.md#locks-and-alarms).
- It does not ask whether there is an update, because the NAS would then ask Synology.
