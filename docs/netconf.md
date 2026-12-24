# Network equipment over NETCONF and RESTCONF

NETCONF and RESTCONF are two standard ways to ask switches and routers for their data:
NETCONF over SSH, RESTCONF over HTTPS. Both give the same data models. InfraLedger only
asks; it changes nothing.

It knows these models, and uses the first that a device fills in:

1. the ones of Cisco IOS XE;
2. OpenConfig, which Arista, Cisco, Nokia and other makers have;
3. the ones of the IETF.

Juniper Junos and HP and H3C switches with Comware have models of their own. Over NETCONF
they take the commands of their command line too, so InfraLedger gives them the same ones as
over [SSH](cli.md).

**Neither has been tried on a real device yet.** They were made from the published models.
If something is missing or wrong on yours, [send a sample](devices.md#send-a-sample).

These are two of the ways to read a [device](devices.md), and one of them is enough. A
[web API](api.md), [SNMP](snmp.md) or the [SSH command line](cli.md) often needs less to be
set up.

## 1. Turn it on, and make a user that may only read

Do not use your own account. Make a user named, for example, `infraledger`, with a long
password that is used nowhere else.

- **Cisco IOS XE**: `netconf-yang` for NETCONF; `restconf` and `ip http secure-server` for
  RESTCONF. Without more settings it lets in only users of privilege level 15, who may change
  everything. Rules for others are possible (in Cisco's guide: NACM). If you do not want to
  make them, use [SNMP](snmp.md) or the [SSH command line](cli.md) instead.
- **Arista EOS**: `management api netconf` with `transport ssh default`, or
  `management api restconf` with `transport https default` and an SSL profile. A user with the
  role `network-operator`. RESTCONF is usually on port 6020: fill that in as the port.
- **Juniper Junos**: `set system services netconf ssh`. A user with the class `read-only`.
- **Comware**: `netconf ssh server enable`. A user for SSH with the role `network-operator`.
- **Others**: see the maker's guide, and give the user the least rights that still show
  everything.

## 2. Add it to InfraLedger

As an admin:

1. **Stored logins > Add a login**, kind **Username and password**, or **SSH key** for
   NETCONF where the device takes one.
2. **Sources > Add a source > Device**, with the address, and that login under **NETCONF**
   or **RESTCONF**. For a device that is a source already, choose **Edit** on its page and
   add the login there. The usual ports are 830 for NETCONF and 443 for RESTCONF.
3. The next page shows the device's host key, or its certificate for RESTCONF. Compare its
   fingerprint with the one that the device itself gives, then trust it. The login is not
   sent before that.
4. The page then says how many data models were used, and how much of each kind the device
   told.

## What it shows

The same as over the [SSH command line](cli.md#what-it-shows), as far as the device has the
models for it.

## Good to know

- NETCONF takes one connection and one sign-in for a reading. RESTCONF has no sign-in of its
  own: the login goes along with each question. When the first is refused, no other question
  follows. See [locks and alarms](devices.md#locks-and-alarms).
- What the login may not read is skipped, and the source says what that was. What was
  recorded of it before stays.
- When a device has none of the known models, the page says so. Use another way then.
