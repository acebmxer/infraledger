# Unraid over its own API

An Unraid server can be read with an API key: the system, its hardware and network ports, and its
[containers](containers.md). InfraLedger only reads.

**This has not been tried on a real Unraid yet.** It was made from the description of version 4 of the
API. When something is missing or wrong on yours, [send a sample](devices.md#send-a-sample).

It needs **Unraid 7.2 or newer**, or an older one with the plugin Unraid Connect. This is one of the
ways to read a [device](devices.md). [SSH](ssh.md) and [SNMP](snmp.md) can be combined with it. The
array and its disks are not read over this API yet.

## 1. Make a key that can only read

In Unraid:

1. **Settings > Management Access > API Keys > Create**: a key, for example `infraledger`, with the
   role **Viewer** and no other permissions. Copy it.
2. On **Settings > Management Access**, set **Use SSL/TLS** to **Yes** or **Strict**. InfraLedger does
   not send the key unencrypted.

## 2. Add it to InfraLedger

As an admin:

1. **Stored logins > Add a login**, kind **API token or key**, and paste the key.
2. **Sources > Add a source > Device**, with the address, and that login under **Unraid API**. Fill in
   the port only when its web page over HTTPS uses another than 443.
3. The next page tries it. Compare the fingerprint of the certificate with the one your browser shows,
   then trust it. The key is not sent before that.

## What it shows

- Name, maker, model, serial number, version of Unraid, processor, memory, network ports and addresses.
- **Containers**, each with a page and a history of its own.
