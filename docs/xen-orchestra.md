# Xen Orchestra

InfraLedger reads pools, hosts, virtual machines with their snapshots, storage,
networks, templates and backup jobs from Xen Orchestra (XO). It only reads: the one thing it sends is which
changes it wants to be told about, and that alters nothing in XO.

Tested with an XO built from source, REST API version 0.45.1. The page
`https://<your XO>/rest/v0/docs` shows the version of yours.

## 1. Make an account that can only read

Do not use an admin account. XO comes with a role named **Read only**, which has
to be copied before it can be given to someone.

1. In XO, open **Settings > Users** and add a user, for example `infraledger`,
   with the permission **User**, not **Admin**.
2. Open `https://<your XO>/rest/v0/docs` while signed in as an admin. Each
   request on that page has a **Try it out** button.
3. `GET /acl-roles` with `fields` set to `id,name`: note the ID of **Read only**.
4. `POST /acl-roles/{id}/actions/copy` with that ID. The answer holds the ID of
   the copy.
5. `GET /users` with `fields` set to `id,name`: note the ID of the new user.
6. `PUT /acl-roles/{id}/users/{userId}` with the ID of the copy and of the user.

**The new user sees nothing on XO's older (v5) pages. That is normal**, and no
reason to make it an admin. Those pages use an older permission system, under
**Settings > ACLs**, and ignore this role. The role counts for the REST API, which
is all InfraLedger uses, so permissions under **ACLs** are not needed either.

If the user already is an admin, set it back to **User** first, then give it the
role. Its token stays the same. **Test connection** on the source's page then shows
whether everything can still be read.

## 2. Make a token

On any computer with curl. It asks for the new user's password:

```bash
curl -k -L -X POST -u infraledger -H 'Content-Type: application/json' \
  -d '{"description": "InfraLedger", "expiresIn": "180 days"}' \
  https://xo.example.com/rest/v0/users/me/authentication_tokens
```

The `id` in the answer is the token. `-k` skips the check of XO's certificate;
leave it out if your XO has one that your computer trusts.

A token always expires. XO allows half a year at most, unless `maxTokenValidity`
in its configuration says otherwise. InfraLedger warns from two weeks before.
Then make a new one and type it into the same stored login.

## 3. Add it to InfraLedger

As an admin:

1. **Stored logins > Add a login**, kind **API token or key**, and paste the token.
2. **Sources > Add a source > Xen Orchestra**, with XO's address and that login.
3. The next page tries the connection. If XO uses a certificate it made itself,
   its fingerprint is shown. Compare it with the one your browser shows for XO,
   then trust it. From then on only that certificate is accepted, and when it is
   renewed you are asked again.
4. When everything can be read, choose **Sync now**, or wait: the first sync
   starts by itself.

## How it stays up to date

- XO tells InfraLedger when something changes. It then reads everything again,
  usually within a minute.
- It also reads everything at the interval you choose, and after a restart, so
  nothing is missed while it was off or the connection was down.

## In the history

Next to changes of names, memory, disks and the like, the history tells:

- when a **virtual machine or host was switched on or off**, or a virtual machine
  was paused or suspended;
- when a **snapshot** was made or removed by hand. They are listed on the page of
  their virtual machine;
- when a **template** or **backup job** was added, changed or deleted. Both are
  listed on the source's page, and their changes are under **Changes** with the
  name of the source.

What was there at the first reading is not written to the history. Neither is
what a backup job makes, also when someone started that job by hand: a virtual
machine only shows how many of those snapshots it has.

- A time in the history is that of the reading, usually within a minute of the
  change. A quick restart between two readings is not seen.
- Of the settings of a backup job that can hold an address or a login, such as
  where its reports are sent, only the fact that they changed is written.

## When something disappears

A **template or backup job** leaves the list, and the history says that it was
deleted: at once when XO reports it, or else when two readings in a row do not
list it. Many at once wait for as many days as the assets below. A **snapshot**
leaves its virtual machine at the next reading.

An asset is never deleted. It is marked as retired, with a date:

- **At once** when XO reports the deletion. It does that only while InfraLedger
  is listening.
- **After 15 days** when something is only missing from what XO lists, such as
  what was deleted while InfraLedger was off. Another number of days can be set
  on the source, and counts for hosts, virtual machines, storage and networks.
  Until then it stays in service, shown as missing with the date since when. The
  source's page says on which day it will be retired, and an editor can do it
  there before. A virtual machine that is switched off is still listed, so it is
  not missing.
- **Many at once** (more than three, and more than a fifth of everything) wait
  for someone to confirm it, because that looks more like lost permissions.
- **Never** when XO cannot be reached, refuses, or answers only in part. What
  belongs to a pool that XO is not connected to stays as it is.

If it comes back in XO, it is put back into service with a second period.

## What you type wins

A value you type stays, whatever XO reports later. The asset's page then shows
what XO says next to it, with a button to use that instead. Parts and links that
XO reports cannot be removed by hand.

## What is left out

- Disc drives, the tools image and the network inside a host.
- Copies that backup jobs keep on another storage, and virtual machines that are
  still being imported.
- While a virtual machine is off, its last known address, system and host stay.
- An IPv6 address counts only while there is no IPv4 one, because the temporary
  ones change daily. The asset's page lists all of them.
- The size of a storage has to change by more than 5% to count.

## Good to know

- Something you had already added by hand becomes one with what XO reports, if it has
  the same serial number, ID or network card. Otherwise you are asked. See
  [duplicates](duplicates.md).
- Two XOs may be connected to the same pool: everything in it still appears once.
- A source can be [removed](devices.md#remove-a-source). What it recorded stays, with its history.
