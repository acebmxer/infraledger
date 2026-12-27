# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

InfraLedger is a self-hosted app that documents IT infrastructure and records
what changes in it.

## [Unreleased]

### Added

- **InfraLedger signs in to [Active Directory](docs/active-directory.md#kerberos-and-ntlm) and
  [Windows](docs/windows.md#kerberos-and-ntlm) with Kerberos.** Both now also work where NTLM is turned
  off, and with an account in the group Protected Users, the settings of group policies included. Where
  Kerberos does not work, the sign-in is as before. **Test connection** says which it was, and what was
  missing for Kerberos, such as the name of the computer or of its domain in DNS. **Sign in with** on
  the form of a source has **Only Kerberos**, to never use anything else. Sources that are there
  already use it by themselves where it works. For a Windows computer, that takes its name as the
  address, and not its IP address (#56).
- **All containers are in one place, with a history.** **Containers** in the menu lists them by
  computer and Compose project, with their image, their open ports and whether they ran at the last
  reading. Each has a page of its own, and is in the search and in exports. The history tells when one
  was added or removed, got another image or opened other ports. An update is one line with the old and
  the new image, also when the name stays `latest`. Starting and stopping is not in the history. One
  that is gone is retired at the next complete reading, not after 15 days as other things are, and a
  computer that does not answer removes nothing. See [the guide](docs/containers.md) (#51).
- **Containers are read [over SSH](docs/ssh.md#containers)**, those of Docker, Podman and Incus, with a
  rule for `sudo` that allows a few fixed commands and nothing else. Also those that belong to a single
  user in Podman (#51).
- **Containers are read from [Portainer, Komodo, Dockhand and Arcane](docs/container-managers.md)**,
  for all their computers with one key. The free editions of Portainer and Dockhand have no key that
  may only read all of them, and the page to add one says what that means (#51).
- **[Unraid](docs/unraid.md) over its own API**: the system, its hardware and its containers. Not yet
  tried on a real one (#51).
- **[Docker on Windows](docs/windows.md#docker-on-windows).** It needs an administrator, so it is a way
  of its own with its own login. Not yet tried on a real Windows (#51).
- **The history tells when a virtual machine or host was switched on or off**, when a snapshot was
  made or removed by hand, and when a template or backup job was added, changed or deleted. Snapshots
  are on the page of their virtual machine. Templates are a new list on the page of the source, next
  to the backup jobs, and the changes of both are under **Changes** with the name of the source.
  What is there at the first reading after the update is not written to the history, and what a
  backup job makes is left out, also when someone started it by hand. This is for
  [Xen Orchestra](docs/xen-orchestra.md#in-the-history), [Proxmox VE](docs/proxmox.md#in-the-history),
  [VMware](docs/vmware.md#in-the-history) and [Hyper-V](docs/windows.md#what-it-shows), as far as each
  can tell. Only Xen Orchestra was tried with a real one (#53).
- **A [network discovery](docs/discovery.md#stored-logins) can try stored logins on what it finds.** An
  admin ticks SNMP logins and SSH keys for it, and nothing is tried without that. What accepts one is
  listed under **Ready to add**, and one click adds it. Nothing is added by itself. What a device
  refuses is not tried there again until the login changes or someone presses **Sync now**, and
  passwords are never tried. Every device that is found gets these logins, and an SNMPv2c community is
  sent unencrypted, so read the guide first (#57).
- **A network discovery lists the IPv6 addresses that other sources know.** Switches and routers now
  tell them over SNMP too, if they have them (#57).
- **Templates are in exports**, on a sheet of their own in Excel and as a list in the PDF (#53).

### Changed

- **What runs on Kubernetes, the apps of TrueNAS and the containers of the Docker API are assets now**,
  each with its history. They were only a table on the page of the source or computer. They appear
  under **Containers** after the next reading (#51).
- **The [guide for the Docker API](docs/docker.md) uses another proxy**, `wollomatic/socket-proxy`,
  which answers only the server that InfraLedger runs on and only the questions that it asks. The one
  from before keeps working, but it answers everyone who can reach it, and gives out the settings and
  logs of every container, which can have passwords in them. Replace it (#51).
- **The database cannot be used by an older version after this update.** Make a
  [backup](docs/backup.md) first (#51, #53, #57).
- The column and filter **Asset** under **Changes**, also in Excel, is now **Asset or source** (#53).

### Fixed

- A Windows computer that insists on a sign-in tied to its certificate refused every login over HTTPS
  (port 5986), also a right one (#63).

## [0.2.2] - 2026-12-26

**The PDF is a report to keep, the network map can show clients, a source can be removed without
losing what it recorded, and what goes missing is retired by itself after 15 days.**

Make a [backup](docs/backup.md) first, then [update](docs/updating.md). The database is brought up
to date by itself, and cannot be used by an older version after that. Your `docker-compose.yml`
keeps working. Two things work differently for what you already have:

- What a source no longer lists is retired after 15 days, also hosts and UniFi devices that waited
  for someone until now. To wait longer, set another number of days on the source.
- Viewers can no longer export. Someone who needs to must be an editor.

Coming from 0.1.0 or 0.2.0, also do what is at the top of each version below that is newer than
yours.

### Added

- **A source can be [removed](docs/devices.md#remove-a-source), and what it recorded stays.** Admins
  have **Remove** on the page of every source, which first says what will happen. The source leaves
  the list and is never read again. Its assets keep their history and its name, and where another
  source says something else, that is shown. The same system can be added again later and goes on
  where the removed one stopped, without duplicates. Before, a source that had recorded something
  could only be turned off (#60).
- **A guide for running InfraLedger [behind a reverse proxy](docs/reverse-proxy.md)**, for any
  proxy, with examples for nginx, Caddy and Traefik: how the proxy reaches InfraLedger, what to fill
  in at `INFRALEDGER_TRUSTED_PROXIES`, how to keep others from going past the proxy, and what the
  usual errors mean. The sample `docker-compose.yml`, the README and the guide for multi-factor
  authentication lead to it (#59).
- **The network map can show clients.** The new button **Clients** adds the phones, laptops and
  other clients that a UniFi console lists, each at the switch port or access point that it uses.
  It is off at first, and your choice is remembered. A client that is recorded already is shown as
  that device, and one behind a switch of another maker is shown at that switch. They appear after
  the next sync of the UniFi source (#55).
- **The page of a source shows what each further way adds.** **Where each detail comes from**, and
  **Together** in a connection test, now also list the descriptions of ports, when the device was
  last started, every other list such as **IP addresses seen**, and single details such as the
  location, with the way they come from. Before, a second way such as SNMP next to SSH looked as if
  it gave nothing (#50).
- **Exports have no limit on their size.** One that takes longer than 15 seconds is made in the
  background, and is under **Your files** on the Export page when it is ready. It stays there for 24
  hours, only for the person who made it, and is then deleted. A long PDF is made in parts, so it
  takes more time but not more memory. Before, a PDF could have about 10,000 lines and an Excel file
  250,000 rows (#54).
- **Exports have the cabling and who is in the groups of administrators.** An Excel file has a sheet
  **Cabling**. A PDF has that list too, and one of everyone in the groups of administrators of a
  domain, also by way of another group (#54).

### Changed

- **Folded branches of the network map stay folded** when you open it again, also on another
  computer, for each person and each of the two trees. **Arrange again** opens them (#55).
- **A PDF is now a report to keep.** It has devices with their main parts, virtual machines and what
  they run on, networks, storage, racks, cabling, firewall and SSH rules, backup jobs, and the domain
  with its accounts and administrators. Software, services, the status of ports and all other details
  are in it with **Everything else too**, which takes the place of **Details of each**. No list in it
  is cut off any more (#54).
- **An Excel file always has everything**, without a box to tick. A list that is too long for one
  sheet goes on in the next (#54).
- **Only editors and admins can export.** Viewers no longer have the button or the page (#54).
- **What is only missing is retired after 15 days, not after two readings.** Virtual machines,
  storage, networks, hosts, accounts and everything else that a source no longer lists stay in
  service until then, shown as missing with the date since when. The source's page and **Overview**
  say on which day they will be retired, and an editor can do it before. Each source has a setting
  for another number of days. **Sources you already have get the 15 days too**, unless a number was
  filled in for hosts, which now counts for everything. So hosts and UniFi devices that waited for
  someone are now retired by themselves, at the next reading if they were missing for longer.
  What Xen Orchestra reports as deleted is still retired at once, and that now includes hosts. Many
  at once still wait for someone (#52).
- **Reading a source, a connection test and a sample are stopped after 15 minutes**, not 30 (#52).
- **A new Active Directory source forgets old history of user accounts after 30 days**, unless you
  fill in another number or empty the field. Sources you already have keep their setting, because
  what is deleted cannot be brought back (#52).

### Fixed

- **A device that is read in more than one way shows each detail once.** With SSH and SNMP together,
  the start time, the kernel and the pools of a NAS were there twice. **Port status** came whole
  from the way with the most columns, so ports that only the other way lists were missing. Now
  every port is there, and the second way only adds what the first lacks, such as its
  description. The same disks were in up to three lists, such as **Disks now** from SSH and **Disks in
  pools** from the TrueNAS API. They are one list now, with the pool, temperature and health of
  each disk (#49).
- **The RAID volumes of a management board show next to the volumes of Windows.** Both lists were
  called **Volumes**, so only one of them was shown. That of the board is now **RAID volumes** (#49).
- **SNMP tells when a computer was started, not its SNMP service.** On Linux, **Running since** was
  the moment that the service was last started. If the computer does not tell its own start time
  over SNMP, the line is left out (#49).
- **The SSH guide lists XCP-ng and ZFS pools as tested.** It said that neither was tried over SSH on
  a real system yet, but real ones are read that way (#48).
- **The guide to signing in with a passkey says that it works on a real server.** It said that this
  was only tested with a security key in software (#48).

### Security

- **One account takes 10 wrong passwords in 15 minutes, not 20**, from all browsers together that
  never signed in to it, or twice what `INFRALEDGER_LOGIN_MAX_ATTEMPTS` says. A browser that signed
  in to the account before still has tries of its own, and one address still has 5 (#58).
- **Disabling, enabling or deleting an admin asks for your password again**, unless you gave it in
  that browser in the last 10 minutes. For a viewer or editor it does not ask (#58).

## [0.2.1] - 2026-12-26

**One slow or hostile device can no longer hold up the others or the web pages, and guessing the
password of an account from many addresses is limited.**

Make a [backup](docs/backup.md) first, then [update](docs/updating.md). The database is brought up
to date by itself, and cannot be used by an older version after that. Your `docker-compose.yml`
keeps working. Behind a reverse proxy, look in **Activity log** after the update: if every sign-in
has the same address, put that address in `INFRALEDGER_TRUSTED_PROXIES`. Coming from 0.1.0, also do
what is listed under 0.2.0 below.

### Added

- **A source that takes too long is stopped.** Each source is now read in a process of its own.
  One that hangs, or keeps InfraLedger busy with what it answers, is stopped after 30 minutes and
  shown as failed, while the others are read as usual. Before, one busy source could hold up all
  of them (#42).
- **Choose how long the activity log is kept.** At the top of **Activity log**, an admin can have its
  lines deleted after a number of days, 30 or more. Until then all are kept, as before. A shorter
  time than now asks for the admin's password, and each change of it is in the log. The history of
  assets is not touched (#41).

### Fixed

- **The sample `docker-compose.yml` names the right address for a reverse proxy.** The text at
  `INFRALEDGER_TRUSTED_PROXIES` said that a proxy in a container always has an address of its own.
  One that comes in through the published port has that of the gateway of InfraLedger's network
  instead. With the wrong one, all visitors shared one limit on failed sign-ins. The text now says
  which address to use, and that the activity log shows it (#46).
- **A connection test no longer holds up the web pages.** **Test connection** and **Save a sample**
  now read in a process of their own too, and are stopped after 30 minutes. Before, a device that
  kept InfraLedger busy with what it answers could stop the pages for everyone. When a test is
  stopped, it shows what the ways before told (#43).

### Security

- **Wrong passwords are also limited per account.** Someone with many addresses got new tries at the
  same account with each of them. Now one account takes 20 wrong passwords in 15 minutes from all
  addresses together, or four times what `INFRALEDGER_LOGIN_MAX_ATTEMPTS` says. A browser that
  signed in to the account with this version before is not kept out by that (#40).

## [0.2.0] - 2026-12-25

**Shows what was changed on a computer before a problem, and protects the sign-in, the stored
logins and the history better.**

Make a [backup](docs/backup.md) first, then [update](docs/updating.md). The database is brought up
to date by itself, and cannot be used by an older version after that. Your `docker-compose.yml`
keeps working, but [take over the new one](docs/updating.md#take-over-the-new-docker-composeyml) for
the better protection of the database. Then:

- Change the passwords and SNMP communities that stood in group policies: they were shown to
  everyone who can sign in, and older backups and exports still have them.
- Behind a reverse proxy on the same server, change `ports` in `docker-compose.yml` to
  `"127.0.0.1:8443:8443"`.

### Added

- **Multi-factor authentication.** After the password, InfraLedger can also ask for a code from an
  app on a phone, or for a security key or passkey, also one in a password manager. Each person
  turns it on for their own account, with one or several of these, and gets ten recovery codes. It
  is optional and highly recommended: the overview says so until it is on or put off. When signing
  in, a key or passkey is asked for at once, and the other ways appear if that fails. Admins see
  who has it, and can turn it off for someone who lost theirs. `python -m app.resetmfa` does that
  on the server. An update to this version changes the database, so make a
  [backup](docs/backup.md) first (#15). See [the guide](docs/mfa.md).
- **Choose the time zone in the web pages.** New installs ask for it with the first account, with
  that of the browser filled in, instead of showing everything in UTC. Admins can change it for
  everyone with **Times in …** at the top of every page, without a restart. `INFRALEDGER_TIMEZONE`
  keeps working until a time zone is chosen there. Dates that were saved without a time stay as
  they are (#17).
- **The local accounts of Linux and FreeBSD computers.** The page of a computer that is read over
  SSH lists its user accounts, with who is an administrator. The history tells when an account is
  added or removed, and when its rights, groups or shell change, from the first read with this
  version on. Only editors and admins see them (#18). See [the guide](docs/ssh.md#local-accounts).
- **What was changed on a computer before a problem.** The page of a computer that is read over SSH
  now also lists its services and whether each starts by itself (#21), the disks and shares it
  connects at startup (#24), its scheduled jobs (#25), and its name servers, gateways and routes
  (#26). The history tells when one of these is added, removed or changed. Passwords in them are not
  kept. See [the guide](docs/ssh.md#services-startup-disks-jobs-and-network-settings).
- **SSH, firewall and sudo settings of Linux computers.** They are listed on the page of the
  computer, and the history tells when a line was added, removed or changed (#27). Most of these
  files can only be read by root, so this needs a longer rule for `sudo` than before: replace the
  old one with that of [step 3 of the guide](docs/ssh.md#3-allow-three-programs-for-what-only-root-may-read).
  Without it, all else is still read. Only editors and admins see the settings of SSH and sudo.
- **Accounts, services and scheduled tasks of Windows computers.** The page of a computer that is
  read over WinRM lists its local accounts, with who is an administrator, its services and
  whether each starts by itself, and its scheduled tasks with when each runs. The history tells
  when one is added, removed or changed (#28). Services and tasks need a login with
  administrator rights, accounts do not. See
  [the guide](docs/windows.md#accounts-services-and-scheduled-tasks).
- **Find what changed on one computer, or in one hour.** The page **Changes** can now show one
  asset, one kind of change such as services, software or restarts, and a time as well as a date.
  **Export** on that page follows the same choice (#23).
- **Software, restarts and kernels in the history.** For computers that are read over SSH or WinRM,
  and for a Synology, the history now tells which software was installed, updated or removed since
  the read before, as one line that opens to the names and versions (#20). It also tells when the
  computer was restarted, and when it got another kernel or version of Windows (#22). For Linux, the
  page of the computer now also says when it last started. See
  [the guide](docs/ssh.md#software-and-restarts).

### Security

- **Passwords and SNMP communities in group policies.** A password of only digits, an SNMP
  community, and a password stored as bytes were recorded and shown to everyone who can sign in.
  They are left out now, and the update also takes them out of the assets and the history. This
  cannot be undone. Backups and exports from before still have them, so change such passwords and
  communities (GHSA-rxhw-hfgv-hqw4).
- **A device can no longer stop all syncs.** An answer made for it, also the web page of any host
  that a network discovery finds, could keep InfraLedger busy for hours, and a connection test
  could stop its pages. Such answers are now read as quickly as any other. An answer over the web
  may have 64 MB in place of 256 MB, and one of a printer 4 MB (GHSA-v8qw-g4r8-29pc).
- **No tokens of devices in the log.** With `INFRALEDGER_LOG_LEVEL=debug`, the log held the headers
  of every answer over the web, and with them the token or cookie of a sign-in to a device. They
  are left out now. Do not share a debug log from before (#32).
- **An open browser no longer gives away stored logins.** InfraLedger asks for your password again
  before a stored login goes to an address that the source did not use it for: with a new source,
  another login or another address. It asks the same before making a new admin, changing a role,
  setting someone else's password or turning off their MFA. A right password then counts for 10
  minutes in that browser, so adding many devices asks once (#33).
- **Images are signed.** Anyone can check that an image was built from the code of InfraLedger and
  was not changed since: see [the guide](docs/updating.md#check-where-the-image-comes-from). An
  image is now only published after all tests passed for the same code, and the scanner for known
  holes can no longer reach what publishes it (#30).
- **A new `docker-compose.yml` that protects the database better.** The web pages and the worker get
  an account in the database that cannot change the history or turn off its protection, in place of
  the main one. The database runs without extra rights on a read-only file system, and the web pages
  can no longer replace the key for the stored logins. An install that keeps its own file works as
  before, without this: [take over the new file](docs/updating.md#take-over-the-new-docker-composeyml).
  Restoring a backup now needs `--no-privileges`, as [the guide](docs/backup.md) says (#31).
- **No old TLS, whatever the system allows.** Connections to devices use TLS 1.2 or newer. InfraLedger
  now sees to that itself, in place of leaving it to Python. Nothing changes for devices that could
  be read before.
- **A link on another site can no longer start a connection test.** When it was not opened from the
  pages of a source, the test asks first. Without HTTPS a browser does not tell where someone came
  from, so there it always asks (GHSA-4vxf-mp93-f5pp).
- **Failed sign-ins no longer fill the disk.** An address that is locked out gets one entry in the
  activity log for that time, and not one for every try. The example Compose file now also limits
  the size of the container logs: add its lines with `logging` to your own `docker-compose.yml`
  (GHSA-x4c3-9p4j-2vj4).
- **The limit on failed sign-ins holds behind a reverse proxy.** Visitors over IPv6 are counted by
  their network (/64), and text that is no address no longer counts as a new visitor
  (GHSA-m9jq-f7rw-rxwc). With `INFRALEDGER_TLS: "proxy"`, also change `ports` in your
  `docker-compose.yml` to `"127.0.0.1:8443:8443"`, as the example now says. Otherwise others can go
  past the proxy and try passwords without a limit (GHSA-53jx-hr52-3985).

### Changed

- **The network map suggests a second cable.** A server or NAS with a cable to each of two switches
  only got one of them suggested, once the other was linked by hand or reported. Now both are, when
  what the switches have seen shows that it is a cable of its own (#35). See
  [the guide](docs/network-map.md#where-the-lines-come-from).
- **The image is built from a fixed list of packages.** Every Python package in it now has an exact
  version and a checksum, and the image it is based on is fixed too, so a new or tampered package
  cannot get in unnoticed. Published images are scanned again every day for holes that became known
  later. Those who install without the image need newer lowest versions of FastAPI, Jinja2,
  cryptography, AsyncSSH and WeasyPrint, because the old ones had known holes (#29).

### Fixed

- **Port names in the tree of the network map.** The port of a second cable, such as that of a NAS
  on two switches, was covered by the round button under a switch. It now has a place of its own,
  also clear of the lines and port names of the tree (#37).
- **A UniFi Dream Machine is a router.** Read through a UniFi console, some were recorded as a
  switch, because the console tells the full name of the model, such as "UniFi Dream Machine PRO SE".
  The same goes for the Dream Router, Dream Wall, Cloud Gateway and others. The type is put right
  with the next sync, and the addresses of the router in each network are added (#36).
- **Port names of a Cisco Nexus over SNMP.** Under "MAC addresses seen", some ports were shown as a
  number, such as 101 in place of Ethernet1/26, because the switch leaves them out of the table that
  names them. They have their name now, also in the connections that the network map suggests. A
  switch is put right with its next sync (#34).
- **Those who follow the betas also get the full releases.** With `INFRALEDGER_TAG=beta`, an
  update now brings the newest version: a beta when it is newer than the last full release, and
  the full release when that comes out. Before, it stayed on the last beta (#16).
- **A trusted certificate stays trusted after its end date.** A device that keeps using a
  certificate that has ended, such as a Cisco Nexus with its own one that is valid for 24 hours,
  was no longer read over HTTPS or LDAPS, and trusting the certificate again did not help. Now the
  exact certificate that an admin trusted is accepted whatever its dates are. Any other one is
  still refused (#14).
- **A wifi port no longer fills the history of a Linux computer.** Its random MAC addresses, a new
  one every few minutes, were recorded as changes. Now the address that the card was made with is
  recorded, and the one in use is only shown. A computer with wifi gets these lines one last time,
  when its address is put right (#19).

## [0.1.0] - 2026-12-24

**The first release: a self-hosted record of IT infrastructure that fills itself in and keeps
every change.**

Coming from a beta: make a [backup](docs/backup.md), change `INFRALEDGER_TAG=beta` to
`INFRALEDGER_TAG=latest` in `.env`, and [update](docs/updating.md). The database is brought up to
date by itself, and cannot be used by an older version after that.

### Added

- **A notice of new versions.** Admins see a badge when a new version of InfraLedger is out, and a
  page with its release notes, a reminder to make a backup, and the commands to update. Beta
  versions can be included. For this, GitHub is asked for the list of releases once a day, which
  can be turned off (#11). A beta now also shows its own version, such as 0.1.0-beta.3, instead
  of that of the release it leads to. See [the guide](docs/updating.md).
- **Backup and restore.** A guide with the commands to back up the database and the key for
  stored logins, and to restore both on the same or another server. See
  [the guide](docs/backup.md).
- **Synology.** A Synology NAS can be read over the API of its own pages: model, serial number,
  DSM version, disks, volumes, network ports, shared folders, virtual machines and packages. Most
  of it needs a user in the group administrators. Not yet tried on a real Synology (#2). See
  [the guide](docs/synology.md).
- **A sample of what a device answers.** When something is missing or wrong, an admin can save
  what the device answered to a file and add it to a report. Names, addresses, serial numbers and
  logins are replaced; read it through before giving it away (#2). See
  [the guide](docs/devices.md#send-a-sample).
- **Wider network discovery.** A search now also tells how each device it finds can be read, and
  offers to add it that way: the form starts with the ways that fit. It asks devices over mDNS,
  UPnP, ONVIF, SNMP and IPMI what they are, looks at their first web page, and adds what the
  other sources know, such as the clients of a UniFi console. It can also look without trying
  any address. A discovery that was set up before keeps sending only what it did (#2). See
  [the guide](docs/discovery.md).
- **Addresses given out by DHCP.** They are listed for FortiGate, OPNsense, pfSense, RouterOS,
  Cisco IOS, and computers with dnsmasq, Pi-hole, ISC DHCP or Kea. Not yet tried on real
  devices (#2).
- **Windows and Hyper-V.** Windows computers and servers can be read over WinRM: model, serial
  number, processors, memory modules, disks, ports, networks and roles, and with administrator
  rights also installed programs and updates. The virtual machines of Hyper-V are recorded with
  the computer that they run on. Tested with Windows Server 2022 (#2). See
  [the guide](docs/windows.md).
- **Proxmox VE.** One token reads the nodes of a cluster or a single server, with their virtual
  machines, containers, storage, networks and backup jobs. Tested with Proxmox VE 9.3 on one
  node (#2). See [the guide](docs/proxmox.md).
- **VMware.** The hosts, virtual machines, datastores and networks of a vCenter Server or a single
  ESXi host can be read. Tried with VMware's simulator only, not yet with a real one (#2). See
  [the guide](docs/vmware.md).
- **Kubernetes.** The nodes of a cluster become assets, and what runs on it is listed on the
  source's page. Tested with K3s (#2). See [the guide](docs/kubernetes.md).
- **Containers.** The containers, images, networks and volumes of a computer with Docker or Podman
  are listed on its page, read through a proxy that lets only questions through. Tested with
  Docker, not yet with Podman (#2). See [the guide](docs/docker.md).
- **Printers over IPP.** A printer tells its model, state, pages printed and what is left of the ink
  or toner, without a login. Not yet tried on a real printer (#2). See
  [the guide](docs/printers.md).
- **UPS units.** Every UPS that a server with Network UPS Tools looks after becomes a device, with
  its battery, load and state. Not yet tried with a real UPS (#2). See [the guide](docs/ups.md).
- **Cameras and video recorders over ONVIF.** Model, serial number, firmware, network ports and
  video streams of any maker that follows this standard, and **Camera** is a type of device now.
  Not yet tried on a real camera (#2). See [the guide](docs/cameras.md).
- **Management boards of servers.** Servers can be read from their iDRAC, iLO, XClarity
  Controller or other management board over Redfish or IPMI, also while they are off:
  model and serial number, and over Redfish also processors, memory modules, disks behind a RAID
  controller, power supplies, cards and firmware. The board can have an address of its own, and
  is combined with SSH to the server's system. Not yet tried on a real server (#2). See
  [the guide](docs/management-boards.md).
- **The full width of the window.** On a wide screen, a list stands in two halves side by
  side whose rows and columns line up, the counts of the Overview are one row, and the
  sections of a device or a source stand in two columns. Forms have their fields beside
  each other at every size. In a smaller window, a list has a line under every row, also in
  its middle (#8).
- **Switches, routers and firewalls over SSH.** InfraLedger can sign in to network
  equipment and read it with the commands of its own system: Cisco, Arista, Aruba, HP, H3C,
  Juniper, Fortinet, Palo Alto, MikroTik, Extreme and Huawei. It can stand alone or be
  combined with SNMP. Tested with a Cisco Nexus, not yet with the others (#2). See [the guide](docs/cli.md).
- **Web APIs of firewalls, switches and routers.** InfraLedger can read Fortinet, Palo Alto,
  OPNsense, pfSense, MikroTik, Aruba AOS-CX, Arista, Cisco NX-OS and Juniper over the web API
  of their own system, always over HTTPS. Tested with a Cisco Nexus, not yet with the others
  (#2). See [the guide](docs/api.md).
- **NETCONF and RESTCONF.** Switches and routers can be read with these two standards, with
  the data models of Cisco IOS XE, OpenConfig and the IETF, and over NETCONF also Juniper and
  Comware. Not yet tried on real devices (#2). See [the guide](docs/netconf.md).
- **More makers over SNMP.** The model, serial number and version are found on devices of
  many more makers, such as Juniper, Fortinet, MikroTik, Dell and Huawei. A device is asked
  only for the values of its own maker (#2).
- **UniFi.** One API key reads everything that a UniFi console manages: gateways,
  switches, access points, networks, Wi-Fi networks and connected clients. The devices
  and networks become assets with their ports and cables, and clients can be recorded
  with one click (#2). See [the guide](docs/unifi.md).
- **TrueNAS API.** A TrueNAS can be read with an API key: system, disks and their pools,
  ports, networks, apps, virtual machines and alerts, alone or together with SSH and SNMP
  (#2). See [the guide](docs/truenas.md).
- **Networks of every device.** Switches, gateways, NAS units, computers and any other
  device list their VLANs and subnets, read over SNMP, SSH or the TrueNAS API. The Networks
  page has a section for each source, so those of one device are apart from another's (#2).
- **Storage pools, and the device a storage is on.** ZFS pools of a TrueNAS or another
  server, read over the TrueNAS API or SSH, are listed under Storage with their
  capacity, state, layout and disks. The Storage page has a section for each source that
  reports storage, such as Xen Orchestra and each NAS. Every storage shows the device it
  is on, and the page of a device lists its storage (#3).
- **One device, every way it offers.** A device is added once with a login for each way
  it can be read, such as SSH, SNMP and the TrueNAS API, and what they tell becomes one
  record. What one way lacks comes from the other, and a way that does not answer takes nothing with it.
  The source shows where each detail comes from and what would give the missing ones.
  Sources over SSH or SNMP that were set up before keep working, with their history (#2).
  See [the guide](docs/devices.md).
- **No lock-outs.** The ways of a device are read one after the other, with one sign-in
  each. A login that was refused is tried once more a day later, and then not again until
  someone changes it or asks for it (#2).
- **Network map.** A drawing and a list of which device is connected to which, and on
  which port, from the neighbours that switches report and the links made by hand. Where
  only a network card was seen on a port, the connection is suggested as a dashed line,
  to be confirmed with one click. Devices that someone moves in the drawing stay there for that
  person, and it can also be arranged as a tree from the router down, or in the order of the
  racks (#6). A neighbour that two sources name by different addresses is there once (#9), and
  the list has the ports of each switch together in their order (#10). See
  [the guide](docs/network-map.md).
- **Rack view.** Devices, and patch, blank and passthrough panels, are placed in the units of a
  rack, on its front or its back, and both sides are shown beside each other (#7). Moving a device is in
  its history and in that of the rack, and the exports have the positions too. See [the guide](docs/racks.md).
- **Exports to Excel and PDF.** Everything, one kind, what a source reports, a filtered
  list, one asset or the changes between two dates, for everyone who can sign in. The file
  says when each source was last read. See [the guide](docs/exports.md).
- **Active Directory.** The user accounts, groups, computers, organisational
  units, sites, group policies with their settings, DNS records, password rules
  and trusts of a domain are read with an ordinary user, always encrypted. Deleted
  accounts are retired with a date. The Preferences of a policy, such as drive
  mappings, are listed item by item, and changes to them are in its history (#1).
  See [the guide](docs/active-directory.md).
- **Computer accounts and their machines are one asset.** An account in Active
  Directory with the name or address of a recorded device or virtual machine is
  suggested on the Duplicates page.
- **User accounts are for editors and admins only.** Viewers do not see them, or
  who is in a group. An admin can set after how many days the history of people is
  deleted.
- **SSH.** Linux and FreeBSD machines are read with a normal account: maker,
  model, serial number, processor, memory modules, disks, network cards, system,
  packages, services and containers. The host key has to be trusted by an admin
  before a login is sent. The memory is the size of the fitted modules once those can
  be read (#4). See [the guide](docs/ssh.md).
- **SNMP.** Switches, printers, access points, power strips and other devices
  are read over SNMPv3 or v2c, with their parts, ports, VLANs and the devices
  their ports are connected to. See [the guide](docs/snmp.md).
- **Network discovery.** Searches address ranges and lists what answers and is
  not recorded yet, ready to be added as a device. See
  [the guide](docs/discovery.md).
- **One record per device.** A device that several sources report is one asset,
  recognised by its serial number, hardware ID or network addresses. Doubtful
  cases wait on the new Duplicates page for someone to decide, and two records
  can be joined or separated by hand. See [the guide](docs/duplicates.md).
- **Replaced parts and devices.** A swapped disk or memory module is in the
  history with the old and new serial number, and a different device found at a
  source's address gets its own record.
- **Xen Orchestra.** Hosts, virtual machines, storage, networks and backup jobs
  are read with a token that can only read, and kept up to date as they change.
  Each source has a page with its last syncs, a "Sync now" button and a
  connection test, and the front page says when a source needs attention. A
  self-built host goes by the model and serial number of its mainboard (#5). See
  [the guide](docs/xen-orchestra.md).
- **Retired by itself.** A virtual machine, storage or network that is deleted
  is marked as retired with the date, also when that happened while InfraLedger
  was off. A missing host, or many things at once, wait for someone to confirm.
  Nothing is retired when a source cannot be read completely.
- **Typed values win.** A sync never replaces a value that someone typed. The
  asset's page shows where each value comes from, and what the source says when
  that differs.
- **Parts of virtual machines**, such as disks and network cards, the link
  "stored on", and fields for firmware, memory, description and tags.
- **Install with one Compose file.** The web pages, a background worker and a
  PostgreSQL database. The key for stored logins and the database password are
  made at the first start, HTTPS is on from the start, and the first account
  needs a setup code from the web container's log, so there is no default
  password.
- **Users and roles.** Viewers look, editors add, edit and retire, admins also
  manage users and stored logins. Failed sign-ins are limited per address, also for someone
  who signs in to an account of their own in between (GHSA-pw5p-2g3q-3h8m), and an
  activity log lists sign-ins, exports and every change to users and stored logins.
- **Assets by hand.** Physical devices, virtual machines, networks, storage and
  racks, with search, the parts of a device, and links such as "runs on"
  between them.
- **Installed and removed dates.** Something that is gone is marked as retired
  with a date, never deleted, and can be put back, which starts a second period.
  A date nobody entered is shown as assumed until it is corrected.
- **History.** Every change to an asset with who made it, the old and new value
  and the time, on the asset's page and on a Changes page that filters by date
  and person. The database refuses to alter or delete an entry.
- **Stored logins** for the syncs: username and password, API token, SSH
  key, SNMPv3 and SNMPv2c. They are encrypted with a key kept outside the
  database and never shown again.
