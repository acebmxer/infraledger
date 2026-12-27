# Security policy

## Supported versions

The latest release is supported. Fixes go into the next release rather than being
backported.

## Threat model

**What it holds.** A map of the network and the logins its syncs use on the
systems on it, which makes it a target worth protecting.

- Stored logins are encrypted (AES-GCM) with a key in a file on its own volume,
  not in the database. They are never shown again after saving, and never
  logged. A copy of the database alone does not give them up. Someone who
  controls the server can read them, and so can someone with both files of a
  [backup](docs/backup.md).
- Passwords are stored as Argon2id hashes. Sessions are stored as hashes, end
  after a time without use and after a longest life, and end at once when an
  account is disabled or gets a new password.
- [Multi-factor authentication](docs/mfa.md) is optional and highly recommended. Whether an
  account has it is shown to admins, but nobody is made to use it. Each code of an app works once,
  and wrong ones are also limited per account. The secret of an app is encrypted like the stored
  logins, only the public part of a security key or passkey is stored, and recovery codes are
  stored as hashes. An answer of a key that was made for another site is refused, so a copy of
  the sign-in page on another address gets nothing it can use from a key. It can pass on a code
  that someone types there.
- Adding or removing an app or key needs the password again, and turning on multi-factor
  authentication signs the account out in other browsers. An admin can turn it off for someone
  else, and so can anyone who controls the server.
- An admin's password is asked for again before a stored login goes to an address that the source
  did not use it for, before a new admin or another role, before an admin is disabled, enabled or
  deleted, and before setting someone else's password or turning off their multi-factor
  authentication. It then counts for 10 minutes in that browser: someone who finds it open within
  that time is not stopped.
- Failed sign-ins are limited per address, whichever account they are for, and over
  IPv6 per network (/64). Wrong passwords are also limited per account, from all addresses
  together. A browser that signed in to the account before has tries of its own, so someone
  else's guesses do not keep it out. They can keep out a new browser for as long as they go on.
  Behind a reverse proxy, name the proxy in `INFRALEDGER_TRUSTED_PROXIES`, or all visitors share
  one limit. With `INFRALEDGER_TLS: "proxy"`, let nothing but the proxy reach the port.
  [The guide](docs/reverse-proxy.md) says how.
- HTTPS is on by default, with a certificate InfraLedger makes itself or your
  own. `INFRALEDGER_TLS=off` sends passwords unencrypted.
- The first account needs a code from the web container's log.
- The containers run without extra rights, on a read-only file system, and the database is not
  reachable from outside the stack. InfraLedger itself runs as a normal user. PostgreSQL starts as
  root with only the rights to take over its files, and goes on as a normal user.
- The web pages and the worker have an account in the database that can read and write rows, but
  not change a line of the history or turn off what protects it. The history of people from Active
  Directory can be deleted with it, because an admin can choose to forget them. The main password
  of the database is only in containers that run for a moment at a start, and in that of the
  database. The key for the stored logins cannot be replaced from the web pages.
- An install that still has a `docker-compose.yml` from before 0.2.0 does not have the last point,
  nor these limits for PostgreSQL. [Take over the new one](docs/updating.md#take-over-the-new-docker-composeyml).
- Images are published only after all tests and a scan for known holes passed, and are signed from
  0.2.0-beta.3 on. [The guide](docs/updating.md#check-where-the-image-comes-from) says how to check
  that an image was built from this repository.

**What it does on other systems.** It only reads. Give it accounts that cannot
change anything, so that a stolen login cannot either. The guides for
[Xen Orchestra](docs/xen-orchestra.md), [Proxmox VE](docs/proxmox.md),
[VMware](docs/vmware.md), [Kubernetes](docs/kubernetes.md), [SSH](docs/ssh.md),
[Windows](docs/windows.md), [Synology](docs/synology.md), [cameras](docs/cameras.md),
network equipment over its [command line](docs/cli.md), [web API](docs/api.md) or
[NETCONF and RESTCONF](docs/netconf.md), the
[management boards](docs/management-boards.md) of servers, [SNMP](docs/snmp.md) and
[Active Directory](docs/active-directory.md) show how to make one.

- A login is sent only to the address an admin entered, and redirects are not
  followed. With an `http://` address it travels unencrypted, and so does the
  community of SNMPv2c. Use SNMPv3 with encryption where a device has it.
- The server's certificate must be one that is publicly trusted or the exact one
  an admin looked at and trusted. Another one stops the sync before the login is
  sent. One that an admin trusted is accepted after its end date too, because some
  equipment never renews its own. The host key of a machine or device read over SSH
  or NETCONF must also be the exact one an admin trusted.
- IPMI has no certificate or host key. Its sessions are signed and encrypted, and older ones
  are refused, but by its design a board gives anyone who can reach it something to guess the
  password from, and so does a sign-in that someone else can listen to. Use Redfish where a
  board has it, and otherwise a random password that is used nowhere else.
- Windows and Active Directory are signed in to with Kerberos where that works. The computer that is
  read then has to prove which one it is, and the password is not sent. For Windows, the domain
  controller that gives the ticket is the one that DNS names. Someone who poses as it, or listens
  to it, still gets something to guess the password from, so use a long one.
- Where Kerberos does not work, the sign-in is NTLM. The password itself is not sent, but someone
  who can pose as the computer gets an answer to guess it from. Each source has a setting to never
  do that. The certificate of HTTPS on port 5986, or of LDAPS, is checked before either.
- Windows is read over WinRM, encrypted after the sign-in also without HTTPS. Hyper-V has no right to
  only read its virtual machines, so that login can do more than InfraLedger does.
- A Synology tells most only to a user in its group administrators, which can also change
  things. [The guide](docs/synology.md) says what works without.
- Cameras on a port without HTTPS get a value made from the password, from which someone who
  listens can try to guess it.
- The API of Docker gives full control of a computer and knows no users that may only read.
  [The guide](docs/docker.md) puts a proxy in front of it that lets only a few questions through, and
  only from the server that InfraLedger runs on. What that answers is not encrypted, and how
  containers were started can have passwords in it. InfraLedger does not store those. The proxy that
  this guide used until 0.2.2 answers everyone who can reach it, and gives out more: replace it.
- Over SSH, containers are listed with a [rule for sudo](docs/ssh.md#containers) that allows a few
  fixed commands. The user is not in the group of Docker, which would give it full control.
- The free editions of Portainer and Dockhand have no key that may only read all containers, and
  Windows lets only an administrator list those of Docker. Such a login gives full control of those
  computers to whoever steals it. The page to add one says so.
- Printers and UPS units are asked without a login, so nothing secret is sent to them. For a
  printer over HTTPS the certificate is not checked for that reason.
- Active Directory is only read over an encrypted connection. Over LDAPS, where Kerberos does not
  work, the password itself is sent, inside that connection.
- Network discovery sends no logins, unless an admin chose stored SNMP logins or SSH keys for it to
  try. Whatever is found in the ranges then gets them: an SNMPv2c community unencrypted, of an
  SNMPv3 user the name and something to guess the password from, and of an SSH key the user name
  and the public key. Passwords cannot be chosen. Choosing them, and changing the ranges they are
  tried in, needs the admin's password. What a device refuses is not tried there again by itself.
  The host key of a device is not checked while a key is tried, and an admin sees its fingerprint
  before adding the device.
- Network discovery tries only addresses in the ranges an admin
  entered, and can ask the server's own networks who wants to be found. Web pages are opened
  without checking the certificate, because nothing secret is sent. Trying addresses is a port
  scan, and security equipment may block the server for it: [the guide](docs/discovery.md)
  says what to do first, and what exactly is sent.
- Each source is read in a process of its own, without access to the database. One that hangs,
  or whose answers take too long to work through, is stopped after 15 minutes and does not hold
  up the others. Up to four are read at a time. A connection test and a sample are read the same
  way, so they do not hold up the web pages.
- What a system reports is treated as untrusted text. Passwords that a storage
  connection contains are not stored. In group policies, a value whose name sounds
  like a password, the communities of SNMP and the parameters of scripts are left out,
  but a password under another name is not recognised.
- User accounts from Active Directory are shown to editors and admins only. A
  policy that names an account shows that name to viewers too.
- Editors and admins can [export](docs/exports.md) what is recorded to a file, and the activity log
  says who downloaded what. The file stays in InfraLedger's database for 24 hours, only for the
  person who made it, and is then deleted. Stored logins are never in it. Text from other
  systems is written so that Excel does not run it as a formula, and making a PDF
  fetches nothing. The file is laid out in a process of its own, without access to the database or
  any key. A file that was saved is out of InfraLedger's hands.
- The activity log is kept until an admin chooses after how many days its lines are deleted. That
  is never less than 30, and a shorter time asks for the password again, so someone who finds an
  admin's browser open cannot remove what they just did.
- Once a day InfraLedger asks GitHub (`api.github.com`) for its own list of releases, to tell
  admins of a [new version](docs/updating.md). Nothing about the network or the installation is
  sent, and an admin can turn it off. It never installs anything, and has no access to Docker on
  the machine it is installed on. Release notes are shown as text, without any code in them.
- An admin can save a [sample](docs/devices.md#send-a-sample) of what a device answers, to give
  to others. Logins are never in it, and names, addresses and serial numbers are replaced, but
  not every one may be recognised. Read it before you give it away. InfraLedger sends it nowhere.

**Where it belongs.** On a trusted management network, not exposed to the
internet.

## Reporting a vulnerability

Report privately through GitHub, not in a public issue:

1. Open the [Security tab](https://github.com/acebmxer/infraledger/security) of
   this repository.
2. Choose **Report a vulnerability**.
3. Describe the issue, how to reproduce it, and what an attacker gains.

Expect an acknowledgement within a few days. Please give a reasonable window
for a fix before disclosing publicly.

## Scope

In scope: anything in this repository, including its build and release
workflows.

Out of scope: vulnerabilities in the systems InfraLedger reads from (report
those to their vendors or projects).
