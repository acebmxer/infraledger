# Active Directory

InfraLedger reads a domain from one of its domain controllers: user accounts, groups,
computers, organisational units, sites, group policies with their settings, DNS zones
with their records, password rules and trusts. It signs in as an ordinary user, only
reads, and changes nothing.

Tested with Windows Server 2022 and with Samba 4.22.

One source is one domain. Once an hour is the usual interval.

## 1. Make a user

Any user of the domain may read almost all of this, so it needs no extra rights. Make
one of its own, and give it a long password that is used nowhere else.

In **Active Directory Users and Computers**, or in PowerShell on a domain controller,
with your own domain in place of `example.com`:

```powershell
New-ADUser -Name infraledger -UserPrincipalName infraledger@example.com `
  -AccountPassword (Read-Host -AsSecureString "Password") `
  -PasswordNeverExpires $true -Enabled $true
```

It needs no group. It may be in the group Protected Users, which makes stealing its login
harder. It can then sign in only with [Kerberos](#kerberos-and-ntlm).

## 2. Choose how to connect

Both ways are encrypted. There is no unencrypted one.

- **LDAP, encrypted by the sign-in (port 389).** Nothing has to be set up. It works on
  domain controllers that insist on signing.
- **LDAPS (port 636).** Needs a certificate on the domain controller. A domain with
  Active Directory Certificate Services has one already.

The settings of group policies are files, and are read from the share SYSVOL over port
445, encrypted. When that does not work, everything else is still read, and the policies
are listed without their settings.

### Kerberos and NTLM

InfraLedger signs in with Kerberos, so it also works where NTLM is turned off. Kerberos needs:

- **port 88** of the domain controller, open for the server that InfraLedger runs on;
- **the right date and time** on that server. A few minutes off is no problem.

The address of the domain controller may be its name or its IP address.

When Kerberos does not work, InfraLedger signs in with NTLM instead, or over LDAPS with the
password itself, inside the encrypted connection. **Test connection** says which it was, for the
directory and for the files of the policies, and what was missing for Kerberos. To never use
anything else, choose **Only Kerberos** under **Sign in with** on the form of the source. It then
stops with that reason.

A wrong password is tried once and not again with NTLM.

## 3. Add it to InfraLedger

As an admin:

1. **Stored logins > Add a login**, kind **Username and password**, with the username
   written as `infraledger@example.com`.
2. **Sources > Add a source > Active Directory**, with the name or address of a domain
   controller and that login.
3. With LDAPS, the next page may show a certificate that is not known. Compare its
   fingerprint with the one that this gives on the domain controller, then trust it:

   ```powershell
   Get-ChildItem Cert:\LocalMachine\My | ForEach-Object {
     $_.Subject
     [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($_.RawData)).Replace('-', ':')
   }
   ```

   The password is not sent before the certificate is trusted.
4. The page then lists what can be read and what cannot.

## What an ordinary user may not read

The source's page says how many of these there are. They are left out, and never taken
for deleted.

- **DNS records that someone added by hand** often show only their name. To read them,
  give the user the right **Read** on the zone and what is in it. For the zone
  `example.com`, on a domain controller:

  ```powershell
  dsacls "DC=example.com,CN=MicrosoftDNS,DC=DomainDnsZones,DC=example,DC=com" /I:T /G "EXAMPLE\infraledger:GR"
  ```

- **Password rules for some users or groups** (fine-grained password policies) are for
  administrators. The rules of the domain itself are always read. To read the others too:

  ```powershell
  dsacls "CN=Password Settings Container,CN=System,DC=example,DC=com" /I:T /G "EXAMPLE\infraledger:GR"
  ```

- **Group policies that Authenticated Users may not read.** The places they are linked to
  show that there is one. To read it, add the user under **Delegation** in Group Policy
  Management, with **Read**.

If the user loses the right to see an account, group or organisational unit altogether,
that looks the same as when it was deleted: it is shown as missing, and retired after 15 days.
When it can be seen again, it comes back with its history. Many at once wait until someone
confirms it.

## Who sees user accounts

Only editors and admins. For viewers there is no list of user accounts, no page of one,
and no trace of them in search, in the members of a group or in the history.

One exception: a group policy or a password rule can name an account, for example the one
that may sign in as a service, or that a drive mapping is for. Viewers see that name there.

Read about people are: name, login name, email, job title, department, description, group
memberships, the state of the account, and when the password was set and the account was
last used. Not read are phone numbers, addresses, pictures, and passwords in any form.

**Forget people after, in days**, on the source's form, deletes for good what is older
than that: the history of user accounts, who was a member of which group, and accounts
that were deleted before then. A new source has 30 filled in. One that was added before
0.2.2 keeps what it had. Left empty, all of it is kept. Backups and [exports](exports.md) you
made keep what is in them.

## Computers

A computer account and the machine it is for are one asset. InfraLedger suggests the pair
under **Duplicates** when the name or the address in DNS is the same, and an editor
decides. The machine stays, with what the directory says about it. See
[duplicates](duplicates.md).

- An account does not prove that a machine exists. A virtual machine that was deleted is
  retired, also when its account is still there.
- When the account is deleted, the machine stays in service. What the directory said about it
  goes after the same 15 days, or as soon as you join the machine to its next account.

## Group policies

Decoded are the security settings, the audit policy, settings kept in the registry
(administrative templates), scripts and Preferences. The registry settings have the names
they have in the registry, not the ones that the editor shows. Of everything else, such as
software installation and folder redirection, only the presence is recorded, as "Present,
not decoded", so a change inside it is not noticed.

Of Preferences, such as drive mappings and printers, each item is a setting with its
action, what is filled in, and whom it is for when it has item-level targeting. What is
longer than 400 characters is cut off.

A policy is no place for a password, but some have one. A registry setting whose name
sounds like a password is recorded without its value, unless its type in the registry is a
number. SNMP communities are left out, and so are the parameters of a script or program. Of
a password in Preferences, only that there is one is recorded. A password under a name that
does not sound like one is not recognised.

## Good to know

- Something that is deleted is shown as missing, and
  [retired after 15 days](devices.md#when-something-disappears) with the day it was first missed.
  The source has a setting for another number of days. Many at once wait until someone confirms it.
- DNS records made by hand are in the history. The ones that devices register themselves
  are shown as they are now, because they change all the time.
- When a password was set and when an account was last used are shown as they are now. The
  last use can be up to two weeks behind: domain controllers share it only that often.
- Zones that are kept in a file, and not in the directory, are not read.
- Built-in folders, such as `Computers`, are listed once something is in them.
- Two sources for two domain controllers of one domain describe the same accounts. One is
  enough.
