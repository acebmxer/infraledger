# Windows over WinRM

WinRM is how Windows is managed over the network. InfraLedger uses it to ask Windows what it
knows about the computer, its hardware and its network. It starts no programs or scripts there
and changes nothing. Only [Docker on Windows](#docker-on-windows) is another matter, and has a login of
its own.

Tested with Windows Server 2022, alone and with virtual machines of Hyper-V that were off. Not
yet tried on Windows 10 or 11, on a member of a domain, or with virtual machines that run.

This is one of the ways to read a [device](devices.md). To read a whole domain with its users
and computers, see [Active Directory](active-directory.md).

## 1. Make a user that may only read

On the Windows computer, in a PowerShell window that was opened **as administrator**. This makes
the user and asks for its password, which may not contain the name:

```powershell
New-LocalUser infraledger -Password (Read-Host 'Password' -AsSecureString) -PasswordNeverExpires
```

An account of the domain works too, and is better: it can sign in with
[Kerberos](#kerberos-and-ntlm). Then leave this out, and write it as `EXAMPLE\infraledger` in the
first line below.

Then this, in the same window. It turns WinRM on and gives that user the right to ask
questions, and nothing else. It cannot start programs or open PowerShell with it:

```powershell
$user = 'infraledger'
$sid = (New-Object Security.Principal.NTAccount $user).Translate([Security.Principal.SecurityIdentifier])

# Turns WinRM on, which it is already on a server.
Set-Service WinRM -StartupType Automatic
Start-Service WinRM
if (-not (Get-ChildItem WSMan:\localhost\Listener | Where-Object Keys -contains 'Transport=HTTP')) {
    New-Item WSMan:\localhost\Listener -Transport HTTP -Address * -Force
}
Enable-NetFirewallRule -Name 'WINRM-HTTP-In-TCP*'

# The user may ask WinRM for what Windows knows, but not start anything with it.
function Allow($path) {
    $rules = (Get-Item $path).Value
    if ($rules -notlike "*$sid*") {
        Set-Item $path ($rules -replace '(D:[A-Z]*)\(', "`$1(A;;GR;;;$sid)(") -Force -WarningAction SilentlyContinue
    }
}
Allow 'WSMan:\localhost\Service\RootSDDL'
$part = Get-ChildItem 'WSMan:\localhost\Plugin\WMI Provider\Resources' | Where-Object {
    (Get-Item "$($_.PSPath)\ResourceUri").Value -eq 'http://schemas.microsoft.com/wbem/wsman/1/wmi'
}
$rule = Get-ChildItem "$($part.PSPath)\Security" | Select-Object -First 1
Allow "$($rule.PSPath)\Sddl"

# The user may read what Windows knows about its hardware and its network.
foreach ($space in 'root/cimv2', 'root/StandardCimv2') {
    $security = Get-WmiObject -Namespace $space -List -Class __SystemSecurity
    $found = $security.PSBase.InvokeMethod('GetSecurityDescriptor', $null, $null).Descriptor
    $who = ([WMIClass]'Win32_Trustee').CreateInstance()
    $bytes = New-Object byte[] $sid.BinaryLength
    $sid.GetBinaryForm($bytes, 0)
    $who.SID = $bytes
    $rule = ([WMIClass]'Win32_ACE').CreateInstance()
    $rule.AccessMask = 0x21
    $rule.AceFlags = 0
    $rule.AceType = 0
    $rule.Trustee = $who
    $found.DACL += $rule.PSObject.BaseObject
    $given = $security.PSBase.GetMethodParameters('SetSecurityDescriptor')
    $given.Descriptor = $found
    $security.PSBase.InvokeMethod('SetSecurityDescriptor', $given, $null).ReturnValue
}

Restart-Service WinRM
```

It prints `0` twice when it worked. Do not use `winrm quickconfig` or `Enable-PSRemoting` for
this: they also change what administrators may do over the network.

The user needs no group. If it is a member of none at all, that is right.

**For the virtual machines of Hyper-V**, also add it to this group:

```powershell
Add-LocalGroupMember -SID S-1-5-32-578 -Member infraledger
```

Windows has no right to only read those. The members of this group, **Hyper-V Administrators**,
may also change virtual machines. InfraLedger never does, but someone who steals the login
could.

**With an administrator** instead, it also reads the installed programs, updates, services,
scheduled tasks and the health of disks. Such a login can do anything on that computer, so decide whether that is worth
it.

## 2. Add it to InfraLedger

As an admin:

1. **Stored logins > Add a login**, kind **Username and password**. An account of a domain is
   written as `infraledger@example.com`.
2. **Sources > Add a source > Device**, with the address of the computer. If it is in a domain, use
   its whole name, such as `files01.example.com`. If it is a source already, choose **Edit** on its
   page.
3. Under **WinRM**, choose that login. The port is 5985, or 5986 for HTTPS.
4. The next page tries it. Over HTTPS it first shows the certificate, to compare and trust.

The firewall of Windows then has to let the server that InfraLedger runs on reach that port. To
allow only that one, with its address in place of `192.0.2.8`:

```powershell
Set-NetFirewallRule -Name 'WINRM-HTTP-In-TCP*' -RemoteAddress 192.0.2.8
```

### Kerberos and NTLM

A computer in a domain can check a sign-in in two ways. InfraLedger tries Kerberos first, which is
the safer one and also works where NTLM is turned off. It needs:

- **an account of the domain**, written as `infraledger@example.com`;
- **the name of the computer** as the address of the source, and not its IP address;
- **the DNS server of the domain** on the server that InfraLedger runs on. There, this has to name a
  domain controller, with your domain in place of `example.com`:

  ```bash
  nslookup -type=SRV _kerberos._tcp.example.com
  ```

- **port 88** of the domain controllers, open for that server;
- **the right date and time** on that server. A few minutes off is no problem.

Where that does not work, or the account is one of the computer itself, the sign-in is NTLM. **Test
connection** says which it was, and what was missing for Kerberos. To never use NTLM, choose **Only
Kerberos** under **Sign in with** on the form of the source. An account in the group Protected Users
can only use Kerberos.

A wrong password is tried once and not again with NTLM.

## What it shows

- Name, maker, model, serial number, version of Windows, when it was installed and last started.
- **Parts**: processors, memory modules, disks, network ports and graphics cards.
- **Networks** it is in, with their subnet.
- **Tables** on the device's page: drives with their free space, the state of the ports, roles of a
  server, shared folders, and with administrator rights the installed programs (under **Packages**),
  updates and services.
- **Accounts, services and scheduled tasks**, see [below](#accounts-services-and-scheduled-tasks).
- **In the history**: when the computer was restarted, when it got another version of Windows, and
  with administrator rights which programs and updates were installed or removed. See
  [software and restarts](ssh.md#software-and-restarts).
- **Virtual machines** of Hyper-V, each an asset of its own that runs on this computer:
  processors, memory, disks, network cards with their switch and VLAN, checkpoints and notes.
  While one runs, also its system and addresses. The history tells when one was switched on or
  off, and when a checkpoint was made or removed by hand. Those that Windows or a backup makes are
  only counted. A quick restart between two readings is not seen. Checkpoints have only been
  tried with made-up answers, not on a real Hyper-V.

## Accounts, services and scheduled tasks

The page of a computer lists these, and the history tells when one was added, removed or
changed. What is there at the first read is not written to the history. A change is seen at the
next read, so its time is that of the read.

- **Accounts** that the computer keeps itself, with who is an administrator, who may sign in with
  Remote Desktop, and which are turned off. Accounts and groups of a domain are listed when they
  have one of those rights here. Only someone who is in one of the two groups directly is seen,
  not who is in a group inside it. Passwords are never read. Only editors and admins see the
  accounts, also in the history and in exports. A domain controller has no accounts of its own:
  for those, see [Active Directory](active-directory.md).
- **Services**, with whether each starts by itself, and the account it runs as. This needs
  administrator rights.
- **Scheduled tasks**, with when each runs, as whom, and which program or script. This needs
  administrator rights. The options of a program are not kept, as those can hold a password. The
  three letters or digits behind **with options** only serve to notice that they changed.

Windows changes some things by itself, and those are left out: the tasks of its own updates and
licence, the time of day of its other tasks, and the copies of services that it makes for each
person who signs in. The lists of services and tasks also show the name of the account that each
runs as, to everyone who may see the computer.

## Docker on Windows

Windows does not know which containers Docker runs, so InfraLedger has to start the program `docker` on
that computer, with two commands that only list. **Windows lets only an administrator do that.** Whoever
steals this login can do anything on that computer. It is therefore a way of its own, which you only turn
on where you want it. The login that may only read, above, stays as it is.

**This has not been tried on a real Windows yet.** When it does not work on yours,
[send a sample](devices.md#send-a-sample).

1. **Stored logins > Add a login**, kind **Username and password**: a local administrator, or an account
   of the domain that is one on this computer.
2. On the page of the source, choose **Edit**, and that login under **Docker over WinRM**.

The [containers](containers.md) of Docker Desktop are only there while someone is signed in, because
Docker Desktop itself only runs then.

## Is it safe on port 5985?

Everything after the sign-in is encrypted, also without HTTPS, and the password itself is never
sent. With [Kerberos](#kerberos-and-ntlm), the computer also has to prove which one it is. With NTLM
it does not: someone who can pose as the computer gets an answer to guess the password from. Choose
**Only Kerberos** where it works. Otherwise use a long password that is used nowhere else, or HTTPS
on port 5986, where the certificate is checked first. Windows needs a certificate and a listener for that, which it does
not make by itself.

## When something disappears

- A computer that does not answer may just be off, so it is never retired by itself.
- A **virtual machine** that is no longer listed is shown as missing, and
  [retired after 15 days](devices.md#when-something-disappears). When the user loses the right to
  see them, they stay as they were.
