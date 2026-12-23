# Security policy

## Supported versions

There is no release yet. Once there is one, the latest release is supported,
and fixes go into the next release rather than being backported.

## Threat model

InfraLedger is being planned; the points below are what it is designed to do,
and this section is updated as each part is built.

**What it will hold.** Logins for the systems it reads and a detailed map of
the network, which makes it a target worth protecting. Stored logins are to be
encrypted with a key kept outside the database, and never shown, logged or
exported.

**What it will do on other systems.** Read only. It is meant to be given
accounts that cannot change anything.

**Where it will belong.** On a trusted management network, not exposed to the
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
