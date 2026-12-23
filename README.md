# InfraLedger

[![CI](https://github.com/acebmxer/infraledger/actions/workflows/ci.yml/badge.svg)](https://github.com/acebmxer/infraledger/actions/workflows/ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Status: planning](https://img.shields.io/badge/status-planning-orange.svg)](#roadmap)

A self-hosted app that documents IT infrastructure by itself and records what
changes in it, for home labs and small or medium businesses.

**Status:** planning. There is no code yet and nothing to install.

## What it will do

- Keep track of hardware as it is added and removed, with install and removal
  dates and the details the devices report over SNMP, SSH and their APIs.
- Keep track of virtual infrastructure on XCP-ng through Xen Orchestra.
- Document a local Microsoft Active Directory: users, computers, group
  policies, DNS and related records.
- Update itself on a schedule, and let you edit by hand without waiting for a
  sync.
- Keep the history of every change. Things that disappear are marked as
  retired with a date, not deleted.
- Export all of it, or a part, to Excel and PDF.
- Show a rack view and a map of the network.

## What it will not do

- Change anything on the systems it reads.
- Monitor systems or send alerts.
- Cover hypervisors other than XCP-ng, or cloud services.

## Roadmap

1. Repository setup: licence, changelog, issue templates, CI. *(done)*
2. Proof tests: what read-only accounts can really read.
3. Core: sign-in and roles, manual records, history.
4. Xen Orchestra.
5. SNMP, SSH and network discovery.
6. Active Directory.
7. Excel and PDF exports.
8. Rack view and network map.
9. Vendor APIs.
10. First public release.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md). Pull requests target `dev`. Bugs and
ideas go in the [issues](https://github.com/acebmxer/infraledger/issues); to
report a security problem, see [SECURITY.md](SECURITY.md).

## License

[AGPL-3.0](LICENSE). If you offer a changed version to others, including over a
network, you must make its source available to them.
