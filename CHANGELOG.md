# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

InfraLedger is a self-hosted app that documents IT infrastructure and records
what changes in it.

## [Unreleased]

### Added

- **Xen Orchestra.** Hosts, virtual machines, storage, networks and backup jobs
  are read with a token that can only read, and kept up to date as they change.
  Each source has a page with its last syncs, a "Sync now" button and a
  connection test, and the front page says when a source needs attention. See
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
  manage users and stored logins. Sign-ins are limited per address, and an
  activity log lists sign-ins and every change to users and stored logins.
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
