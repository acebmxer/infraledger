# Contributing

## What belongs in InfraLedger

InfraLedger documents IT infrastructure by itself and records what changes in it. New
features are welcome when they make it better at that. None may turn it into something else.
This goes for every idea, whoever it comes from.

An idea fits when the answer to each of these is yes:

- Does it help to record what is there, to see what changed, or to find, show or export that?
- Does it only read from the systems, and change nothing on them?
- Does it compare how things are now with how they were at the last read? InfraLedger does
  not collect logs or events, and is no SIEM.
- Is it still useful without someone watching it? It does not monitor systems or send alerts.

An example: a list of the accounts on a computer, and a line in the history when one is
removed, fits. A list of who signed in and when does not.

Not sure? Open a [feature request](https://github.com/acebmxer/infraledger/issues/new/choose)
before you write any code. See also [What it will not do](README.md#what-it-will-not-do).

## Development setup

Two packages for signing in with Kerberos are compiled when they are installed, and the tests start
a Kerberos server. PDF exports need the Pango libraries. On Debian or Ubuntu:

```bash
sudo apt-get install gcc libc6-dev libkrb5-dev krb5-kdc krb5-admin-server \
  libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0
```

With [uv](https://docs.astral.sh/uv/getting-started/installation/), which makes `.venv` with the
same versions of all packages as the image and CI have:

```bash
uv sync --locked --extra dev
```

The tests need a PostgreSQL server. They make a database of their own on it and
drop it afterwards:

```bash
docker run -d --name infraledger-test-db -p 127.0.0.1:5432:5432 \
  -e POSTGRES_USER=infraledger -e POSTGRES_PASSWORD=test postgres:18
export INFRALEDGER_TEST_DATABASE_URL=postgresql://infraledger:test@localhost/infraledger
```

The tests of Active Directory use a made-up domain in memory. `tests/test_samba.py` reads
a real one, and is skipped without it. This starts one with Samba, which takes about ten
seconds, and prints "the domain is ready" in its log:

```bash
docker build -t infraledger-samba tests/samba
docker run -d --name infraledger-samba --hostname dc1 infraledger-samba
export INFRALEDGER_TEST_SAMBA=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' infraledger-samba)
```

To run the whole stack from your copy, see [Try it](README.md#try-it).

**Packages.** `pyproject.toml` says which versions are allowed, and `uv.lock` which
exact ones go into the image, with their hashes. After every change to `pyproject.toml`, the
version of InfraLedger included, run `uv lock` and commit both files. CI and the image build stop
when they do not fit together. Newer versions come as a pull request from Dependabot.

**Database changes.** The tables are in `app/models.py`. Every change to them
needs a new file in `app/migrations/versions/`, numbered after the last one; a
test fails when the two differ. Never edit a migration that is already on
`main`: people's databases have run it.

## Before opening a pull request

The same checks CI runs:

```bash
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/python -m pytest
```

## Conventions

**Pull requests target `dev`.** `main` only moves when a release is merged.

**Update the CHANGELOG in the same pass.** Every user-facing change gets an
entry under `## [Unreleased]`, in the right subsection, newest first.
Repository plumbing (CI config, issue templates, editor settings) gets no
entry.

**Documentation ships with the code**, not after it.

**Nothing changes a scanned system.** InfraLedger only reads from the systems
it documents. Do not add code that writes to one. Each kind of system has a
module in `app/collectors/`, which only fetches; what that means for the records
is decided in `app/sync.py`.

**Never commit real infrastructure data.** Replace names, addresses, serial
numbers and users in samples, tests and screenshots with made-up ones.

## Commit messages

[Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`,
`docs:`, `test:`, `refactor:`, `chore:`.

## Branches and releases

Work happens on `dev` and reaches `main` through a pull request. The changelog
version section is part of the branch the pull request carries. Nobody makes a
release or a tag by hand: after the merge GitHub makes a **draft** release
`vX.Y.Z` with that section as its notes. Read it and publish it; publishing
creates the tag, and that starts the image build. It moves `:latest`, and also
`:beta` unless a newer version or a beta of one is already out. Without a dated
section for the version, or when it is already tagged, no draft is made.

To publish a beta, open **Actions > Publish beta (dev channel) > Run
workflow** with the `dev` branch selected. The title is required and must be the
exact tag, `vX.Y.Z-beta.N` (N is one above the last beta of that version); with
any other title the run stops before it builds and says which one it wants. It
pushes `:beta`, `:X.Y.Z-beta.N`
and `:dev-<short sha>` to GHCR, then creates a GitHub pre-release
`vX.Y.Z-beta.N` whose notes are the `[Unreleased]` section of the changelog.
N counts up per version, and the run stops once `vX.Y.Z` has been released
until the version in `pyproject.toml` is bumped, followed by `uv lock`.

Every day, a scan looks for holes that became known in the newest release and in the PostgreSQL
image. When **Scan published images** fails under **Actions**, one with a fix was found.

## Conduct and security

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).
Security problems are reported privately: see [SECURITY.md](SECURITY.md).
