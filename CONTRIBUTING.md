# Contributing

## Development setup

```bash
python3 -m venv .venv
.venv/bin/pip install ruff
```

The app's own dependencies are added to this section with the first code.

## Before opening a pull request

The same checks CI runs:

```bash
.venv/bin/ruff check .
.venv/bin/ruff format --check .
```

## Conventions

**Pull requests target `dev`.** `main` only moves when a release is merged.

**Update the CHANGELOG in the same pass.** Every user-facing change gets an
entry under `## [Unreleased]`, in the right subsection, newest first.
Repository plumbing (CI config, issue templates, editor settings) gets no
entry.

**Documentation ships with the code**, not after it.

**Nothing changes a scanned system.** InfraLedger only reads from the systems
it documents. Do not add code that writes to one.

**Never commit real infrastructure data.** Replace names, addresses, serial
numbers and users in samples, tests and screenshots with made-up ones.

## Commit messages

[Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`,
`docs:`, `test:`, `refactor:`, `chore:`.

## Branches and releases

Work happens on `dev` and reaches `main` through a pull request. The changelog
version section is part of the branch the pull request carries. The tag is
created on `main` after the merge, by publishing a release on GitHub, and that
starts the image build.

To publish a beta, open **Actions > Publish beta (dev channel) > Run
workflow** with the `dev` branch selected. It pushes `:beta`, `:X.Y.Z-beta.N`
and `:dev-<short sha>` to GHCR, then creates a GitHub pre-release
`vX.Y.Z-beta.N` whose notes are the `[Unreleased]` section of the changelog.
N counts up per version, and the run stops once `vX.Y.Z` has been released
until the version in `pyproject.toml` is bumped. It also stops while
`pyproject.toml` or the `Dockerfile` does not exist yet.

## Conduct and security

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).
Security problems are reported privately: see [SECURITY.md](SECURITY.md).
