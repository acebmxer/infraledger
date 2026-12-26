# Updating

InfraLedger tells admins when a new version is out. It does not install it: you run two commands
on the machine that InfraLedger is installed on.

## Update

1. Read the release notes, under **Updates** in the menu.
2. Make a [backup](backup.md). An update can change the database, and an older version cannot
   use it after that. The backup is the only way back.
3. In the folder with your `docker-compose.yml`:

   ```bash
   docker compose pull
   docker compose up -d --wait
   ```

InfraLedger is away for a moment while it starts again. It brings the database up to date by
itself. Assets, history, users, sources and stored logins stay as they are.

If you built InfraLedger from the source, the commands are these instead:

```bash
git pull
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build --wait
```

## Check where the image comes from

Images from 0.2.0-beta.3 on are signed. The signature says that GitHub built the image from the
code of InfraLedger, and that nobody changed it since. Checking it is optional, and needs the
[GitHub CLI](https://cli.github.com), signed in to any GitHub account with `gh auth login`:

```bash
gh attestation verify oci://ghcr.io/acebmxer/infraledger:latest --repo acebmxer/infraledger
```

It checks the image as it is on GitHub now: do it just before `docker compose pull`, and with
your own tag in place of `latest` if you use another one. When it reports an error, do not update.

## Take over the new docker-compose.yml

An update never changes your `docker-compose.yml`, and InfraLedger keeps working with the one you
have. The one of 0.2.0 protects more:

- The web pages and the worker no longer have the main password of the database. Their own account
  cannot change the history or turn off its protection.
- The database runs without extra rights, on a read-only file system.
- The web pages can read the key for the stored logins, but not replace it.

To move to it, update to 0.2.0 or newer first. Then, in the same folder:

1. Make a [backup](backup.md).
2. Keep the old file, and get the new one:

   ```bash
   cp docker-compose.yml docker-compose.old.yml
   curl -fL -o docker-compose.yml https://raw.githubusercontent.com/acebmxer/infraledger/main/docker-compose.yml.example
   ```

   With a beta, use `dev` in place of `main` in that address.
3. Put your own settings from the old file in the new one, such as `INFRALEDGER_HOSTNAME`,
   `INFRALEDGER_TLS` and the port.
4. Start it:

   ```bash
   docker compose up -d --wait
   ```

Everything that is recorded stays, and so does the certificate, so browsers do not warn again. If
it does not start, `docker compose logs` says why. To go back, put the old file back under its own
name and give the last command again.

## Which version you get

`INFRALEDGER_TAG` in the file `.env`, beside `docker-compose.yml`, says which versions the
commands get. Change it before you run them.

- `INFRALEDGER_TAG=latest`, or no such line: the newest full release.
- `INFRALEDGER_TAG=beta`: the newest version, betas included. When a full release comes out that
  is newer than the last beta, you get that, and later the next beta. You can leave this as it is.
- `INFRALEDGER_TAG=0.2.1`, for example: always that version, until you change it.

Go from a beta only to a version that is newer, not back to an older one.

## The daily check

Once a day InfraLedger asks GitHub for its list of releases, at `api.github.com`. It sends nothing
about you, your network or your installation. When there is a newer version, admins see a badge at
the top of every page, and **Updates** has the release notes. Others see nothing of it.

On the page **Updates**, an admin can choose:

- **Look for a new version once a day.** When this is off, InfraLedger does not contact GitHub.
- **Include beta versions.** Betas are for trying what comes next, and can have more mistakes in
  them. Without this you only hear of full releases. Until you choose, it is on while you run a
  beta and off while you run a full release, so turn it on yourself if you follow the betas.

Without internet access nothing breaks. The page then says that the last check did not work, and
the next one is a day later. If the machine reaches the internet through a proxy, set
`HTTPS_PROXY` under `environment` of the worker, in `docker-compose.yml`.
