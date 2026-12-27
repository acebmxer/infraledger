# Backup and restore

A backup is two files: a copy of the database, and the key that opens the stored logins. It
can be made while InfraLedger runs, and restored on the same server or on another one.

Make one before every [update](updating.md).

Run every command here in the folder with your `docker-compose.yml`.

## Make a backup

```bash
mkdir -p -m 700 backup
docker compose exec -T db pg_dump -U infraledger -Fc infraledger > backup/infraledger.dump
docker compose exec -T web cat /keys/secret.key > backup/secret.key
cp docker-compose.yml backup/
```

If you have a `.env` file, copy that too: `cp .env backup/`.

- **`infraledger.dump`** has everything that is recorded: assets, history, users, sources, and
  the stored logins, encrypted. [Exports](exports.md) that were made in the last 24 hours are in it
  too.
- **`secret.key`** opens those logins. It never changes, so one copy is enough. Without it
  everything else can still be restored, but the stored logins have to be typed again, and
  codes from [authenticator apps](mfa.md) are not accepted any more: sign in with a security key,
  passkey or recovery code, then remove the app and add it again.

**Keep the two files in different places**, the key in a password manager for example. Whoever
has both can read the logins and make the codes of authenticator apps. The database alone is still a map of your network, so keep that
file private as well.

The commands ask nothing, so a scheduled job can run them. Each run replaces the files of the
one before: copy them to another computer, and keep more than one.

The passwords of the database and the certificate that InfraLedger made for itself are not in
the backup. A new server makes its own. If you use a certificate of your own, keep a copy of
its files.

## Restore

This replaces everything that is in InfraLedger now. If there is something in it that you may
want back, make a backup of that first, in another folder.

You need the same version of InfraLedger that made the backup, or a newer one. An older one
refuses to start and says so.

1. **On a new server**, install Docker, make a folder, and put the `docker-compose.yml` of the
   backup in it, with the `.env` file if there is one. On the same server, skip this step.
2. Put `infraledger.dump` and `secret.key` in a folder named `backup` there.
3. Stop InfraLedger, and start only the database:

   ```bash
   docker compose stop web worker
   docker compose up -d --wait db
   ```

4. Replace the database with an empty one, and fill it:

   ```bash
   docker compose exec -T db dropdb -U infraledger --maintenance-db=postgres --if-exists --force infraledger
   docker compose exec -T db createdb -U infraledger --maintenance-db=postgres infraledger
   docker compose exec -T db pg_restore -U infraledger -d infraledger --no-privileges --single-transaction < backup/infraledger.dump
   ```

   The last one says nothing when it worked. `--no-privileges` leaves out who may do what in the
   database: that is set again at the start in step 6, also for a backup of an older version. When it gives an error, nothing was filled in: do
   this step again with another copy of the file.
5. Put the key back. Without the file, skip this step:

   ```bash
   docker compose run --rm -T setup sh -c 'rm -f /keys/new; umask 277; cat > /keys/new && test -s /keys/new && mv -f /keys/new /keys/secret.key' < backup/secret.key
   ```

6. Start everything:

   ```bash
   docker compose up -d --wait
   ```

Sign in with an account from the backup. A security key or passkey works only if InfraLedger is
opened by the same name as before; under another name, use an app or a recovery code. **Stored logins** marks a login with **Cannot be
opened** when the key is not the one it was stored with. The sources are read again by
themselves, and what changed since the backup is recorded with the date of that reading.

**Is the old server still running?** Stop it with `docker compose down`, or both read your
devices.

## Try it once

A backup that was never restored is a guess. Restore yours on another computer with Docker once,
sign in, and look at **Stored logins**. To keep that copy from reading your devices, disconnect
it from the network before step 6. Afterwards, `docker compose down -v` on **that** computer
deletes the copy, with everything in it.
