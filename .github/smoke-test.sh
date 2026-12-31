#!/bin/sh
# Uses a freshly started stack the way a person would: makes the first account
# with the code from the log, adds an asset, restarts everything and looks for
# it again, then restores a backup in an empty install. Run from the folder with
# docker-compose.yml, on a fresh stack only: it deletes the volumes.
set -eu

base=${1:-https://localhost:8443}
jar=$(mktemp)
backup=$(mktemp -d)
trap 'rm -rf "$jar" "$backup"' EXIT

fail() {
    echo "::error::$1"; exit 1
}
get() { curl -sSk -b "$jar" -c "$jar" "$base$1"; }
post() { # address, then name=value pairs; prints the status code
    url=$1; shift
    for pair in "$@"; do
        set -- "$@" --data-urlencode "$pair"; shift
    done
    curl -sSk -o /dev/null -w '%{http_code}' -b "$jar" -c "$jar" "$@" "$base$url"
}
token() { get /account | sed -n 's/.*name="csrf" value="\([0-9a-f]*\)".*/\1/p' | head -n 1; }

as_app() { # one statement, with the account that the app has in the database
    docker compose exec -T web python -c '
import sys
from app.config import load_settings
from app.db import make_engine
with make_engine(load_settings().database_url).begin() as conn:
    conn.exec_driver_sql(sys.argv[1])' "$1" 2>/dev/null
}

for service in web worker; do
    uid=$(docker compose exec -T "$service" id -u)
    [ "$uid" != 0 ] || fail "$service runs as root"
    ! docker compose exec -T "$service" test -e /dbpass/password \
        || fail "$service has the main password of the database"
    ! docker compose exec -T "$service" touch /keys/x 2>/dev/null \
        || fail "$service can write beside the key"
done
! docker compose exec -T db touch /x 2>/dev/null || fail "the database can write in its image"
docker compose exec -T db grep -q "NoNewPrivs:.*1" /proc/1/status \
    || fail "the database can gain rights"
! docker compose port db 5432 2>/dev/null | grep -qv ':0$' || fail "the database is published"

code=$(docker compose logs web | sed -n 's/.*setup code: \([0-9a-f]*\).*/\1/p' | tail -n 1)
[ -n "$code" ] || fail "no setup code in the log"
password=smoke-test-password
[ "$(post /setup code=wrong username=admin password=$password password_again=$password)" = 401 ] \
    || fail "a wrong setup code was accepted"
[ "$(post /setup "code=$code" username=admin password=$password password_again=$password)" = 303 ] \
    || fail "the first account could not be made"
[ "$(post /assets/new "csrf=$(token)" kind=device name=smoke-test-device)" = 303 ] \
    || fail "the asset could not be added"
[ "$(post /logins/new "csrf=$(token)" kind=token name=smoke token=smoke-test-secret)" = 303 ] \
    || fail "the login could not be stored"
for format in excel pdf; do
    [ "$(post /export "csrf=$(token)" what=all format=$format)" = 200 ] \
        || fail "the $format export could not be made"
done
docker compose exec -T db pg_dump -U infraledger infraledger >/tmp/smoke-dump.sql
grep -q smoke-test-device /tmp/smoke-dump.sql || fail "the asset is not in the database"
! grep -q smoke-test-secret /tmp/smoke-dump.sql || fail "a stored login is readable in the database"
rm -f /tmp/smoke-dump.sql

# New containers, same volumes: what an update does.
docker compose down
docker compose up -d --wait --wait-timeout 120
get /changes | grep -q "Added as smoke-test-device" || fail "the history did not survive a restart"
get /logins | grep -q "Cannot be opened" && fail "the stored login did not survive a restart"
[ "$(docker compose logs web | grep -c 'setup code')" = 0 ] || fail "a setup code was offered again"

# Backup and restore, with the commands of docs/backup.md.
docker compose exec -T db pg_dump -U infraledger -Fc infraledger >"$backup/infraledger.dump"
docker compose exec -T web cat /keys/secret.key >"$backup/secret.key"
docker compose down -v
docker compose up -d --wait db
docker compose exec -T db dropdb -U infraledger --maintenance-db=postgres --if-exists --force infraledger
docker compose exec -T db createdb -U infraledger --maintenance-db=postgres infraledger
docker compose exec -T db pg_restore -U infraledger -d infraledger --no-privileges --single-transaction \
    <"$backup/infraledger.dump"
docker compose run --rm -T setup sh -c 'rm -f /keys/new; umask 277; cat > /keys/new && test -s /keys/new && mv -f /keys/new /keys/secret.key' \
    <"$backup/secret.key"
docker compose up -d --wait --wait-timeout 120
: >"$jar"
[ "$(post /login username=admin password=$password)" = 303 ] || fail "nobody can sign in after a restore"
get /changes | grep -q "Added as smoke-test-device" || fail "the history is not in the restored backup"
logins=$(get /logins)
echo "$logins" | grep -q smoke || fail "the stored login is not in the restored backup"
! echo "$logins" | grep -q "Cannot be opened" || fail "the restored key does not open the stored login"
! docker compose exec -T db psql -U infraledger -c "DELETE FROM changes" 2>/dev/null \
    || fail "the history can be deleted after a restore"
as_app "SELECT 1" || fail "the app has no account in the restored database"
for statement in "UPDATE changes SET actor = 'x'" "UPDATE assets SET kind = 'ad_user'" \
    "ALTER TABLE changes DISABLE TRIGGER changes_append_only" \
    "CREATE TEMPORARY TABLE assets (id bigint, kind text)"; do
    ! as_app "$statement" || fail "the app may do this after a restore: $statement"
done
echo "installed, used, restarted and restored"
