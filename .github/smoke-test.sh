#!/bin/sh
# Uses a freshly started stack the way a person would: makes the first account
# with the code from the log, adds an asset, restarts everything and looks for
# it again. Run from the folder with docker-compose.yml.
set -eu

base=${1:-https://localhost:8443}
jar=$(mktemp)
trap 'rm -f "$jar"' EXIT

fail() { echo "::error::$1"; exit 1; }
get() { curl -sSk -b "$jar" -c "$jar" "$base$1"; }
post() { # address, then name=value pairs; prints the status code
  url=$1; shift
  for pair in "$@"; do set -- "$@" --data-urlencode "$pair"; shift; done
  curl -sSk -o /dev/null -w '%{http_code}' -b "$jar" -c "$jar" "$@" "$base$url"
}
token() { get /account | sed -n 's/.*name="csrf" value="\([0-9a-f]*\)".*/\1/p' | head -n 1; }

for service in web worker; do
  uid=$(docker compose exec -T "$service" id -u)
  [ "$uid" != 0 ] || fail "$service runs as root"
done
[ -z "$(docker compose port db 5432 2>/dev/null | grep -v ':0$')" ] || fail "the database is published"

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
docker compose exec -T db pg_dump -U infraledger infraledger > /tmp/smoke-dump.sql
grep -q smoke-test-device /tmp/smoke-dump.sql || fail "the asset is not in the database"
! grep -q smoke-test-secret /tmp/smoke-dump.sql || fail "a stored login is readable in the database"
rm -f /tmp/smoke-dump.sql

# New containers, same volumes: what an update does.
docker compose down
docker compose up -d --wait --wait-timeout 120
get /changes | grep -q "Added as smoke-test-device" || fail "the history did not survive a restart"
get /logins | grep -q "Cannot be opened" && fail "the stored login did not survive a restart"
[ "$(docker compose logs web | grep -c 'setup code')" = 0 ] || fail "a setup code was offered again"
echo "installed, used and restarted"
