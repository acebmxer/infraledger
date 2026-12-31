#!/bin/sh
# Makes the domain ad.example.test, starts it and puts something of everything in it.
# The file /ready appears when that is done.
# shellcheck disable=SC2086 # $login is several words on purpose
set -eu

admin=Lab-Admin-2026x
base=DC=ad,DC=example,DC=test
db=/var/lib/samba/private/sam.ldb

# Without extra rights, a container cannot write the attribute that holds Windows
# permissions on files, so it is kept in one that anybody may write.
samba-tool domain provision --realm=AD.EXAMPLE.TEST --domain=EXAMPLE --host-name=dc1 \
    --server-role=dc --dns-backend=SAMBA_INTERNAL --adminpass="$admin" \
    --option="acl_xattr:security_acl_name = user.NTACL" \
    --option="ldap server require strong auth = yes" \
    --option="dns forwarder = 127.0.0.1" >/dev/null

samba --foreground --no-process-group --debug-stdout --debuglevel=1 &
server=$!
login="-U Administrator%$admin"
n=0
until samba-tool dns zonelist 127.0.0.1 $login >/dev/null 2>&1; do
    n=$((n + 1))
    [ "$n" -lt 60 ] || {
        echo "the domain did not start"; exit 1
    }
    sleep 1
done

# What InfraLedger signs in as: a user like any other.
samba-tool user create infraledger Rd-Example-2026x --description="Reads the domain" >/dev/null
samba-tool user setexpiry infraledger --noexpiry >/dev/null

samba-tool ou add "OU=Staff,$base" --description="People who work here" >/dev/null
samba-tool ou add "OU=Sales\\, North,OU=Staff,$base" >/dev/null
samba-tool ou add "OU=Servers,$base" >/dev/null
samba-tool user create alice Us-Example-2026x --given-name=Alice --surname=Jansen \
    --mail-address=alice@example.test --job-title=Engineer --department=IT --userou="OU=Staff" >/dev/null
samba-tool user create bob Us-Example-2026x --given-name=Bob --surname="Müller" \
    --userou="OU=Sales\\, North,OU=Staff" >/dev/null
samba-tool user create old Us-Example-2026x --userou="OU=Staff" --description="Left in 2020" >/dev/null
samba-tool user disable old >/dev/null
samba-tool group add Engineers --groupou="OU=Staff" --description="All engineers" >/dev/null
samba-tool group add "File Access" --groupou="OU=Staff" --group-scope=Domain >/dev/null
samba-tool group add Newsletter --groupou="OU=Staff" --group-type=Distribution --group-scope=Universal >/dev/null
samba-tool group addmembers Engineers alice,bob >/dev/null
samba-tool group addmembers "File Access" Engineers >/dev/null
samba-tool group addmembers "Domain Admins" alice >/dev/null
samba-tool computer create FILES01 --computerou="OU=Servers" >/dev/null
samba-tool computer create DESK07 >/dev/null
ldbmodify -H "$db" >/dev/null <<EOF
dn: CN=FILES01,OU=Servers,$base
changetype: modify
replace: dNSHostName
dNSHostName: files01.ad.example.test
-
replace: operatingSystem
operatingSystem: Windows Server 2022 Standard
-
replace: operatingSystemVersion
operatingSystemVersion: 10.0 (20348)

dn: CN=Engineers,OU=Staff,$base
changetype: modify
replace: managedBy
managedBy: CN=Alice Jansen,OU=Staff,$base

dn: OU=Sales\\, North,OU=Staff,$base
changetype: modify
replace: gPOptions
gPOptions: 1
EOF
samba-tool sites create Branch >/dev/null
samba-tool sites subnet create 192.0.2.0/24 Branch >/dev/null

dns() { samba-tool dns "$@" $login >/dev/null; }
dns zonecreate 127.0.0.1 2.0.192.in-addr.arpa
dns add 127.0.0.1 2.0.192.in-addr.arpa 20 PTR files01.ad.example.test
dns add 127.0.0.1 ad.example.test intranet CNAME files01.ad.example.test
dns add 127.0.0.1 ad.example.test files01 A 192.0.2.20
dns add 127.0.0.1 ad.example.test files01 AAAA 2001:db8::20
dns add 127.0.0.1 ad.example.test @ MX "mail.example.test 10"
dns add 127.0.0.1 ad.example.test @ TXT '"v=spf1 -all"'
dns add 127.0.0.1 ad.example.test _sip._tcp SRV "files01.ad.example.test 5060 5 10"

gpo() { samba-tool gpo "$@" -H ldap://127.0.0.1 $login; }
id=$(gpo create "Desktop settings" | sed -n "s/.*\({[0-9A-Fa-f-]*}\).*/\1/p")
gpo setlink "OU=Staff,$base" "$id" --enforce >/dev/null
hidden=$(gpo create "Sales only" | sed -n "s/.*\({[0-9A-Fa-f-]*}\).*/\1/p")
gpo setlink "OU=Staff,$base" "$hidden" --disable >/dev/null
cat >/tmp/policies.json <<'EOF'
[
  {"keyname": "Software\\Policies\\Microsoft\\Windows\\Personalization",
   "valuename": "NoLockScreen", "class": "MACHINE", "type": "REG_DWORD", "data": 1},
  {"keyname": "Software\\Policies\\Example",
   "valuename": "Banner", "class": "USER", "type": "REG_SZ", "data": "Welcome"}
]
EOF
gpo load "$id" --content=/tmp/policies.json >/dev/null
gpo manage security set "$id" MinimumPasswordLength 12 >/dev/null
printf '@echo off\r\n' >/tmp/hello.cmd
gpo manage scripts startup add "$id" /tmp/hello.cmd >/dev/null

touch /ready
echo "the domain is ready"
wait "$server"
