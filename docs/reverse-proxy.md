# Behind a reverse proxy

A reverse proxy is a web server in front of others: it answers at a name such as
`https://infraledger.example.com`, with a certificate that browsers trust, and passes everything on
to InfraLedger. The warning about the certificate is gone then, and
[security keys and passkeys](mfa.md#what-security-keys-and-passkeys-need) work.

This guide is for any reverse proxy. It was followed with nginx, Caddy and Traefik, in each of the
three places below, and has an [example](#examples) for each. InfraLedger needs a name of its own:
it does not work in a folder of another site, such as `https://example.com/infraledger/`.

What you change is in `docker-compose.yml`. After each change, in the same folder:

```bash
docker compose up -d --wait
```

In this guide, `192.0.2.10` is the server with InfraLedger and `192.0.2.20` another one with the
proxy. Fill in your own addresses and name.

## 1. Choose how the proxy reaches InfraLedger

There are two ways, and the proxy has to be told the same one:

| `INFRALEDGER_TLS` | The proxy asks at | Use it when |
| --- | --- | --- |
| `"proxy"` | `http://…:8443` | the proxy is on the same server |
| `"self"` (the default) | `https://…:8443` | the proxy is on another server, so that passwords do not cross the network unencrypted |

With `"proxy"`, InfraLedger itself answers without encryption, so nothing but the proxy may reach
it. Now follow the part for the place where your proxy runs.

### In a container on the same server

Give the two a Docker network together. InfraLedger then needs no port on the server at all.

1. Make the network, unless your proxy has one for this already:

   ```bash
   docker network create proxy
   ```

2. Put the container of the proxy in it, in the way you set that one up.
3. In InfraLedger's `docker-compose.yml`, set `INFRALEDGER_TLS: "proxy"`.
4. Under `web`, take out `ports` with the line `- "8443:8443"`, and put this in its place:

   ```yaml
       networks:
         default:
         proxy:
           aliases:
             - infraledger
   ```

5. At the end of the file, add:

   ```yaml
   networks:
     proxy:
       external: true
   ```

The proxy asks at `http://infraledger:8443`.

If the proxy cannot be in a network with InfraLedger, let it ask at `https://192.0.2.10:8443`, the
address of the server, and leave `ports` and `INFRALEDGER_TLS` as they are.

### Installed on the same server

1. Set `INFRALEDGER_TLS: "proxy"`.
2. Under `ports` of `web`, change `"8443:8443"` to `"127.0.0.1:8443:8443"`. Only programs on the
   server itself can reach it then.

The proxy asks at `http://127.0.0.1:8443`.

### On another server

Leave `INFRALEDGER_TLS` at `"self"` and `ports` as it is. The proxy asks at
`https://192.0.2.10:8443`.

InfraLedger's own certificate is not one that the proxy trusts. nginx does not mind, unless you tell
it to check. Caddy and Traefik refuse it until they are given a copy. To have it checked:

1. Set `INFRALEDGER_HOSTNAME` to the name you open InfraLedger with, and start it with that.
2. Copy the certificate out, and take the file to the server with the proxy:

   ```bash
   docker compose cp web:/cert/tls.crt infraledger.crt
   ```

InfraLedger makes a new certificate when you change `INFRALEDGER_HOSTNAME`, and every two years or
so. The proxy then needs the new one.

Others can still open port 8443 without the proxy. They get the same sign-in page, encrypted, with
the same limit on wrong passwords. If the proxy asks for a login of its own, or lets in only some
addresses, close the port for all others. A firewall in front of the server can do that. One on the
server itself, such as ufw, usually does not stop ports of Docker. This does, until the server is
restarted, so add it to what runs at its start, after Docker:

```bash
sudo iptables -I DOCKER-USER -p tcp -m conntrack --ctdir ORIGINAL --ctorigdstport 8443 ! -s 192.0.2.20 -j DROP
```

## 2. What the proxy passes on

- **`X-Forwarded-For`**, with the address of the visitor. Caddy and Traefik send it by themselves,
  nginx has to be told.
- **Time.** A connection test can take up to 15 minutes, and a proxy that stops waiting before that
  shows an error page. nginx waits for one minute, unless you give it longer. Caddy and Traefik wait.
- `Host` and `X-Forwarded-Proto` as the visitor sent them, which most do by themselves. The
  examples have them.

Nothing else is needed: no WebSockets, and no large uploads.

## 3. Tell InfraLedger which proxy to believe

InfraLedger takes the address of a visitor from a proxy only when you name that proxy. Until then
every visitor seems to come from the proxy: the activity log shows its address for everyone, and
five wrong passwords by one person keep everyone out for 15 minutes.

Take the `#` away before `INFRALEDGER_TRUSTED_PROXIES`, and fill in what fits:

- **In a container, in a network with InfraLedger:** the range of that network. The address of the
  container itself can change when it starts again.

  ```bash
  docker network inspect proxy -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}'
  ```

- **On the same server in any other way**, installed on it or in a container that asks at the
  address of the server: the gateway of InfraLedger's own network.

  ```bash
  docker inspect $(docker compose ps -q web) -f '{{range .NetworkSettings.Networks}}{{.Gateway}} {{end}}'
  ```

  It can change after `docker compose down`, so look again after that.
- **On another server:** the address of that server.

For example:

```yaml
  INFRALEDGER_TRUSTED_PROXIES: "172.18.0.1"
```

With more than one, such as a proxy behind another proxy, put commas between them. Do not fill in
`*`, or a range that visitors are in: whoever is named here can claim to be at any address, and so
get around the limit on wrong passwords.

## 4. Check that it works

1. Open InfraLedger at its name, and sign in. The browser does not warn about the certificate.
2. Open **Activity log**, as an admin. The newest line has the address of your own computer, not
   that of the proxy.
3. From another computer, open port 8443 of the server without the proxy. If you closed it, nothing
   answers.

When it does not:

- **502, or "Bad gateway"**, and with Traefik also 500: the proxy does not get an answer. Most
  often one of the two uses HTTPS and the other does not: compare `INFRALEDGER_TLS` with `http://`
  or `https://` in the proxy. It can also be that the proxy does not trust the certificate, that the
  two have no network together, or that InfraLedger is still starting: `docker compose ps` says so.
- **502 after an update of InfraLedger, with nginx in a container:** nginx keeps the address that it
  found at its own start. Restart nginx, and use the lines with `resolver` below.
- **504, or "Gateway timeout":** the proxy stopped waiting. Give it more time, see step 2.
- **The activity log has the same address for everyone:** that is the address to fill in at
  `INFRALEDGER_TRUSTED_PROXIES`. If it is there already, the proxy does not send
  `X-Forwarded-For`, or InfraLedger was not started again after the change.
- **"Too many failed tries" for everyone at once:** the same cause.
- **The sign-in page comes back after the right password:** you opened InfraLedger with `http://`
  while `INFRALEDGER_TLS` is `"proxy"`. A browser keeps you signed in only over HTTPS. Open it at
  the proxy, with `https://`.

## Examples

They are for a proxy that is installed on the same server. What differs in the other places is
below each one.

### nginx

```nginx
server {
    listen 443 ssl;
    server_name infraledger.example.com;
    ssl_certificate     /etc/nginx/certs/fullchain.pem;
    ssl_certificate_key /etc/nginx/certs/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8443;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 16m;
    }
}
```

In a container, take these three lines in place of `proxy_pass`:

```nginx
        resolver 127.0.0.11 valid=10s;
        set $infraledger infraledger;
        proxy_pass http://$infraledger:8443;
```

On another server, take these. Without the last four, the connection is encrypted, but nginx does
not check that it is InfraLedger that answers:

```nginx
        proxy_pass https://192.0.2.10:8443;
        proxy_ssl_trusted_certificate /etc/nginx/certs/infraledger.crt;
        proxy_ssl_verify on;
        proxy_ssl_name infraledger.example.com;
        proxy_ssl_server_name on;
```

### Caddy

```caddyfile
infraledger.example.com {
    reverse_proxy 127.0.0.1:8443
}
```

Caddy gets a certificate by itself when the name can be reached from the internet. For one that you
have already, add `tls /etc/caddy/fullchain.pem /etc/caddy/privkey.pem` above `reverse_proxy`.

In a container, the address is `infraledger:8443`. On another server:

```caddyfile
    reverse_proxy https://192.0.2.10:8443 {
        header_up Host {hostport}
        transport http {
            tls_trust_pool file /etc/caddy/infraledger.crt
            tls_server_name infraledger.example.com
        }
    }
```

### Traefik

In a file for its file provider. `websecure` is the name of the entry point for HTTPS in your
Traefik:

```yaml
http:
  routers:
    infraledger:
      rule: "Host(`infraledger.example.com`)"
      entryPoints: [websecure]
      service: infraledger
      tls: {}
  services:
    infraledger:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:8443"
```

The certificate comes from what your Traefik uses already. With a certificate resolver, name it
under `tls`, as `certResolver`.

In a container that reads the labels of others, no file is needed. Add this under `web` in
InfraLedger's `docker-compose.yml`:

```yaml
    labels:
      - "traefik.enable=true"
      - "traefik.docker.network=proxy"
      - "traefik.http.routers.infraledger.rule=Host(`infraledger.example.com`)"
      - "traefik.http.routers.infraledger.entrypoints=websecure"
      - "traefik.http.routers.infraledger.tls=true"
      - "traefik.http.services.infraledger.loadbalancer.server.port=8443"
```

On another server, the end of the file is this instead:

```yaml
  services:
    infraledger:
      loadBalancer:
        serversTransport: infraledger
        servers:
          - url: "https://192.0.2.10:8443"
  serversTransports:
    infraledger:
      serverName: "infraledger.example.com"
      rootCAs:
        - /etc/traefik/infraledger.crt
```
