# Containers of Docker and Podman

InfraLedger can list the containers, images, networks and volumes of a computer with Docker or
Podman, over the API of Docker. It only reads.

Tested with Docker 26.1 behind the proxy below. Not yet tried with Podman.

This is one of the ways to read a [device](devices.md). It tells little about the computer
itself, so combine it with [SSH](ssh.md).

## 1. Put a proxy in front

**Never open the API of Docker itself to the network.** Whoever reaches it controls the whole
computer, and it has no users that may only read. A small proxy in front of it lets only the
questions through that InfraLedger asks. On the computer with Docker, save this as
`docker-compose.yml` in a folder of its own, with the computer's own address in place of
`192.0.2.20`:

```yaml
services:
  docker-proxy:
    image: tecnativa/docker-socket-proxy
    restart: unless-stopped
    environment:
      INFO: 1
      CONTAINERS: 1
      IMAGES: 1
      NETWORKS: 1
      VOLUMES: 1
      POST: 0
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    ports:
      - "192.0.2.20:2375:2375"
```

```bash
docker compose up -d
```

`POST: 0` is what stops every change. For Podman, use its own socket in place of the first path:
`/run/podman/podman.sock`.

What the proxy answers is **not encrypted and needs no login**. It includes how each container was
started, which can have passwords in it. InfraLedger does not keep those, but anyone else who can
reach the port can read them. So let only the server that InfraLedger runs on reach it, with a
firewall in the network or a separate network for this. A firewall on the computer itself, such
as ufw, does not stop ports that Docker opens.

To have it encrypted and with a password, put a reverse proxy with HTTPS and a login in front of
it, and leave out `ports` above.

## 2. Add it to InfraLedger

As an admin:

1. **Sources > Add a source > Device**, with the address of the computer. If it is a source
   already, choose **Edit** on its page.
2. Under **Docker API**, choose **Without a login**. Behind a reverse proxy with a login, choose a
   stored login of the kind **Username and password** instead, and fill in its port.
   Every port except 2375 is read over HTTPS.
3. The next page tries it, and says how many of each it found.

## What it shows

On the page of the computer, as of the last reading and without history:

- **Containers**: image, state, the ports that are open to the outside, the Compose project, and
  when it was made.
- **Images** with their size, **networks** with their range, and **volumes**.

Settings, commands and labels of containers are not kept, because passwords are often in them.
