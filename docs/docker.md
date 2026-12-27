# Containers over the API of Docker

InfraLedger can list the [containers](containers.md), images, networks and volumes of a computer with
Docker or Podman, over the API of Docker. It only reads.

Tested with Docker 26.1 and 29.10, and with Podman 5.4, behind the proxy below.

This is one of the ways to read a [device](devices.md). It tells little about the computer
itself, so combine it with [SSH](ssh.md). For the containers alone,
[SSH does the same](ssh.md#containers) and opens no port.

## 1. Put a proxy in front

**Never open the API of Docker itself to the network.** Whoever reaches it controls the whole
computer, and it has no users that may only read. A small proxy in front of it lets only the
questions through that InfraLedger asks, and only from the server that InfraLedger runs on.

On the computer with Docker, look up the number of the group `docker`:

```bash
getent group docker
```

It is the number in the answer, such as `989` in `docker:x:989:`. Then save this as
`docker-compose.yml` in a folder of its own, and change three things: that number, the address of the
server that **InfraLedger** runs on in place of `192.0.2.8`, and the address of **this computer** in
place of `192.0.2.20`:

```yaml
services:
  docker-proxy:
    image: wollomatic/socket-proxy:1
    restart: unless-stopped
    user: "65534:989"
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges]
    command:
      - "-listenip=0.0.0.0"
      - "-allowfrom=192.0.2.8"
      - "-allowGET=/(info|containers/json|images/json|networks|volumes)"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    ports:
      - "192.0.2.20:2375:2375"
```

```bash
docker compose up -d
```

For Podman, use `user: "0:0"`, and `/run/podman/podman.sock` in place of the first path. Turn that on
with `systemctl enable --now podman.socket`. These are the containers of root. Those of a single user
are read over [SSH](ssh.md#containers).

The proxy refuses every question that is not in the list, and everything that would change something.
What it answers is **not encrypted and needs no login**, and says how each container was started, which
can have passwords in it. InfraLedger does not keep those. Only the address behind `-allowfrom` gets an
answer. Do not leave it out, and do not put a whole network there.

To have it encrypted and with a password, put a reverse proxy with HTTPS and a login in front of
it, with the address of that one behind `-allowfrom`, and leave out `ports` above.

### If you have the proxy of an older guide

Until 0.2.2 this guide used `tecnativa/docker-socket-proxy`. It keeps working, and nothing changes in
InfraLedger. But it answers everyone who can reach the port, and also gives out the settings and the
logs of every container, with the passwords in them. To replace it, put the file above in place of the
old one and start it with the same command.

## 2. Add it to InfraLedger

As an admin:

1. **Sources > Add a source > Device**, with the address of the computer. If it is a source
   already, choose **Edit** on its page.
2. Under **Docker API**, choose **Without a login**. Behind a reverse proxy with a login, choose a
   stored login of the kind **Username and password** instead, and fill in its port.
   Every port except 2375 is read over HTTPS.
3. The next page tries it, and says how many of each it found.

When it says that the proxy has to allow this server, `docker compose logs` in the folder of the
proxy shows from which address the question came. That is the one to put behind `-allowfrom`. It can be
another than you expect when InfraLedger runs on the same computer.

## What it shows

- **Containers**, each with a page and a history of its own. See [containers](containers.md).
- On the page of the computer, as of the last reading and without history: **images** with their
  size, **networks** with their range, and **volumes**.
