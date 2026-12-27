# Portainer, Komodo, Dockhand and Arcane

These programs manage the containers of several computers. InfraLedger can ask each of them for all
[containers](containers.md) at once, with one key. It only asks for lists, and changes nothing.

Tested with Portainer CE 2.45.6, Komodo 2.4.0, Dockhand 1.0.62, and Arcane 2.17.3 and 3.5.0, each with
Docker. Not yet tried with Docker Swarm, or with the paid editions of Portainer and Dockhand.

What they tell of the computers is only a name. Add the computers themselves as
[devices](devices.md) to have more, or read the containers [over SSH](ssh.md#containers), which needs no
such program.

## 1. Make a key

### Komodo

A key for a user that may only read:

1. In the settings, under the users, add a **Service User**, for example `infraledger`.
2. Open that user. Under **Base Permissions on Resource Types**, set **Server** to **Read**. It needs
   nothing else.
3. On the same page, under **API Keys**, choose **New API Key**. It shows a key and a secret, once.

In InfraLedger, choose the kind **Username and password** for it: the **key** is the username, and the
**secret** is the password.

### Arcane

A key that may only list:

1. In the settings, under **API Keys**, choose **Create API Key**.
2. Give it two permissions and no others: **List** under environments, and **List** under containers.

### Portainer

**The free edition has no key that sees every container and may only look.** The key belongs to an
administrator, and whoever steals it can change every container and take over the computers that they
run on. InfraLedger only reads and stores the key encrypted. Decide whether it is worth that, or read
the computers [over SSH](ssh.md#containers) instead.

1. Sign in as an administrator and open **My account > Access tokens > Add access token**.

In the Business edition, make a user with the role **Read-only user** for every environment, and make
the token as that user.

### Dockhand

**The free edition has no user that may only look either**, so the same applies as for Portainer.

1. Turn on sign-in, under **Settings > Authentication**, if it is not on yet. Without it, everyone who
   reaches its web page can already do everything.
2. In your own profile, choose **Generate API token**.

## 2. Add it to InfraLedger

As an admin:

1. **Stored logins > Add a login**, kind **API token or key**, and paste the key. For Komodo it is
   **Username and password**, as above.
2. **Sources > Add a source**, choose the program, and fill in the address of its web page and that
   login. Portainer is only read over HTTPS, usually on port 9443. With `http://` for the others, the
   key travels unencrypted.
3. The next page tries it. When the program made its certificate itself, compare the fingerprint with
   the one your browser shows, then trust it. The key is not sent before that.

It then lists the computers, and how many containers each has.

## Good to know

- When one of the computers does not answer, its containers stay as they were, and the source says
  which one it is.
- Computers with Kubernetes in Portainer are left out: read those as [Kubernetes](kubernetes.md).
- A container that is also read in another way, such as over SSH, is there once.
