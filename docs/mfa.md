# Multi-factor authentication

With multi-factor authentication (MFA), a password alone is not enough to sign in to InfraLedger.
After it, you also give a code from an app on your phone, or use a security key or passkey.
Someone who gets hold of your password cannot get in with it.

It is optional, and highly recommended: InfraLedger holds a map of your network and the logins to
read it. Each person turns it on for their own account.

## Turn it on

1. Choose your name at the bottom of the menu.
2. Under **Multi-factor authentication**, type your current password, and choose
   **Add an authenticator app** or **Add a security key or passkey**.
3. Follow the page:
   - **An app:** scan the QR code, and type the code that the app shows. Any app for one-time
     codes works, such as Aegis, Google Authenticator, Microsoft Authenticator or Bitwarden.
   - **A security key or passkey:** give it a name, choose **Add it**, and do what the browser
     asks.
4. Save the ten [recovery codes](#recovery-codes). They are shown once.

Other browsers where you were signed in are signed out.

You can add up to ten apps and keys, and any one of them is enough to sign in. Two are better than
one: with a second one you can still sign in when you lose the first.

## What security keys and passkeys need

Browsers and password managers set these conditions, not InfraLedger. An app has none of them, so use that if yours
cannot be met.

- **A name in the address, not an IP address.** Take a full one with a dot in it, such as
  `https://infraledger.example.com:8443`: some password managers, Bitwarden among them, refuse a
  short one.
- **HTTPS with a certificate that the browser trusts.** The certificate that InfraLedger makes
  for itself is not trusted, also not after you choose to continue past the warning. Use a
  [reverse proxy](reverse-proxy.md), or a certificate of your own: the settings for that are in
  `docker-compose.yml`, at `INFRALEDGER_TLS_CERT`.
- **The same name every time.** A key that was added at one name does not work at another.

A passkey can be on the computer, on a phone, or in a password manager with an extension for the
browser, such as Bitwarden. The extension asks to save it when you add it, and offers it when you
sign in.

After your password, the browser asks for your key or passkey at once. If you cancel that, or it
does not work, the page shows the other ways to sign in, and a button to try the key again. With
an app as well, cancel the browser's question to type a code instead. Where a key cannot work,
such as at an IP address, the other ways are there from the start.

Signing in with a passkey works on a real server. It was also tested with Chromium and Firefox and
a security key in software. Not every kind of key, phone and password manager has been tried.

## Recovery codes

A recovery code signs you in once, after your password, when you do not have your app or key.
Choose **Use a recovery code** on the page after the password. If the browser asks for a key
first, cancel that. Keep the codes where you can reach them without your phone, such as on paper.

Your account page says how many are left. **Make new recovery codes** there replaces them all.

## When everything is lost

- **An admin can turn it off for you**, under **Users**, with their own password. You then sign in with your password, and
  can set it up again. An admin cannot do this to their own account there.
- **On the server**, in the folder with `docker-compose.yml`, this turns it off for any account:

  ```bash
  docker compose exec web python -m app.resetmfa USERNAME
  ```

A new password, set by an admin or on the server, leaves multi-factor authentication on.

## Turn it off

Choose **Remove** beside each app and key on your account page. Without any, the password alone
signs in again, and the recovery codes are deleted.

## When a code is not accepted

- Each code works once. After signing in, wait for the next one before you use it again.
- Codes depend on the time. Check that the clocks of the phone and of the machine that InfraLedger
  is installed on are right. Half a minute of difference is allowed.
- After five wrong tries, InfraLedger takes no more from your address for 15 minutes. Five wrong
  codes for one account, from any addresses, also stop the codes of its apps for that long. Its
  keys and recovery codes still work then.
- When InfraLedger's key file was replaced, the codes of apps cannot be checked any more. Sign in
  with a key or a recovery code, remove the app and add it again.
