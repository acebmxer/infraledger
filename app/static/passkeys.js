/* Asks the browser for a security key or passkey, and sends what it answers with the form
   it is in. Used by mfa_key.html (a new key) and login_second.html (one that was added). */
"use strict";

(() => {
  const form = document.getElementById("key-form");
  if (!form) return;
  const asked = JSON.parse(form.dataset.key);
  const button = document.getElementById("key-button");
  const problem = document.getElementById("key-problem");
  // Only when signing in, and not after a try that was refused: see login_second.html.
  const waiting = document.getElementById("key-wait");
  const ways = document.getElementById("ways");
  const adding = !asked.keys;

  // Written out here: not every password manager's answer has the browser's own toJSON().
  const bytes = (words) =>
    Uint8Array.from(atob(words.replaceAll("-", "+").replaceAll("_", "/")), (one) => one.charCodeAt(0));
  const words = (buffer) =>
    btoa(Array.from(new Uint8Array(buffer), (one) => String.fromCharCode(one)).join(""))
      .replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");

  const say = (sentence) => {
    problem.textContent = sentence;
    problem.hidden = !sentence;
  };

  const HOW = "Keys and passkeys work only when InfraLedger is opened over https with a full name, such as infraledger.example.com, and a certificate that the browser trusts.";

  /** Why no key can work on this page, or nothing. */
  const hindrance = () => {
    const name = location.hostname;
    if (!window.isSecureContext || !window.PublicKeyCredential) return HOW;
    if (/^[\d.]+$|:/.test(name)) return `This page is open at an IP address. ${HOW}`;
    if (adding || asked.keys.some((key) => key.site === name)) return "";
    const sites = [...new Set(asked.keys.map((key) => key.site))].join(" or ");
    return `Your key works only where it was added: open InfraLedger as ${sites}, or sign in another way.`;
  };

  const why = (error) => {
    if (error.name === "InvalidStateError") return "That key or passkey is already added.";
    if (error.name === "SecurityError") return `The browser does not allow keys here. ${HOW}`;
    if (/certificate/i.test(error.message)) return `The browser does not trust InfraLedger's certificate. ${HOW}`;
    if (error.name === "NotAllowedError") return `No key was used. It was cancelled, took too long, or is not possible here. ${HOW}`;
    return `The browser could not use a key: ${error.message}`;
  };

  const make = async () => {
    const { challenge, user, excludeCredentials, ...rest } = asked.options;
    const made = await navigator.credentials.create({
      publicKey: {
        ...rest,
        challenge: bytes(challenge),
        user: { ...user, id: bytes(user.id) },
        excludeCredentials: (excludeCredentials ?? []).map((key) => ({ ...key, id: bytes(key.id) })),
      },
    });
    return [made, { attestationObject: words(made.response.attestationObject) }];
  };

  const use = async () => {
    const used = await navigator.credentials.get({
      publicKey: {
        ...asked.options,
        challenge: bytes(asked.options.challenge),
        allowCredentials: asked.keys
          .filter((key) => key.site === location.hostname)
          .map((key) => ({ type: "public-key", id: bytes(key.id) })),
      },
    });
    const { authenticatorData, signature } = used.response;
    return [used, { authenticatorData: words(authenticatorData), signature: words(signature) }];
  };

  const ask = async () => {
    button.disabled = true;
    say("");
    try {
      const [key, response] = await (adding ? make() : use());
      form.elements.answer.value = JSON.stringify({
        id: key.id,
        rawId: words(key.rawId),
        type: key.type,
        response: { ...response, clientDataJSON: words(key.response.clientDataJSON) },
      });
      form.submit(); // does not come back here
    } catch (error) {
      say(why(error));
      button.disabled = false;
      return false;
    }
    return true;
  };

  /** Asks without a click. The other ways to sign in appear when it did not work. */
  const askAtOnce = async () => {
    waiting.hidden = false;
    ways.hidden = true;
    if (await ask()) return;
    waiting.hidden = true;
    ways.hidden = false;
    ways.querySelector("[autofocus]")?.focus();
  };

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    ask();
  });

  const hindered = hindrance();
  say(hindered);
  button.disabled = Boolean(hindered);
  if (waiting && !hindered) askAtOnce();
})();
