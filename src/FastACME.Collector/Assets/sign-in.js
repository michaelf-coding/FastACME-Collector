// Passkeys, and small conveniences of the sign-in, profile and update pages. Everything except passkeys
// works without this file.
(() => {
  "use strict";

  const decode = text => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
  const encode = buffer => btoa(Array.from(new Uint8Array(buffer), b => String.fromCharCode(b)).join(""))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  // Browsers gained JSON conversions for passkeys only recently, so the few members are converted here.
  const parse = options => {
    const list = items => (items ?? []).map(item => ({ ...item, id: decode(item.id) }));
    const result = { ...options, challenge: decode(options.challenge) };
    if (options.user) result.user = { ...options.user, id: decode(options.user.id) };
    if (options.excludeCredentials) result.excludeCredentials = list(options.excludeCredentials);
    if (options.allowCredentials) result.allowCredentials = list(options.allowCredentials);
    return result;
  };

  const serialize = credential => {
    const response = {};
    for (const name of ["clientDataJSON", "attestationObject", "authenticatorData", "signature", "userHandle"])
      if (credential.response[name]) response[name] = encode(credential.response[name]);
    if (credential.response.getTransports) response.transports = credential.response.getTransports();
    return JSON.stringify({
      id: credential.id, rawId: encode(credential.rawId), type: credential.type, response,
      authenticatorAttachment: credential.authenticatorAttachment ?? undefined,
      clientExtensionResults: credential.getClientExtensionResults()
    });
  };

  const explain = error => ({
    NotAllowedError: "The passkey request was cancelled or timed out.",
    InvalidStateError: "This device already has a passkey for your account.",
    SecurityError: "This browser does not allow passkeys at this address. The certificate must be trusted by this device."
  })[error.name] ?? error.message;

  // The browser allows one passkey request at a time. A button press replaces the autofill request.
  let pending = new AbortController();
  let refresh;

  const request = async (form, mediation) => {
    const response = await fetch(form.action + "/options", {
      method: "POST", body: new URLSearchParams({ csrf: form.elements.csrf.value }), signal: pending.signal
    });
    const answer = await response.json();
    if (!response.ok) throw new Error(answer.error);
    const publicKey = parse(answer.options);
    const credential = form.dataset.passkey === "create"
      ? await navigator.credentials.create({ publicKey, signal: pending.signal })
      : await navigator.credentials.get({ publicKey, signal: pending.signal, ...(mediation && { mediation }) });
    form.elements.credential.value = serialize(credential);
    form.elements.state.value = answer.state;
    form.submit();
  };

  // Offers passkeys in the autofill list of the username field. The challenge expires after five
  // minutes, so an open page asks for a new one before that.
  const autofill = async form => {
    clearTimeout(refresh);
    if (!await PublicKeyCredential.isConditionalMediationAvailable?.()) return;
    refresh = setTimeout(() => { pending.abort(); pending = new AbortController(); autofill(form); }, 240000);
    try {
      await request(form, "conditional");
    } catch {
      // The password form and the button remain available.
    }
  };

  if (window.PublicKeyCredential && navigator.credentials) {
    for (const note of document.querySelectorAll("[data-no-passkeys]")) note.hidden = true;
    for (const form of document.querySelectorAll("form[data-passkey]")) {
      const message = form.querySelector("[role=alert]");
      const button = form.querySelector("button[type=submit]");
      form.hidden = false;
      form.addEventListener("submit", async event => {
        event.preventDefault();
        pending.abort();
        pending = new AbortController();
        clearTimeout(refresh);
        message.hidden = true;
        button.disabled = true;
        try {
          await request(form);
        } catch (error) {
          message.textContent = explain(error);
          message.hidden = false;
          button.disabled = false;
          if ("autofill" in form.dataset) autofill(form);
        }
      });
      if ("autofill" in form.dataset) autofill(form);
    }

    // Tells the password manager which passkeys no longer work.
    const accepted = document.querySelector("[data-accepted-passkeys]");
    if (accepted)
      PublicKeyCredential.signalAllAcceptedCredentials?.(JSON.parse(accepted.dataset.acceptedPasskeys)).catch(() => {});
    const unknown = document.querySelector("[data-unknown-passkey]");
    if (unknown)
      PublicKeyCredential.signalUnknownCredential?.({
        rpId: unknown.dataset.domain, credentialId: unknown.dataset.unknownPasskey
      }).catch(() => {});
  }

  for (const input of document.querySelectorAll("input[type=password]")) {
    const frame = document.createElement("div");
    const button = document.createElement("button");
    frame.className = "reveal";
    button.type = "button";
    button.textContent = "Show";
    button.setAttribute("aria-label", "Show password");
    button.setAttribute("aria-pressed", "false");
    const show = visible => {
      input.type = visible ? "text" : "password";
      button.textContent = visible ? "Hide" : "Show";
      button.setAttribute("aria-pressed", String(visible));
    };
    button.addEventListener("click", () => show(input.type === "password"));
    // Password managers save only fields that hold a password when the form is sent.
    input.form.addEventListener("submit", () => show(false));
    const focused = document.activeElement === input;
    input.replaceWith(frame);
    frame.append(input, button);
    if (focused) input.focus();
  }

  for (const button of document.querySelectorAll("[data-copy]")) {
    if (!navigator.clipboard) continue;
    button.hidden = false;
    button.addEventListener("click", async () => {
      const source = document.getElementById(button.dataset.copy);
      const lines = source.children.length ? Array.from(source.children, line => line.textContent) : [source.textContent];
      await navigator.clipboard.writeText(lines.join("\n"));
      button.textContent = "Copied";
    });
  }

  // Follows an update. The collector restarts, so the page is loaded again when it answers after a failure,
  // when the session has ended, or when the update is no longer in progress.
  const status = document.querySelector("[data-poll] [role=status]");
  if (status) {
    let failed = false;
    const poll = async () => {
      try {
        const response = await fetch(location.pathname, { redirect: "manual", signal: AbortSignal.timeout(5000) });
        if (failed || !response.ok) return location.reload();
        const page = new DOMParser().parseFromString(await response.text(), "text/html");
        const current = page.querySelector("[data-poll] [role=status]");
        if (!current) return location.reload();
        if (status.textContent !== current.textContent) status.textContent = current.textContent;
      } catch {
        failed = true;
      }
      setTimeout(poll, 3000);
    };
    setTimeout(poll, 3000);
  }

  for (const button of document.querySelectorAll("[data-print]")) {
    button.hidden = false;
    button.addEventListener("click", () => window.print());
  }
})();
