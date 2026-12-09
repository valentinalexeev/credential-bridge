import { LOCAL_ORIGIN, RP_ID, readTicket } from "../chrome-diagnostic/forwarding.mjs";

import { pairingKeys, relayRequest } from "../chrome-diagnostic/relay.mjs";

const pair = document.querySelector("#pair");
const codeOutput = document.querySelector("#code");
const relayStatus = document.querySelector("#relay-status");
const relayApprove = document.querySelector("#relay-approve");
let code;
let binding;
let pending;
let approving = false;
let pollVersion = 0;

const register = document.querySelector("#register");
const enroll = document.querySelector("#enroll");
const sign = document.querySelector("#sign");
const result = document.querySelector("#result");
const status = document.querySelector("#status");

function randomBytes() {
  return crypto.getRandomValues(new Uint8Array(32));
}

async function run(operation) {
  register.disabled = enroll.disabled = sign.disabled = true;
  result.value = "";
  try {
    status.textContent = await operation();
  } catch (error) {
    status.textContent = error.message;
  } finally {
    register.disabled = enroll.disabled = sign.disabled = false;
  }
}

if (location.origin !== LOCAL_ORIGIN) {
  status.textContent = `Open this page on your Mac at ${LOCAL_ORIGIN}/local-client/.`;
} else if (!window.PublicKeyCredential?.parseRequestOptionsFromJSON) {
  status.textContent = "This browser does not support WebAuthn request JSON decoding.";
} else {
  register.disabled = enroll.disabled = sign.disabled = pair.disabled = false;
}

enroll.addEventListener("click", () => run(async () => {
  const user = `bridge-forwarding-${crypto.randomUUID()}`;
  await navigator.credentials.create({ publicKey: {
    rp: { id: RP_ID, name: "Credential Bridge Forwarding Test" },
    user: { id: randomBytes(), name: user, displayName: user },
    challenge: randomBytes(),
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
    attestation: "none",
  } });
  return `Created ${user}. Use it when approving the remote request.`;
}));

sign.addEventListener("click", () => run(async () => {
  const ticket = readTicket(JSON.parse(document.querySelector("#ticket").value));
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(ticket);
  const credential = await navigator.credentials.get({ publicKey });
  result.value = JSON.stringify(credential.toJSON());
  return "Copy the signed assertion back to Chromium.";
}));

pair.addEventListener("click", async () => {
  pair.disabled = true;
  const version = ++pollVersion;
  codeOutput.value = "";
  const newCode = Array.from(crypto.getRandomValues(new Uint8Array(8)), byte =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
  pending = null;
  relayApprove.disabled = true;
  relayStatus.textContent = "Connecting to the relay…";
  try {
    const keys = await pairingKeys(newCode);
    await relayRequest("/api", "/pair", keys.relayCode, "POST", {});
    code = keys.relayCode;
    binding = keys.binding;
    codeOutput.value = newCode;
    relayStatus.textContent = "Enter this code in the remote extension.";
    void poll(version);
  } catch (error) {
    relayStatus.textContent = error.message;
  } finally {
    pair.disabled = false;
  }
});

async function poll(version) {
  const activeCode = code;
  try {
    const { paired, ticket } = await relayRequest("/api", "/pending", activeCode);
    if (version !== pollVersion || approving) return;
    if (ticket) {
      const { siteOrigin } = await rpRequest("/rp/login/check", {
        attempt: ticket.attempt, challenge: ticket.challenge,
        siteOrigin: ticket.siteOrigin, binding,
      });
      if (version !== pollVersion || approving) return;
      pending = readTicket(ticket);
      relayApprove.disabled = false;
      relayStatus.textContent = `Approve sign-in for ${siteOrigin}.`;
    } else {
      pending = null;
      relayApprove.disabled = true;
      if (!relayStatus.textContent.startsWith("Assertion sent")) {
        relayStatus.textContent = paired
          ? "Remote extension paired. Waiting for a passkey request."
          : "Enter this code in the remote extension.";
      }
    }
  } catch (error) {
    if (version === pollVersion && !approving) {
      pending = null;
      relayApprove.disabled = true;
      relayStatus.textContent = error.message;
    }
  } finally {
    if (version === pollVersion) setTimeout(() => void poll(version), 1_000);
  }
}

relayApprove.addEventListener("click", async () => {
  const ticket = pending;
  if (!ticket || approving) return;
  const activeCode = code;
  approving = true;
  pair.disabled = relayApprove.disabled = true;
  relayStatus.textContent = "Waiting for local passkey approval…";
  try {
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(ticket);
    const credential = await navigator.credentials.get({ publicKey });
    await relayRequest("/api", "/assertion", activeCode, "POST", {
      challenge: ticket.challenge,
      assertion: credential.toJSON(),
    });
    pending = null;
    relayStatus.textContent = "Assertion sent to remote Chromium.";
  } catch (error) {
    relayStatus.textContent = error.message;
  } finally {
    pair.disabled = false;
    approving = false;
  }
});

async function rpRequest(path, body) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error ?? `Relying-party request failed (HTTP ${response.status}).`);
  return result;
}

register.addEventListener("click", () => run(async () => {
  const { options, attempt } = await rpRequest("/rp/register/begin", {});
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
  const credential = await navigator.credentials.create({ publicKey });
  const { account } = await rpRequest("/rp/register/finish", {
    attempt,
    credential: credential.toJSON(),
  });
  return `Registered ${account}. Choose this passkey during verified sign-in.`;
}));
