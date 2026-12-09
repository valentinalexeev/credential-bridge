import { LOCAL_ORIGIN, RP_ID, readTicket } from "../chrome-diagnostic/forwarding.mjs";

const enroll = document.querySelector("#enroll");
const sign = document.querySelector("#sign");
const result = document.querySelector("#result");
const status = document.querySelector("#status");

function randomBytes() {
  return crypto.getRandomValues(new Uint8Array(32));
}

async function run(operation) {
  enroll.disabled = sign.disabled = true;
  result.value = "";
  try {
    status.textContent = await operation();
  } catch (error) {
    status.textContent = error.message;
  } finally {
    enroll.disabled = sign.disabled = false;
  }
}

if (location.origin !== LOCAL_ORIGIN) {
  status.textContent = `Open this page on your Mac at ${LOCAL_ORIGIN}/local-client/.`;
} else if (!window.PublicKeyCredential?.parseRequestOptionsFromJSON) {
  status.textContent = "This browser does not support WebAuthn request JSON decoding.";
} else {
  enroll.disabled = sign.disabled = false;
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
