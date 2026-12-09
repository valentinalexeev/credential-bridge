const createButton = document.querySelector("#create");
const getButton = document.querySelector("#get");
const forwardButton = document.querySelector("#forward");
const loginButton = document.querySelector("#login");
const protectedLink = document.querySelector("#protected");
const status = document.querySelector("#status");
let credentialId;

document.querySelector("#origin").textContent = location.origin;
const { hostname, protocol, origin } = location;
const verifiedOrigin = origin === "http://credential-bridge.localhost:8765" ||
  origin === "http://credential-bridge.localhost:8769";
document.querySelector("#verified-entry").hidden = verifiedOrigin;
const isLoopbackName = hostname === "localhost" || hostname.endsWith(".localhost");
const isIpAddress = /^\d+\.\d+\.\d+\.\d+$/.test(hostname) || hostname.startsWith("[");

if (!window.isSecureContext || isIpAddress || (protocol !== "https:" && !isLoopbackName)) {
  status.textContent = "Open http://localhost:8765 or use a DNS hostname served over trusted HTTPS.";
} else if (!window.PublicKeyCredential) {
  status.textContent = "WebAuthn is unavailable in this browser context.";
} else {
  createButton.disabled = false;
  if (verifiedOrigin) {
    forwardButton.hidden = false;
    forwardButton.disabled = false;
    loginButton.hidden = false;
    loginButton.disabled = false;
  }
}

function randomBytes() {
  return crypto.getRandomValues(new Uint8Array(32));
}

async function run(operation) {
  createButton.disabled = true;
  getButton.disabled = true;
  forwardButton.disabled = true;
  loginButton.disabled = true;
  status.textContent = "Waiting for your browser and the passkey provider…";
  try {
    status.textContent = await operation();
  } catch (error) {
    status.textContent = `WebAuthn failed (${error.name}): ${error.message}`;
  } finally {
    createButton.disabled = false;
    getButton.disabled = credentialId === undefined;
    forwardButton.disabled = forwardButton.hidden;
    loginButton.disabled = loginButton.hidden;
  }
}

createButton.addEventListener("click", () => run(async () => {
  const userId = randomBytes();
  const testName = `bridge-test-${Array.from(userId.slice(0, 4), byte =>
    byte.toString(16).padStart(2, "0")
  ).join("")}`;
  const credential = await navigator.credentials.create({
    publicKey: {
      challenge: randomBytes(),
      rp: { name: "Credential Bridge Test" },
      user: { id: userId, name: testName, displayName: testName },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: {
        residentKey: "required",
        userVerification: "required",
      },
      attestation: "none",
      timeout: 60_000,
    },
  });
  credentialId = credential.rawId;
  return `Created ${testName}. Request an assertion to test sign-in.`;
}));

getButton.addEventListener("click", () => run(async () => {
  await navigator.credentials.get({
    publicKey: {
      challenge: randomBytes(),
      allowCredentials: [{ type: "public-key", id: credentialId }],
      userVerification: "required",
      timeout: 60_000,
    },
  });
  return "The browser returned an assertion for the test passkey.";
}));

forwardButton.addEventListener("click", () => run(async () => {
  status.textContent = "Approve the pending request on your Mac.";
  await navigator.credentials.get({ publicKey: {
    rpId: hostname,
    challenge: randomBytes(),
    userVerification: "required",
    timeout: 300_000,
  } });
  return "Chromium received the assertion from the Mac.";
}));

async function loginRequest(path, body) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error ?? `Sign-in failed (HTTP ${response.status}).`);
  return result;
}

loginButton.addEventListener("click", () => run(async () => {
  const { options, attempt } = await loginRequest("/rp/login/begin", {});
  if (!globalThis.chrome?.runtime?.sendMessage) {
    throw new Error("Load the Credential Bridge extension in this Chromium profile.");
  }
  const reply = await chrome.runtime.sendMessage("lfnjbbnjnakmipljkljnnmnepeefkgnj", {
    action: "bind", attempt, challenge: options.challenge,
  });
  if (!reply?.ok) throw new Error(reply?.error ?? "Origin binding failed.");
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options);
  status.textContent = "Approve the pending request on your Mac.";
  const credential = await navigator.credentials.get({ publicKey });
  const { account } = await loginRequest("/rp/login/finish", {
    attempt, credential: credential.toJSON(),
  });
  protectedLink.hidden = false;
  return `Verified sign-in as ${account}.`;
}));
