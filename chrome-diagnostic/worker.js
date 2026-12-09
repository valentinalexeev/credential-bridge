import { registerDiagnostic } from "./diagnostic.mjs";
import { checkAssertion, readTicket } from "./forwarding.mjs";

import { pairingKeys, relayRequest } from "./relay.mjs";

const SITE_ORIGINS = new Set(["http://credential-bridge.localhost:8765",
  "http://credential-bridge.localhost:8769"]);
const RELAY = "http://127.0.0.1:8767";
const proxy = chrome.webAuthenticationProxy;
const store = chrome.storage.session;
const MAX_AGE_MS = 300_000;
let queue = Promise.resolve();

function serial(operation) {
  const result = queue.then(operation);
  queue = result.catch(() => {});
  return result;
}

async function pendingRequest() {
  const { pending } = await store.get("pending");
  if (pending && Date.now() < pending.expiresAt) return pending;
  if (pending) await clearRequest(pending);
  return null;
}

async function clearRequest(pending) {
  await store.remove("pending");
  if (pending.code) {
    await relayRequest(RELAY, "/request", pending.code, "DELETE", pending.ticket).catch(() => {});
  }
}

async function completeRequest(pending, assertion) {
  checkAssertion(assertion, pending.ticket.challenge);
  await proxy.completeGetRequest({
    requestId: pending.requestId,
    responseJson: JSON.stringify(assertion),
  });
  await clearRequest(pending);
}

registerDiagnostic(proxy, report => console.info("WebAuthn diagnostic", report),
  request => serial(async () => {
    const { forwarding, code } = await store.get(["forwarding", "code"]);
    if (!forwarding || await pendingRequest()) return false;
    let ticket;
    try {
      ticket = readTicket(JSON.parse(request.requestDetailsJson));
    } catch {
      return false;
    }
    if (code) {
      const { intent } = await store.get("intent");
      if (!intent || Date.now() >= intent.expiresAt || intent.challenge !== ticket.challenge) return false;
      await store.remove("intent");
      ticket = { ...ticket, attempt: intent.attempt, siteOrigin: intent.siteOrigin };
    }
    const pending = { requestId: request.requestId, ticket, expiresAt: Date.now() + MAX_AGE_MS };
    if (code) pending.code = code;
    await store.set({ pending });
    if (code) {
      try {
        await relayRequest(RELAY, "/request", code, "POST", ticket);
      } catch {
        await clearRequest(pending);
        return false;
      }
    }
    return true;
  }),
);

proxy.onRequestCanceled.addListener(requestId => {
  void serial(async () => {
    const pending = await pendingRequest();
    if (pending?.requestId === requestId) await clearRequest(pending);
  });
});

async function handle({ action, assertion, code: suppliedCode }) {
  if (["attach", "forward", "pair", "detach"].includes(action)) {
    const keys = action === "pair" ? await pairingKeys(suppliedCode) : null;
    const code = keys?.relayCode ?? null;
    if (code) await relayRequest(RELAY, "/connect", code, "POST", {});
    await proxy[action === "detach" ? "detach" : "attach"]();
    const pending = await pendingRequest();
    if (pending) await clearRequest(pending);
    await store.remove("intent");
    await store.set({ forwarding: action === "forward" || action === "pair",
      code, binding: keys?.binding ?? null });
    return {};
  }

  const pending = await pendingRequest();
  if (action === "poll") {
    if (!pending?.code) return {};
    const response = await relayRequest(RELAY, "/assertion", pending.code);
    if (!response) return { waiting: true };
    await completeRequest(pending, response);
    return { completed: true };
  }
  if (!pending) throw new Error("No pending forwarding request. Start a fresh request in the remote fixture.");
  if (action === "read") return { ticket: pending.ticket, expiresAt: pending.expiresAt };

  if (action === "complete") {
    if (typeof assertion !== "string" || assertion.length > 16_384) {
      throw new Error("Paste the assertion from the Mac approval page.");
    }
    await completeRequest(pending, JSON.parse(assertion));
    return {};
  }
  throw new Error("Unknown diagnostic action.");
}

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (sender.url !== chrome.runtime.getURL("popup.html")) return;
  serial(() => handle(message)).then(
    result => respond({ ...result, ok: true }),
    error => respond({ ok: false, error: error.message }),
  );
  return true;
});

chrome.runtime.onMessageExternal.addListener((message, sender, respond) => {
  if (message?.action !== "bind" || !SITE_ORIGINS.has(sender.origin) ||
      sender.frameId !== 0 || sender.url !== `${sender.origin}/`) {
    respond({ ok: false, error: "The request did not come from an approved test page." });
    return;
  }
  serial(async () => {
    const { code, binding } = await store.get(["code", "binding"]);
    if (!code || !binding) throw new Error("Attach paired forwarding before signing in.");
    const { challenge } = readTicket({ rpId: "credential-bridge.localhost", challenge: message.challenge });
    if (typeof message.attempt !== "string" || message.attempt.length > 64) {
      throw new Error("Missing relying-party attempt.");
    }
    const intent = { attempt: message.attempt, challenge, siteOrigin: sender.origin };
    const response = await fetch("http://authority:8768/rp/login/bind", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...intent, binding }),
      signal: AbortSignal.timeout(6_000),
      redirect: "error",
    });
    if (!response.ok) {
      const { error } = await response.json();
      throw new Error(error || "The relying party refused to bind this request.");
    }
    await store.set({ intent: { ...intent, expiresAt: Date.now() + 15_000 } });
    return { ok: true };
  }).then(respond, error => respond({ ok: false, error: error.message }));
  return true;
});
