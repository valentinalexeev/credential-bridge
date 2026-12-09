import { registerDiagnostic } from "./diagnostic.mjs";
import { checkAssertion, readTicket } from "./forwarding.mjs";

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
  await store.remove("pending");
  return null;
}

registerDiagnostic(proxy, report => console.info("WebAuthn diagnostic", report),
  request => serial(async () => {
    const { forwarding } = await store.get("forwarding");
    if (!forwarding || await pendingRequest()) return false;
    let ticket;
    try {
      ticket = readTicket(JSON.parse(request.requestDetailsJson));
    } catch {
      return false;
    }
    await store.set({ pending: {
      requestId: request.requestId,
      ticket,
      expiresAt: Date.now() + MAX_AGE_MS,
    } });
    return true;
  }),
);

proxy.onRequestCanceled.addListener(requestId => {
  void serial(async () => {
    const pending = await pendingRequest();
    if (pending?.requestId === requestId) await store.remove("pending");
  });
});

async function handle({ action, assertion }) {
  if (action === "attach" || action === "forward" || action === "detach") {
    await proxy[action === "detach" ? "detach" : "attach"]();
    await store.remove("pending");
    await store.set({ forwarding: action === "forward" });
    return {};
  }

  const pending = await pendingRequest();
  if (!pending) throw new Error("No pending forwarding request. Start a fresh request in the remote fixture.");
  if (action === "read") return { ticket: pending.ticket, expiresAt: pending.expiresAt };

  if (action === "complete") {
    if (typeof assertion !== "string" || assertion.length > 16_384) {
      throw new Error("Paste the assertion from the Mac approval page.");
    }
    checkAssertion(JSON.parse(assertion), pending.ticket.challenge);
    await store.remove("pending");
    await proxy.completeGetRequest({ requestId: pending.requestId, responseJson: assertion });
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
