import { registerDiagnostic } from "./diagnostic.mjs";

const proxy = chrome.webAuthenticationProxy;
registerDiagnostic(proxy, report => console.info("WebAuthn diagnostic", report));

chrome.runtime.onMessage.addListener((command, sender, respond) => {
  if (sender.url !== chrome.runtime.getURL("popup.html")) return;
  if (command !== "attach" && command !== "detach") return;

  proxy[command]().then(
    () => respond({ ok: true }),
    () => respond({ ok: false }),
  );
  return true;
});
