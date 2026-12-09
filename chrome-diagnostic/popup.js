const buttons = document.querySelectorAll("button");
const status = document.querySelector("[role=status]");
const requestField = document.querySelector("#request");
const codeField = document.querySelector("#code");
const assertionField = document.querySelector("#assertion");

const messages = {
  attach: "Diagnostic attached.",
  forward: "Forwarding attached for the controlled test domain.",
  pair: "Paired forwarding attached. Keep this tab open.",
  detach: "Diagnostic detached.",
  read: "Copy the request to the Mac approval page.",
  complete: "Assertion returned to Chromium.",
};

for (const button of buttons) {
  button.addEventListener("click", async () => {
    buttons.forEach(control => { control.disabled = true; });
    const action = button.id;
    try {
      const message = { action };
      if (action === "complete") message.assertion = assertionField.value.trim();
      if (action === "pair") message.code = codeField.value;
      const result = await chrome.runtime.sendMessage(message);
      if (!result?.ok) throw new Error(result?.error || "The operation failed.");
      requestField.value = result.ticket ? JSON.stringify(result.ticket) : "";
      assertionField.value = "";
      if (result.expiresAt) {
        const seconds = Math.max(0, Math.ceil((result.expiresAt - Date.now()) / 1000));
        status.textContent = `${messages[action]} About ${seconds} seconds remained when read.`;
      } else {
        status.textContent = messages[action];
      }
    } catch (error) {
      status.textContent = error.message;
    } finally {
      buttons.forEach(control => { control.disabled = false; });
    }
  });
}

async function poll() {
  try {
    const result = await chrome.runtime.sendMessage({ action: "poll" });
    if (result?.completed) status.textContent = messages.complete;
    if (result?.ok === false) status.textContent = result.error;
  } catch (error) {
    status.textContent = error.message;
  } finally {
    setTimeout(poll, 1_000);
  }
}

void poll();
