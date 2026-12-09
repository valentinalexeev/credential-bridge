const buttons = document.querySelectorAll("button");
const status = document.querySelector("[role=status]");

for (const button of buttons) {
  button.addEventListener("click", async () => {
    buttons.forEach(control => { control.disabled = true; });
    const action = button.id;
    try {
      const result = await chrome.runtime.sendMessage(action);
      status.textContent = result?.ok
        ? (action === "attach" ? "Diagnostic attached." : "Diagnostic detached.")
        : `Could not ${action} diagnostic.`;
    } catch {
      status.textContent = `Could not ${action} diagnostic.`;
    } finally {
      buttons.forEach(control => { control.disabled = false; });
    }
  });
}
