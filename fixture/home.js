const input = document.querySelector("#extension-address");
const status = document.querySelector("#copy-status");

document.querySelector("#copy-extension").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(input.value);
    status.textContent = "Address copied.";
  } catch {
    input.focus();
    input.select();
    status.textContent = "Address selected. Press Ctrl+C in remote Chromium or ⌘C on your Mac.";
  }
});
