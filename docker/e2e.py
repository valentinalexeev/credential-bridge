import base64
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait


EXTENSION = Path("/app/chrome-diagnostic")
FIXTURE = "http://localhost:8765/"
STATUS = (By.ID, "status")


def extension_id():
    manifest = json.loads((EXTENSION / "manifest.json").read_text())
    public_key = base64.b64decode(manifest["key"])
    digest = hashlib.sha256(public_key).hexdigest()[:32]
    return digest.translate(str.maketrans("0123456789abcdef", "abcdefghijklmnop"))


class BrowserTest(unittest.TestCase):
    def setUp(self):
        profile = self.enterContext(tempfile.TemporaryDirectory(prefix="bridge-e2e-"))
        options = webdriver.ChromeOptions()
        options.binary_location = "/usr/bin/chromium"
        for argument in (
            "--no-sandbox",
            "--no-first-run",
            f"--user-data-dir={profile}",
            f"--load-extension={EXTENSION}",
        ):
            options.add_argument(argument)
        self.browser = webdriver.Chrome(options=options)
        self.addCleanup(self.browser.quit)
        self.browser.set_script_timeout(10)
        self.wait = WebDriverWait(self.browser, 10)

    def test_novnc_websocket_reaches_vnc_server(self):
        self.browser.get("http://localhost:6080/vnc.html")
        banner = self.browser.execute_async_script("""
            const done = arguments[0];
            const socket = new WebSocket('ws://localhost:6080/websockify', ['binary']);
            socket.binaryType = 'arraybuffer';
            socket.onmessage = event => {
                done(new TextDecoder().decode(event.data));
                socket.close();
            };
            socket.onerror = () => done('WebSocket connection failed');
        """)
        self.assertRegex(banner, r"^RFB [0-9]{3}\.[0-9]{3}\n$")

    def test_proxy_rejection_and_virtual_passkey_round_trip(self):
        self.set_proxy("attach")
        self.browser.get(FIXTURE)
        self.browser.find_element(By.ID, "create").click()
        self.wait_for_text(STATUS, "Credential Bridge diagnostic request ended.")

        self.set_proxy("detach")
        self.browser.get(FIXTURE)
        self.browser.execute_cdp_cmd("WebAuthn.enable", {})
        self.browser.execute_cdp_cmd("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2",
            "transport": "internal",
            "hasResidentKey": True,
            "hasUserVerification": True,
            "isUserVerified": True,
            "automaticPresenceSimulation": True,
        }})
        self.browser.find_element(By.ID, "create").click()
        self.wait_for_text(STATUS, "Created bridge-test-")
        self.browser.find_element(By.ID, "get").click()
        self.wait_for_text(STATUS, "The browser returned an assertion")

    def set_proxy(self, action):
        self.browser.get(f"chrome-extension://{extension_id()}/popup.html")
        self.browser.find_element(By.ID, action).click()
        self.wait_for_text((By.CSS_SELECTOR, "[role=status]"), f"Diagnostic {action}ed.")

    def wait_for_text(self, locator, expected):
        status = self.browser.find_element(*locator)

        def has_text(_):
            text = status.text
            if text.startswith(("Could not", "WebAuthn failed")) and expected not in text:
                self.fail(text)
            return expected in text

        self.wait.until(has_text, message=f"Expected {expected!r} at {self.browser.current_url}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
