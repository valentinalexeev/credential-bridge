import base64
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as conditions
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
        self.browser = self.open_browser(load_extension=True)
        self.wait = WebDriverWait(self.browser, 10)

    def open_browser(self, *, load_extension):
        profile = self.enterContext(tempfile.TemporaryDirectory(prefix="bridge-e2e-"))
        options = webdriver.ChromeOptions()
        options.binary_location = "/usr/bin/chromium"
        for argument in (
            "--no-sandbox",
            "--no-first-run",
            f"--user-data-dir={profile}",
        ):
            options.add_argument(argument)
        if load_extension:
            options.add_argument(f"--load-extension={EXTENSION}")
        else:
            options.add_argument("--headless")
        browser = webdriver.Chrome(options=options)
        self.addCleanup(browser.quit)
        browser.set_script_timeout(10)
        return browser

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
        self.add_virtual_authenticator(self.browser)
        self.browser.find_element(By.ID, "create").click()
        self.wait_for_text(STATUS, "Created bridge-test-")
        self.browser.find_element(By.ID, "get").click()
        self.wait_for_text(STATUS, "The browser returned an assertion")

    def test_assertion_handoff_between_two_browser_profiles(self):
        server = self.enterContext(subprocess.Popen(
            ["python3", "/app/local-client/serve.py"],
            stdout=subprocess.PIPE, text=True,
        ))
        self.addCleanup(server.terminate)
        self.assertIn("Mac approval page:", server.stdout.readline())

        local = self.open_browser(load_extension=False)
        local.get("http://credential-bridge.localhost:8766/local-client/")
        self.add_virtual_authenticator(local)
        local.find_element(By.ID, "enroll").click()
        local_wait = WebDriverWait(local, 10)
        local_wait.until(conditions.text_to_be_present_in_element(STATUS, "Created "))

        self.open_popup()
        self.browser.find_element(By.ID, "forward").click()
        self.wait_for_text((By.CSS_SELECTOR, "[role=status]"), "Forwarding attached")
        self.browser.get("http://credential-bridge.localhost:8765/")
        self.browser.find_element(By.ID, "forward").click()
        self.wait_for_text(STATUS, "Copy the pending request")

        self.browser.switch_to.new_window("tab")
        self.open_popup()
        self.browser.find_element(By.ID, "read").click()
        self.wait_for_text((By.CSS_SELECTOR, "[role=status]"), "Copy the request")
        request = self.browser.find_element(By.ID, "request").get_property("value")
        local.find_element(By.ID, "ticket").send_keys(request)
        local.find_element(By.ID, "sign").click()
        local_wait.until(conditions.text_to_be_present_in_element(STATUS, "Copy the signed assertion"))
        assertion = local.find_element(By.ID, "result").get_property("value")
        self.browser.find_element(By.ID, "assertion").send_keys(assertion)
        self.browser.find_element(By.ID, "complete").click()
        self.wait_for_text((By.CSS_SELECTOR, "[role=status]"), "Assertion returned")
        self.browser.close()
        self.browser.switch_to.window(self.browser.window_handles[0])
        self.wait_for_text(STATUS, "Chromium received the assertion from the Mac.")

    @staticmethod
    def add_virtual_authenticator(browser):
        browser.execute_cdp_cmd("WebAuthn.enable", {})
        browser.execute_cdp_cmd("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2",
            "transport": "internal",
            "hasResidentKey": True,
            "hasUserVerification": True,
            "isUserVerified": True,
            "automaticPresenceSimulation": True,
        }})

    def open_popup(self):
        self.browser.get(f"chrome-extension://{extension_id()}/popup.html")

    def set_proxy(self, action):
        self.open_popup()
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
