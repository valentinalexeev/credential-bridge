import base64
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from http.client import HTTPConnection
from pathlib import Path
from secrets import token_hex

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

    def test_home_links_to_verified_fixture_and_extension(self):
        self.browser.get("http://credential-bridge.localhost:8769/home.html")
        address = self.browser.find_element(By.ID, "extension-address").get_property("value")
        self.assertEqual(address, f"chrome-extension://{extension_id()}/popup.html")
        self.browser.find_element(By.LINK_TEXT, "Verified sign-in fixture").click()
        self.assertTrue(self.browser.find_element(By.ID, "login").is_displayed())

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

    def test_paired_verified_sign_in_between_two_browser_profiles(self):
        server = self.enterContext(subprocess.Popen(
            ["python3", "/app/local-client/serve.py"],
            stdout=subprocess.PIPE, text=True,
            env={**os.environ, "BRIDGE_RP_HOST": "authority"},
        ))
        self.addCleanup(server.terminate)
        self.assertIn("Mac approval page:", server.stdout.readline())

        local = self.open_browser(load_extension=False)
        local.get("http://credential-bridge.localhost:8766/")
        local.find_element(By.LINK_TEXT, "Mac approval page").click()
        self.add_virtual_authenticator(local)
        local.find_element(By.ID, "register").click()
        local_wait = WebDriverWait(local, 10)
        local_wait.until(conditions.text_to_be_present_in_element(STATUS, "Registered "))

        local.find_element(By.ID, "pair").click()
        code = local_wait.until(lambda browser: browser.find_element(By.ID, "code").get_property("value"))
        self.assertRegex(code, r"^[0-9a-f]{16}$")

        self.browser.get("http://credential-bridge.localhost:8769/")
        self.browser.get("http://credential-bridge.localhost:8769/protected")
        self.assertIn("Sign in with a verified passkey first.", self.browser.find_element(By.TAG_NAME, "body").text)
        self.browser.get("http://credential-bridge.localhost:8769/")
        self.browser.execute_script("""
            const fetchRequest = window.fetch.bind(window);
            window.fetch = (url, options) => {
              if (url === "/rp/login/finish") window.testAssertion = options.body;
              return fetchRequest(url, options);
            };
        """)
        fixture_tab = self.browser.current_window_handle
        self.browser.switch_to.new_window("tab")
        self.open_popup()
        control_tab = self.browser.current_window_handle
        self.browser.find_element(By.ID, "code").send_keys(code)
        self.browser.find_element(By.ID, "pair").click()
        self.wait_for_text((By.CSS_SELECTOR, "[role=status]"), "Paired forwarding attached")
        self.browser.switch_to.window(fixture_tab)
        self.browser.find_element(By.ID, "login").click()

        approve = local_wait.until(conditions.element_to_be_clickable((By.ID, "relay-approve")))
        self.assertIn("http://credential-bridge.localhost:8769",
                      local.find_element(By.ID, "relay-status").text)
        approve.click()
        local_wait.until(conditions.text_to_be_present_in_element(
            (By.ID, "relay-status"), "Assertion sent to remote Chromium"))
        self.browser.switch_to.window(control_tab)
        self.wait_for_text((By.CSS_SELECTOR, "[role=status]"), "Assertion returned")
        self.browser.close()
        self.browser.switch_to.window(self.browser.window_handles[0])
        self.wait_for_text(STATUS, "Verified sign-in as bridge-verified-")
        replay = self.browser.execute_async_script("""
            const done = arguments[0];
            fetch("/rp/login/finish", {
              method: "POST",
              headers: {"Content-Type": "application/json"},
              body: window.testAssertion,
            }).then(async response => done([response.status, (await response.json()).error]));
        """)
        self.assertEqual(replay, [400, "The challenge is expired, already used, or invalid."])
        self.browser.find_element(By.ID, "protected").click()
        self.assertIn("Signed in as bridge-verified-", self.browser.find_element(By.TAG_NAME, "body").text)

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


class RelayTest(unittest.TestCase):
    def test_pairing_isolation_and_single_delivery(self):
        code, other_code = token_hex(8), token_hex(8)
        ticket = {"rpId": "credential-bridge.localhost", "challenge": "a" * 43}

        def call(method, path, token, body=None):
            connection = HTTPConnection("127.0.0.1", 8767, timeout=5)
            try:
                connection.request(method, path, body=None if body is None else json.dumps(body),
                                   headers={"Authorization": f"Bearer {token}"})
                response = connection.getresponse()
                payload = response.read()
                return response.status, json.loads(payload) if payload else None
            finally:
                connection.close()

        self.assertEqual(call("GET", "/pending", ""), (401, None))
        self.assertEqual(call("POST", "/connect", other_code, {}), (404, None))
        self.assertEqual(call("POST", "/pair", code, {}), (201, None))
        self.assertEqual(call("POST", "/request", code, ticket), (409, None))
        self.assertEqual(call("POST", "/connect", code, {}), (204, None))
        self.assertEqual(call("POST", "/request", code, ticket), (201, None))
        self.addCleanup(call, "DELETE", "/request", code, ticket)
        self.assertEqual(call("GET", "/pending", other_code), (404, None))
        self.assertEqual(call("GET", "/pending", code), (200, {"paired": True, "ticket": ticket}))
        result = {"challenge": ticket["challenge"], "assertion": {"test": True}}
        self.assertEqual(call("POST", "/assertion", other_code, result), (404, None))
        self.assertEqual(call("POST", "/assertion", code, {**result, "challenge": "b" * 43}),
                         (409, None))
        self.assertEqual(call("POST", "/assertion", code, result), (204, None))
        self.assertEqual(call("GET", "/assertion", code), (200, result["assertion"]))
        self.assertEqual(call("GET", "/assertion", code), (204, None))


if __name__ == "__main__":
    unittest.main(verbosity=2)
