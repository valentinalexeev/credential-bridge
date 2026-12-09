import json
import re
from base64 import urlsafe_b64encode
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from secrets import compare_digest, token_bytes, token_urlsafe
from threading import Lock
from time import monotonic

from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)



RP_ID = "credential-bridge.localhost"
MAC_ORIGIN = f"http://{RP_ID}:8766"
REMOTE_ORIGINS = {f"http://{RP_ID}:{port}" for port in (8765, 8769)}
BINDING = re.compile(r"[0-9a-f]{64}")
CHALLENGE_SECONDS = 300
SESSION_SECONDS = 900
REQUIRED = UserVerificationRequirement.REQUIRED


class ExpiringStore:
    def __init__(self, clock=monotonic):
        self.clock = clock
        self.entries = {}

    def issue(self, value, lifetime):
        now = self.clock()
        self.entries = {key: entry for key, entry in self.entries.items() if entry[0] > now}
        if len(self.entries) >= 128:
            raise OverflowError("Too many outstanding test requests.")
        key = token_urlsafe(32)
        self.entries[key] = (now + lifetime, value)
        return key

    def get(self, key, *, consume=False):
        entry = self.entries.pop(key, None) if consume else self.entries.get(key)
        if entry is None or entry[0] <= self.clock():
            return None
        return entry[1]


class RelyingParty:
    def __init__(self):
        self.lock = Lock()
        self.challenges = ExpiringStore()
        self.sessions = ExpiringStore()
        self.credentials = {}

    def begin(self, ceremony, origin):
        with self.lock:
            if ceremony == "register":
                account = f"bridge-verified-{token_urlsafe(9)}"
                options = generate_registration_options(
                    rp_id=RP_ID,
                    rp_name="Credential Bridge Verified Test",
                    user_name=account,
                    user_id=token_bytes(32),
                    authenticator_selection=AuthenticatorSelectionCriteria(
                        resident_key=ResidentKeyRequirement.REQUIRED,
                        user_verification=REQUIRED,
                    ),
                )
            else:
                if not self.credentials:
                    raise ValueError("Register a test account on the Mac approval page first.")
                account = None
                options = generate_authentication_options(
                    rp_id=RP_ID, challenge=token_bytes(32), user_verification=REQUIRED, timeout=300_000
                )
            attempt = self.challenges.issue({
                "ceremony": ceremony, "challenge": options.challenge, "account": account,
                "origin": origin, "binding": None,
            }, CHALLENGE_SECONDS)
            return {"attempt": attempt, "options": json.loads(options_to_json(options))}

    def check_binding(self, body, *, claim=False):
        attempt = body.get("attempt")
        encoded = body.get("challenge")
        origin = body.get("siteOrigin")
        binding = body.get("binding")
        if (not isinstance(attempt, str) or not isinstance(encoded, str)
                or not isinstance(origin, str) or origin not in REMOTE_ORIGINS
                or not isinstance(binding, str) or not BINDING.fullmatch(binding)):
            raise ValueError("Invalid origin or pairing binding.")
        with self.lock:
            state = self.challenges.get(attempt)
            if state is None or state["ceremony"] != "login" or state["origin"] != origin:
                raise ValueError("No active challenge for this origin.")
            expected = urlsafe_b64encode(state["challenge"]).decode().rstrip("=")
            if not compare_digest(expected, encoded):
                raise ValueError("The challenge does not match the relying party's request.")
            if claim and state["binding"] is None:
                state["binding"] = binding
            if state["binding"] is None or not compare_digest(state["binding"], binding):
                raise ValueError("The request belongs to a different pairing session.")
            return {"siteOrigin": state["origin"]}

    def finish(self, ceremony, attempt, credential, origin):
        with self.lock:
            state = self.challenges.get(attempt)
            if state is None or state["ceremony"] != ceremony or state["origin"] != origin:
                raise ValueError("The challenge is expired, already used, or invalid.")
            if ceremony == "login" and state["binding"] is None:
                raise ValueError("The sign-in request was not paired.")
            self.challenges.get(attempt, consume=True)
            account = state["account"]
            common = dict(credential=credential, expected_challenge=state["challenge"],
                          expected_origin=MAC_ORIGIN, expected_rp_id=RP_ID,
                          require_user_verification=True)
            if ceremony == "register":
                result = verify_registration_response(**common)
                if result.credential_id in self.credentials or len(self.credentials) >= 128:
                    raise ValueError("This test server cannot add another credential.")
                self.credentials[result.credential_id] = (
                    account, result.credential_public_key, result.sign_count
                )
                return {"account": account}, None

            credential_id = base64url_to_bytes(credential["rawId"])
            saved = self.credentials.get(credential_id)
            if saved is None:
                raise ValueError("Select a passkey registered with this test server.")
            account, public_key, counter = saved
            result = verify_authentication_response(
                **common, credential_public_key=public_key, credential_current_sign_count=counter
            )
            self.credentials[credential_id] = (account, public_key, result.new_sign_count)
            session = self.sessions.issue(account, SESSION_SECONDS)
            return {"account": account}, session

    def account_for(self, session):
        with self.lock:
            return self.sessions.get(session)


rp = RelyingParty()


def respond(handler, status, payload, *, cookie=None, mime="application/json"):
    data = payload.encode() if isinstance(payload, str) else json.dumps(payload).encode()
    handler.send_response(status)
    handler.send_header("Content-Type", f"{mime}; charset=utf-8")
    handler.send_header("Content-Length", str(len(data)))
    handler.send_header("Cache-Control", "no-store")
    if cookie:
        handler.send_header("Set-Cookie",
                            f"bridge_session={cookie}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_SECONDS}")
    handler.end_headers()
    handler.wfile.write(data)


def ceremony_post(handler, ceremony, origin):
    try:
        size = int(handler.headers.get("Content-Length", 0))
        if not 0 < size <= 32_768:
            return respond(handler, 413, {"error": "Invalid request size."})
        body = json.loads(handler.rfile.read(size))
        if not isinstance(body, dict):
            raise ValueError("Invalid request.")
        if handler.path == "/rp/login/bind":
            return respond(handler, 200, rp.check_binding(body, claim=True))
        if handler.path == "/rp/login/check":
            return respond(handler, 200, rp.check_binding(body))
        if handler.path.endswith("/begin"):
            return respond(handler, 200, rp.begin(ceremony, origin))
        attempt, credential = body.get("attempt"), body.get("credential")
        if not isinstance(attempt, str) or not isinstance(credential, dict):
            raise ValueError("Missing ceremony response.")
        result, session = rp.finish(ceremony, attempt, credential, origin)
        return respond(handler, 200, result, cookie=session)
    except WebAuthnException:
        return respond(handler, 400, {"error": "WebAuthn verification failed."})
    except (KeyError, TypeError, ValueError, OverflowError) as error:
        message = str(error) if type(error) is ValueError else "Invalid ceremony response."
        return respond(handler, 400, {"error": message})


class AuthorityHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        origin = self.headers.get("Origin")
        if self.path in ("/rp/register/begin", "/rp/register/finish", "/rp/login/check"):
            if origin != MAC_ORIGIN:
                return respond(self, 403, {"error": "Open the trusted Mac approval page."})
            return ceremony_post(self, "register", origin)
        if self.path == "/rp/login/bind":
            if origin != "chrome-extension://lfnjbbnjnakmipljkljnnmnepeefkgnj":
                return respond(self, 403, {"error": "The browser extension must bind the request."})
            return ceremony_post(self, "login", origin)
        if self.path in ("/rp/login/begin", "/rp/login/finish"):
            if origin not in REMOTE_ORIGINS:
                return respond(self, 403, {"error": "Open a trusted remote test origin."})
            return ceremony_post(self, "login", origin)
        return respond(self, 404, {"error": "Unknown endpoint."})

    def do_GET(self):
        if self.path == "/health":
            return respond(self, 200, {"ok": True})
        if self.path != "/protected":
            return respond(self, 404, {"error": "Unknown endpoint."})
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get("bridge_session")
        except CookieError:
            cookie = None
        account = rp.account_for(cookie.value) if cookie else None
        if not account:
            return respond(self, 401, "Sign in with a verified passkey first.", mime="text/plain")
        return respond(self, 200, f"Signed in as {account}", mime="text/plain")


if __name__ == "__main__":
    with ThreadingHTTPServer(("0.0.0.0", 8768), AuthorityHandler) as server:
        server.serve_forever()
