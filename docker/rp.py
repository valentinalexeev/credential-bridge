import json
from http.cookies import CookieError, SimpleCookie
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from secrets import token_bytes, token_urlsafe
from threading import Lock, Thread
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

from relay import Handler as RelayHandler


RP_ID = "credential-bridge.localhost"
MAC_ORIGIN = f"http://{RP_ID}:8766"
REMOTE_ORIGIN = f"http://{RP_ID}:8765"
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

    def begin(self, ceremony):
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
            attempt = self.challenges.issue((ceremony, options.challenge, account), CHALLENGE_SECONDS)
            return {"attempt": attempt, "options": json.loads(options_to_json(options))}

    def finish(self, ceremony, attempt, credential):
        with self.lock:
            state = self.challenges.get(attempt, consume=True)
            if state is None or state[0] != ceremony:
                raise ValueError("The challenge is expired, already used, or invalid.")
            _, challenge, account = state
            common = dict(credential=credential, expected_challenge=challenge,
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


def ceremony_post(handler, ceremony):
    try:
        size = int(handler.headers.get("Content-Length", 0))
        if not 0 < size <= 32_768:
            return respond(handler, 413, {"error": "Invalid request size."})
        body = json.loads(handler.rfile.read(size))
        if not isinstance(body, dict):
            raise ValueError("Invalid request.")
        if handler.path.endswith("/begin"):
            return respond(handler, 200, rp.begin(ceremony))
        attempt, credential = body.get("attempt"), body.get("credential")
        if not isinstance(attempt, str) or not isinstance(credential, dict):
            raise ValueError("Missing ceremony response.")
        result, session = rp.finish(ceremony, attempt, credential)
        return respond(handler, 200, result, cookie=session)
    except WebAuthnException:
        return respond(handler, 400, {"error": "WebAuthn verification failed."})
    except (KeyError, TypeError, ValueError, OverflowError) as error:
        message = str(error) if type(error) is ValueError else "Invalid ceremony response."
        return respond(handler, 400, {"error": message})


class ApprovalRelay(RelayHandler):
    def do_POST(self):
        if self.path in ("/rp/register/begin", "/rp/register/finish"):
            if (self.headers.get("Host") != "127.0.0.1:8767"
                    or self.headers.get("Origin") != MAC_ORIGIN):
                return respond(self, 403, {"error": "Open the trusted Mac approval page."})
            return ceremony_post(self, "register")
        return super().do_POST()


class FixtureHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory="/app/fixture", **kwargs)

    def do_POST(self):
        if self.path not in ("/rp/login/begin", "/rp/login/finish"):
            return respond(self, 404, {"error": "Unknown endpoint."})
        if self.headers.get("Origin") != REMOTE_ORIGIN:
            return respond(self, 403, {"error": "Open the remote test domain first."})
        return ceremony_post(self, "login")

    def do_GET(self):
        if self.path != "/protected":
            return super().do_GET()
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get("bridge_session")
        except CookieError:
            cookie = None
        account = rp.account_for(cookie.value) if cookie else None
        if not account:
            return respond(self, 401, "Sign in with a verified passkey first.", mime="text/plain")
        return respond(self, 200, f"Signed in as {account}", mime="text/plain")


if __name__ == "__main__":
    with ThreadingHTTPServer(("0.0.0.0", 8767), ApprovalRelay) as relay, \
         ThreadingHTTPServer(("127.0.0.1", 8765), FixtureHandler) as fixture:
        Thread(target=relay.serve_forever, daemon=True).start()
        fixture.serve_forever()
