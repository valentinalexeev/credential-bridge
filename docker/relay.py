import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from time import monotonic


RP_ID = "credential-bridge.localhost"
MAX_BODY = 16_384
TTL = 300
CODE = re.compile(r"Bearer ([0-9a-f]{16})")
CHALLENGE = re.compile(r"[A-Za-z0-9_-]{43}")
mailboxes = {}
pairings = {}
lock = Lock()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def reply(self, status, value=None):
        payload = json.dumps(value).encode() if value is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def handle_request(self):
        if self.headers.get("Host") != "127.0.0.1:8767":
            return self.reply(404)
        match = CODE.fullmatch(self.headers.get("Authorization", ""))
        if not match:
            return self.reply(401)
        code = match[1]
        data = None
        if self.command in ("POST", "DELETE"):
            try:
                size = int(self.headers.get("Content-Length", 0))
                if not 0 < size <= MAX_BODY:
                    return self.reply(413)
                data = json.loads(self.rfile.read(size))
                if not isinstance(data, dict):
                    return self.reply(400)
            except (ValueError, UnicodeError):
                return self.reply(400)

        with lock:
            now = monotonic()
            for key, entry in list(mailboxes.items()):
                if entry["expires"] <= now:
                    del mailboxes[key]
            for key, pairing in list(pairings.items()):
                if pairing["expires"] <= now:
                    del pairings[key]
                    mailboxes.pop(key, None)
            entry = mailboxes.get(code)
            status, value = self.dispatch(code, entry, data, now)
        return self.reply(status, value)

    def dispatch(self, code, entry, data, now):
        endpoint = (self.command, self.path)
        if endpoint == ("POST", "/pair"):
            if code in pairings:
                return 409, None
            if len(pairings) >= 64:
                return 503, None
            pairings[code] = {"paired": False, "expires": now + 900}
            return 201, None
        pairing = pairings.get(code)
        if not pairing:
            return 404, None
        if endpoint == ("POST", "/connect"):
            pairing["paired"] = True
            return 204, None
        if endpoint == ("POST", "/request"):
            if not pairing["paired"]:
                return 409, None
            challenge = data.get("challenge")
            if (data.get("rpId") != RP_ID or not isinstance(challenge, str)
                    or not CHALLENGE.fullmatch(challenge)):
                return 400, None
            if entry:
                return 409, None
            if len(mailboxes) >= 32:
                return 503, None
            ticket = {"rpId": RP_ID, "challenge": challenge}
            if "attempt" in data or "siteOrigin" in data:
                attempt, origin = data.get("attempt"), data.get("siteOrigin")
                if (not isinstance(attempt, str) or not 0 < len(attempt) <= 64
                        or origin not in (f"http://{RP_ID}:8765", f"http://{RP_ID}:8769")):
                    return 400, None
                ticket.update(attempt=attempt, siteOrigin=origin)
            mailboxes[code] = {
                "ticket": ticket,
                "expires": now + TTL,
                "assertion": None,
            }
            return 201, None
        if endpoint == ("GET", "/pending"):
            ticket = entry["ticket"] if entry and not entry["assertion"] else None
            return 200, {"paired": pairing["paired"], "ticket": ticket}
        if endpoint == ("POST", "/assertion"):
            if not entry or entry["ticket"]["challenge"] != data.get("challenge"):
                return 409, None
            if entry["assertion"] is not None:
                return 409, None
            assertion = data.get("assertion")
            if not isinstance(assertion, dict):
                return 400, None
            entry["assertion"] = assertion
            return 204, None
        if endpoint == ("GET", "/assertion"):
            if not entry or entry["assertion"] is None:
                return 204, None
            del mailboxes[code]
            return 200, entry["assertion"]
        if endpoint == ("DELETE", "/request"):
            if entry and entry["ticket"]["challenge"] == data.get("challenge"):
                del mailboxes[code]
            return 204, None
        return 404, None

    do_GET = do_POST = do_DELETE = handle_request


if __name__ == "__main__":
    with ThreadingHTTPServer(("0.0.0.0", 8767), Handler) as relay:
        relay.serve_forever()
