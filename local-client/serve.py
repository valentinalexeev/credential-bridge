from os import environ
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
HOSTNAME = "credential-bridge.localhost:8766"
ASSETS = {
    "/": ("fixture/home.html", "text/html"),
    "/home.html": ("fixture/home.html", "text/html"),
    "/home.css": ("fixture/home.css", "text/css"),
    "/home.js": ("fixture/home.js", "text/javascript"),
    "/local-client/": ("local-client/index.html", "text/html"),
    "/chrome-diagnostic/relay.mjs": ("chrome-diagnostic/relay.mjs", "text/javascript"),
    "/local-client/client.js": ("local-client/client.js", "text/javascript"),
    "/chrome-diagnostic/forwarding.mjs": (
        "chrome-diagnostic/forwarding.mjs", "text/javascript"
    ),
}


class ApprovalHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/pending":
            return self.relay("/pending")
        if self.headers.get("Host") != HOSTNAME or self.path not in ASSETS:
            self.send_error(404)
            return
        filename, content_type = ASSETS[self.path]
        payload = (ROOT / filename).read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self):
        endpoints = {
            "/api/pair": "/pair",
            "/api/assertion": "/assertion",
            "/rp/login/check": "/rp/login/check",
            "/rp/register/begin": "/rp/register/begin",
            "/rp/register/finish": "/rp/register/finish",
        }
        endpoint = endpoints.get(self.path)
        if endpoint is None:
            return self.send_error(404)
        if self.headers.get("Origin") != f"http://{HOSTNAME}":
            return self.send_error(403)
        return self.relay(endpoint)

    def relay(self, endpoint):
        if self.headers.get("Host") != HOSTNAME:
            return self.send_error(404)
        auth = self.headers.get("Authorization")
        authority = endpoint.startswith("/rp/")
        if not authority and not auth:
            return self.send_error(401)
        headers = {"Content-Type": "application/json"}
        if authority:
            headers["Origin"] = f"http://{HOSTNAME}"
        else:
            headers["Authorization"] = auth
        body = None
        if self.command == "POST":
            try:
                size = int(self.headers.get("Content-Length", 0))
            except ValueError:
                return self.send_error(400)
            if not 0 < size <= 32_768:
                return self.send_error(413)
            body = self.rfile.read(size)

        connection = (HTTPConnection(environ.get("BRIDGE_RP_HOST", "127.0.0.1"), 8768, timeout=5)
                      if authority else HTTPConnection("127.0.0.1", 8767, timeout=5))
        try:
            connection.request(self.command, endpoint, body=body, headers=headers)
            response = connection.getresponse()
            payload = response.read(32_769)
            if len(payload) > 32_768:
                return self.send_error(502)
        except (OSError, HTTPException):
            return self.send_error(502, "Could not reach the Credential Bridge Compose relay")
        finally:
            connection.close()
        self.send_response(response.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 8766), ApprovalHandler) as server:
        print(f"Mac approval page: http://{HOSTNAME}/local-client/", flush=True)
        server.serve_forever()
