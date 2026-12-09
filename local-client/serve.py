from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
HOSTNAME = "credential-bridge.localhost:8766"
ASSETS = {
    "/local-client/": ("local-client/index.html", "text/html"),
    "/local-client/client.js": ("local-client/client.js", "text/javascript"),
    "/chrome-diagnostic/forwarding.mjs": (
        "chrome-diagnostic/forwarding.mjs", "text/javascript"
    ),
}


class ApprovalHandler(BaseHTTPRequestHandler):
    def do_GET(self):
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
                         "default-src 'none'; script-src 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(payload)


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 8766), ApprovalHandler) as server:
        print(f"Mac approval page: http://{HOSTNAME}/local-client/", flush=True)
        server.serve_forever()
