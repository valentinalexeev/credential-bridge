from http.client import HTTPConnection, HTTPException
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread


class FixtureHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory="/app/fixture", **kwargs)

    def do_GET(self):
        if self.path == "/protected":
            return self.forward()
        return super().do_GET()

    def do_POST(self):
        if self.path not in ("/rp/login/begin", "/rp/login/finish"):
            return self.send_error(404)
        return self.forward()

    def forward(self):
        expected_origin = f"http://credential-bridge.localhost:{self.server.server_port}"
        if self.command == "POST" and self.headers.get("Origin") != expected_origin:
            return self.send_error(403)
        headers = {key: self.headers[key] for key in ("Origin", "Cookie", "Content-Type")
                   if key in self.headers}
        body = None
        if self.command == "POST":
            try:
                size = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self.send_error(400)
            if not 0 < size <= 32_768:
                return self.send_error(413)
            body = self.rfile.read(size)

        connection = HTTPConnection("authority", 8768, timeout=5)
        try:
            connection.request(self.command, self.path, body=body, headers=headers)
            response = connection.getresponse()
            payload = response.read(32_769)
            if len(payload) > 32_768:
                return self.send_error(502)
            self.send_response(response.status)
            for key in ("Content-Type", "Cache-Control", "Set-Cookie"):
                value = response.getheader(key)
                if value is not None:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except (OSError, HTTPException):
            return self.send_error(502)
        finally:
            connection.close()


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 8765), FixtureHandler) as first, \
         ThreadingHTTPServer(("127.0.0.1", 8769), FixtureHandler) as second:
        Thread(target=second.serve_forever, daemon=True).start()
        first.serve_forever()
