from socket import create_connection
from urllib.request import urlopen


for url in ("http://127.0.0.1:6080/vnc.html", "http://127.0.0.1:8765/"):
    with urlopen(url, timeout=1) as response:
        if response.status != 200:
            raise RuntimeError(f"{url} returned {response.status}")

with create_connection(("127.0.0.1", 5900), timeout=1) as connection:
    with connection.makefile("rb") as stream:
        if not stream.readline(12).startswith(b"RFB "):
            raise RuntimeError("VNC server did not send an RFB banner")

with create_connection(("127.0.0.1", 8767), timeout=1):
    pass
