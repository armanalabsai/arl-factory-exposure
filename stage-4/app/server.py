"""HTTP: one thread per connection, every answer written in one piece."""
import json
import os
import signal
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .service import Page, Service
from .store import Store

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


class Handler(BaseHTTPRequestHandler):
    """Hands each request to the service."""
    protocol_version = "HTTP/1.1"
    service: Service = None

    def setup(self):
        super().setup()
        self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def serve(self):
        """Answer the request."""
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        status, body = self.service.handle(self.command, self.path, self.headers, raw)
        kind = "application/json"
        if isinstance(body, Page):
            kind, payload = body.content_type, body.text.encode()
        else:
            payload = b"" if body is None else json.dumps(body, separators=(",", ":")).encode()
        head = [f"HTTP/1.1 {status} {self.responses.get(status, ('',))[0]}",
                f"Content-Length: {len(payload)}"]
        if payload:
            head.append(f"Content-Type: {kind}")
        self.wfile.write("\r\n".join(head).encode() + b"\r\n\r\n" + payload)

    def log_message(self, *_args):
        """No access log."""


for _method in METHODS:
    setattr(Handler, f"do_{_method}", Handler.serve)


class Server(ThreadingHTTPServer):
    """Many connections at once, each in its own thread."""
    daemon_threads = True
    request_queue_size = 256


def main() -> None:
    """Replay what was stored, then serve on `$PORT`."""
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))  # pylint: disable=protected-access
    folder = os.environ.get("DATA_DIR", "/data")
    Handler.service = Service(Store(os.path.join(folder, "exposure.db")))
    Server(("0.0.0.0", int(os.environ.get("PORT", "8000"))), Handler).serve_forever()
