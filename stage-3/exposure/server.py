"""The HTTP front: a threaded server that hands each request to `Service.handle`."""
import gc
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from .journal import Journal
from .service import Service

REASONS = {200: "OK", 201: "Created", 204: "No Content", 401: "Unauthorized",
           403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 409: "Conflict",
           422: "Unprocessable Entity", 500: "Internal Server Error"}
MAX_BODY = 256 * 1024 * 1024
GC_THRESHOLDS = (50_000, 50, 1_000)
# The dashboard talks only to the host that served it.
PAGE_POLICY = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
               "connect-src 'self'")


class Handler(BaseHTTPRequestHandler):
    """One connection; keep-alive; every response is written in one piece."""
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, format, *args):  # pylint: disable=redefined-builtin
        """Silence the per-request log."""

    def _serve(self):
        parsed = urlsplit(self.path)
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            self.close_connection = True
            self._send(422, b'{"error":{"code":"validation_failed","message":"bad length"}}')
            return
        raw = self.rfile.read(length) if length else b""
        query = parse_qs(parsed.query, keep_blank_values=True)
        status, body, content_type = self.server.service.handle(
            self.command, parsed.path, query, self.headers, raw)
        self._send(status, body, content_type)

    def _send(self, status: int, body: bytes, content_type=None):
        head = "HTTP/1.1 %d %s\r\n" % (status, REASONS.get(status, "Status"))
        if status != 204:
            head += "Content-Length: %d\r\nContent-Type: %s\r\n" % (
                len(body), content_type or "application/json")
        if content_type:
            head += "Content-Security-Policy: %s\r\nCache-Control: no-store\r\n" % PAGE_POLICY
        if self.close_connection:
            head += "Connection: close\r\n"
        self.wfile.write(head.encode("latin-1") + b"\r\n" + body)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _serve


class Server(ThreadingHTTPServer):
    """The listening server, holding the service."""
    daemon_threads = True
    request_queue_size = 512
    allow_reuse_address = True

    def __init__(self, address, service):
        super().__init__(address, Handler)
        self.service = service


def main():
    """Start the service on `$PORT`, keeping its journal in `$DATA_DIR`."""
    port = int(os.environ.get("PORT", "8080"))
    data = os.environ.get("DATA_DIR", "/data")
    service = Service(Journal(os.path.join(data, "journal.log")))
    service.start()
    # The world is a big heap of small long-lived objects that do not form cycles: a full
    # collection of it would stall a request for a fraction of a second, so what has been
    # built is set aside and the generations are collected far less often.
    gc.collect()
    gc.freeze()
    gc.set_threshold(*GC_THRESHOLDS)
    Server(("0.0.0.0", port), service).serve_forever()
