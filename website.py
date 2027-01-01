"""Loopback-only Linkscope website. Run python website.py to start."""

import argparse
import json
import sys
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import config
from explain import inspect_link

ROOT = Path(__file__).resolve().parent / "web"
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/scanner.svg": ("scanner.svg", "image/svg+xml"),
    "/icon.svg": ("icon.svg", "image/svg+xml"),
}
SAMPLES = {"phishing": "P003", "suspicious": "P016", "safe": "S066"}
BODY_LIMIT = config.MAX_LENGTH * 12 + 256


def report(request: dict) -> dict:
    """Keep sample selection distinct from user-submitted URL analysis."""
    if not isinstance(request, dict):
        raise ValueError
    if set(request) == {"url"} and isinstance(request["url"], str):
        return inspect_link(request["url"])
    if set(request) == {"sample"} and isinstance(request["sample"], str):
        from test_suite import load_rows

        record = SAMPLES.get(request["sample"])
        if record:
            url = next(r["url"] for r in load_rows() if r["id"] == record)
            return {**inspect_link(url), "sample": record}
    raise ValueError


class LocalServer(ThreadingHTTPServer):
    """Bind exclusively to IPv4 loopback and avoid hostname resolution."""

    def server_bind(self) -> None:
        """The regular HTTPServer bind performs a hostname lookup."""
        from socketserver import TCPServer

        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def handle_error(self, request, client_address) -> None:
        """Keep unexpected request data out of logs."""
        print("Local request failed.", file=sys.stderr)


class Handler(BaseHTTPRequestHandler):
    """Serve only bundled assets and same-origin JSON requests."""

    server_version = "Linkscope"
    sys_version = ""
    timeout = 8

    def log_message(self, format: str, *args: object) -> None:
        """Do not log user input or request paths."""

    def local(self) -> bool:
        """Reject unrelated Host headers, including DNS rebinding attempts."""
        port = self.server.server_address[1]
        return self.headers.get_all("Host") == [f"127.0.0.1:{port}"]

    def send(self, code: int, mime: str, body: bytes) -> None:
        """Use restrictive browser settings even for local content."""
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; connect-src 'self'; object-src 'none'; "
            "form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
        )
        self.end_headers()
        self.wfile.write(body)

    def respond(self, status: int, payload: dict) -> None:
        """Return a JSON reply without exposing internal errors."""
        self.send(status, "application/json", json.dumps(payload).encode())

    def do_GET(self) -> None:
        """Serve the fixed asset list without exposing project files."""
        if not self.local() or self.path not in FILES:
            self.respond(404, {"error": "Not found"})
            return
        name, mime = FILES[self.path]
        self.send(200, mime, (ROOT / name).read_bytes())

    def do_POST(self) -> None:
        """Accept one bounded JSON scan from the local website."""
        origin = "http://" + self.headers.get("Host", "")
        if (
            not self.local()
            or self.path != "/scan"
            or self.headers.get_all("Origin") != [origin]
            or self.headers.get_content_type() != "application/json"
            or "Transfer-Encoding" in self.headers
        ):
            self.respond(403, {"error": "Use the local scanner page."})
            return
        try:
            if len(self.headers.get_all("Content-Length", [])) != 1:
                raise ValueError
            length = int(self.headers["Content-Length"])
            if not 0 < length <= BODY_LIMIT:
                self.respond(413, {"error": "Enter one shorter link."})
                return
            data = json.loads(self.rfile.read(length).decode("utf-8"))
            result = report(data)
        except (ValueError, RecursionError, OverflowError):
            self.respond(
                400,
                {
                    "error": "Enter one valid web address or domain. "
                    "Use HTTP or HTTPS and no spaces. Limit: 8,192 characters."
                },
            )
            return
        self.respond(200, result)


def main() -> None:
    """Run until stopped in the terminal."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--open", action="store_true", help="open in browser")
    args = parser.parse_args()
    try:
        server = LocalServer(("127.0.0.1", args.port), Handler)
    except (OSError, OverflowError):
        parser.error("Port unavailable. Use --port 0 to choose a free port.")
    with server:
        address = f"http://127.0.0.1:{server.server_port}/"
        print(
            f"Linkscope is running at {address}  (Ctrl+C to stop)", flush=True
        )
        if args.open:
            webbrowser.open(address)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
