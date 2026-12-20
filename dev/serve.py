#!/usr/bin/env python3
"""Dev server that applies the SAME Content-Security-Policy as the extension pages.

This proves the vendored Argon2 WebAssembly runs without eval / new Function
(only 'wasm-unsafe-eval' is granted, exactly like manifest.*.json).

Usage (from project root):  python3 dev/serve.py   ->  http://127.0.0.1:8765/dev/kdf-tests.html
"""

import http.server
import json
import os
import socketserver

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
with open(os.path.join(ROOT, "extension", "manifest.firefox.json"), encoding="utf-8") as f:
    EXT_CSP = json.load(f)["content_security_policy"]["extension_pages"]

# Same script policy as the extension; dev pages additionally need same-origin fetch for fixtures.
CSP = EXT_CSP.replace("connect-src 'none'", "connect-src 'self'")


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=ROOT, **kwargs)

    def end_headers(self):
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def log_message(self, *args):
        pass

    # Test pages POST their results here so headless runs can be read without timing hacks
    def do_POST(self):
        from urllib.parse import parse_qs, urlparse

        url = urlparse(self.path)
        if url.path != "/dev/results":
            self.send_error(404)
            return
        name = parse_qs(url.query).get("name", ["results"])[0]
        name = "".join(ch for ch in name if ch.isalnum() or ch in "-_") or "results"
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(min(length, 1_000_000))
        out_dir = os.path.join(ROOT, "dev", ".results")
        os.makedirs(out_dir, exist_ok=True)
        with open(os.path.join(out_dir, f"{name}.txt"), "wb") as f:
            f.write(body)
        self.send_response(204)
        self.end_headers()


if __name__ == "__main__":
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("127.0.0.1", 8765), Handler) as httpd:
        print("CSP:", CSP)
        print("Serving http://127.0.0.1:8765/")
        httpd.serve_forever()
