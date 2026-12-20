#!/usr/bin/env python3
"""Generates dev preview pages from extension/src/*.html with a mocked WebExtension API.

Usage:
  python3 dev/make-preview.py
  python3 -m http.server 8765        (run from the project root)
  open http://localhost:8765/dev/preview.html?state=lock
  open http://localhost:8765/dev/preview-import.html
  open http://localhost:8765/dev/import-tests.html
"""

import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGES = {
    "popup.html": "preview.html",
    "import.html": "preview-import.html",
}

inject = (
    '<base href="/extension/src/" />\n'
    '  <link rel="stylesheet" href="/dev/preview.css" />\n'
    '  <script src="/dev/mock-chrome.js"></script>\n'
)

for src_name, out_name in PAGES.items():
    with open(os.path.join(ROOT, "extension", "src", src_name), "r", encoding="utf-8") as f:
        html = f.read()
    html = html.replace("<head>", "<head>\n  " + inject, 1)
    out = os.path.join(ROOT, "dev", out_name)
    with open(out, "w", encoding="utf-8") as f:
        f.write(html)
    print("Preview written:", out)
