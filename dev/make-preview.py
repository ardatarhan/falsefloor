#!/usr/bin/env python3
"""Generates dev preview pages from extension/src/*.html with a mocked WebExtension API.

Usage:
  python3 dev/make-preview.py
  python3 dev/serve.py
  open http://127.0.0.1:8765/dev/preview.html?state=lock
  open http://127.0.0.1:8765/dev/preview-manager.html?lang=tr#security
  open http://127.0.0.1:8765/dev/preview-import.html
  open http://127.0.0.1:8765/dev/import-tests.html
"""

import argparse
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGES = {
    "popup.html": "preview.html",
    "manager.html": "preview-manager.html",
    "import.html": "preview-import.html",
    "scanner.html": "preview-scanner.html",
}

base = '<base href="/extension/src/" />\n'
popup_mock = (
    '  <link rel="stylesheet" href="/dev/preview.css" />\n'
    '  <script src="/dev/mock-chrome.js"></script>\n'
)

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("page", nargs="?", choices=PAGES, help="Generate just one page")
page = parser.parse_args().page

for src_name, out_name in PAGES.items():
    if page and src_name != page:
        continue
    with open(os.path.join(ROOT, "extension", "src", src_name), "r", encoding="utf-8") as f:
        html = f.read()
    inject = base
    if src_name != "manager.html":
        inject += popup_mock
    if src_name in ("manager.html", "popup.html"):
        inject += '  <script type="module" src="/dev/mock-manager.js"></script>\n'
    html = html.replace("<head>", "<head>\n  " + inject, 1)
    out = os.path.join(ROOT, "dev", out_name)
    with open(out, "w", encoding="utf-8") as f:
        f.write(html)
    print("Preview written:", out)
