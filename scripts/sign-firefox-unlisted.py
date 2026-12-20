#!/usr/bin/env python3
"""
Falsefloor Firefox Permanent Installer — Unlisted Self-Signing (AMO API v5)
Signs dist/falsefloor-firefox.xpi privately ("unlisted" / self-distributed — NEVER public)
using Mozilla's official signing API so standard Firefox Release installs it permanently.

Usage:
  1. Get a free API Key & Secret from: https://addons.mozilla.org/developers/addon/api/key/
  2. Build with your own unique Firefox add-on ID (AMO requires globally unique IDs):
       FALSEFLOOR_FIREFOX_ID=falsefloor-yourname@local.offline python3 scripts/build.py
  3. Sign:
       AMO_JWT_ISSUER=<KEY> AMO_JWT_SECRET=<SECRET> python3 scripts/sign-firefox-unlisted.py
  4. Drag & drop dist/falsefloor-<version>-signed.xpi into Firefox (macOS or Windows).
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
XPI_PATH = os.path.join(ROOT, "dist", "falsefloor-firefox.xpi")
BUILT_MANIFEST_FF = os.path.join(ROOT, "dist", "firefox", "manifest.json")
SRC_MANIFEST_FF = os.path.join(ROOT, "extension", "manifest.firefox.json")
_manifest_path = BUILT_MANIFEST_FF if os.path.exists(BUILT_MANIFEST_FF) else SRC_MANIFEST_FF
with open(_manifest_path, "r", encoding="utf-8") as _mf:
    _mf_data = json.load(_mf)
    ADDON_GUID = (
        os.environ.get("FALSEFLOOR_FIREFOX_ID")
        or os.environ.get("KEYSTONE_FIREFOX_ID")
        or _mf_data["browser_specific_settings"]["gecko"]["id"]
    )
    ADDON_VERSION = _mf_data["version"]
OUT_PATH = os.path.join(ROOT, "dist", f"falsefloor-{ADDON_VERSION}-signed.xpi")
AMO_BASE = "https://addons.mozilla.org/api/v5"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def make_jwt(issuer: str, secret: str) -> str:
    now = int(time.time())
    header = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = b64url(
        json.dumps(
            {"iss": issuer, "jti": secrets.token_hex(12), "iat": now, "exp": now + 240},
            separators=(",", ":"),
        ).encode()
    )
    msg = f"{header}.{payload}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).digest()
    return f"{header}.{payload}.{b64url(sig)}"


def api_json(method, url, issuer, secret, body=None, content_type=None):
    headers = {"Authorization": f"JWT {make_jwt(issuer, secret)}"}
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        detail = err.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"AMO HTTP {err.code}: {detail}") from err


def build_multipart(fields, files):
    boundary = "----FalsefloorBoundary" + secrets.token_hex(8)
    parts = []
    for k, v in fields.items():
        parts.append(
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode()
        )
    for k, (fname, fbytes) in files.items():
        parts.append(
            (
                f"--{boundary}\r\n"
                f"Content-Disposition: form-data; name=\"{k}\"; filename=\"{fname}\"\r\n"
                f"Content-Type: application/x-xpinstall\r\n\r\n"
            ).encode()
            + fbytes
            + b"\r\n"
        )
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--issuer", default=os.environ.get("AMO_JWT_ISSUER", ""))
    ap.add_argument("--secret", default=os.environ.get("AMO_JWT_SECRET", ""))
    ap.add_argument("--fetch", default="", help="Check and download a previously uploaded version (e.g. 1.6.0)")
    args = ap.parse_args()

    if not args.issuer or not args.secret:
        print("Usage: python3 scripts/sign-firefox-unlisted.py --issuer <KEY> --secret <SECRET>")
        print("Get a free API key at: https://addons.mozilla.org/developers/addon/api/key/")
        sys.exit(1)

    if args.fetch:
        info = api_json(
            "GET",
            f"{AMO_BASE}/addons/addon/{ADDON_GUID}/versions/{args.fetch}/",
            args.issuer,
            args.secret,
        )
        file_obj = info.get("file") or {}
        status = file_obj.get("status")
        if status != "public" or not file_obj.get("url"):
            print(f"[PENDING] Version {args.fetch} is not signed yet (status: {status}).")
            sys.exit(2)
        req = urllib.request.Request(
            file_obj["url"], headers={"Authorization": f"JWT {make_jwt(args.issuer, args.secret)}"}
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            with open(OUT_PATH, "wb") as out:
                out.write(resp.read())
        print(f"[OK] Downloaded signed {args.fetch}: {OUT_PATH}")
        return

    if not os.path.exists(XPI_PATH):
        print(f"Error: {XPI_PATH} not found. Run 'python3 scripts/build.py' first.")
        sys.exit(1)

    with open(XPI_PATH, "rb") as f:
        xpi_bytes = f.read()

    print("[1/4] Uploading XPI to Mozilla Unlisted signing service...")
    body, ctype = build_multipart(
        {"channel": "unlisted"},
        {"upload": ("falsefloor-firefox.xpi", xpi_bytes)},
    )
    up = api_json("POST", f"{AMO_BASE}/addons/upload/", args.issuer, args.secret, body, ctype)
    uuid = up["uuid"]

    print(f"[2/4] Waiting for validation (uuid={uuid})...")
    for _ in range(40):
        st = api_json("GET", f"{AMO_BASE}/addons/upload/{uuid}/", args.issuer, args.secret)
        if st.get("processed"):
            if not st.get("valid"):
                raise RuntimeError(f"Validation failed: {st.get('validation')}")
            break
        time.sleep(3)

    print("[3/4] Creating private (Unlisted) version...")
    ver_body = json.dumps({"upload": uuid}).encode("utf-8")
    try:
        ver = api_json(
            "POST",
            f"{AMO_BASE}/addons/addon/{ADDON_GUID}/versions/",
            args.issuer,
            args.secret,
            ver_body,
            "application/json",
        )
    except RuntimeError:
        # First-time submission creates the unlisted addon entry
        create_body = json.dumps({"version": {"upload": uuid}}).encode("utf-8")
        addon = api_json(
            "POST",
            f"{AMO_BASE}/addons/addon/",
            args.issuer,
            args.secret,
            create_body,
            "application/json",
        )
        ver = addon.get("version") or addon

    ver_id = ver.get("id")
    print("[4/4] Waiting for signed .xpi download...")
    dl_url = None
    for _ in range(120):
        info = api_json(
            "GET",
            f"{AMO_BASE}/addons/addon/{ADDON_GUID}/versions/{ver_id}/",
            args.issuer,
            args.secret,
        )
        file_obj = info.get("file") or {}
        if file_obj.get("status") == "public" and file_obj.get("url"):
            dl_url = file_obj["url"]
            break
        time.sleep(5)

    if not dl_url:
        raise RuntimeError("Signing timed out; you can download the signed XPI from your AMO dashboard.")

    req = urllib.request.Request(dl_url, headers={"Authorization": f"JWT {make_jwt(args.issuer, args.secret)}"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        with open(OUT_PATH, "wb") as out:
            out.write(resp.read())

    print(f"\n[OK] Signed permanent Firefox extension ready: {OUT_PATH}")
    print("Drag and drop this file into a Firefox window to install permanently.")


if __name__ == "__main__":
    main()
