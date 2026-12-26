#!/usr/bin/env python3
"""
Falsefloor Firefox Permanent Installer — Unlisted Self-Signing (AMO API v5)
Signs dist/falsefloor-firefox.xpi privately ("unlisted" / self-distributed) via Mozilla's
official signing API so standard Firefox Release installs it permanently.

Usage:
  1. Get a free API Key & Secret from: https://addons.mozilla.org/developers/addon/api/key/
  2. Build with your own unique Firefox add-on ID (AMO requires globally unique IDs):
       FALSEFLOOR_FIREFOX_ID=falsefloor-yourname@local.offline python3 scripts/build.py
  3. Sign:
       AMO_JWT_ISSUER=<KEY> AMO_JWT_SECRET=<SECRET> python3 scripts/sign-firefox-unlisted.py
"""

import argparse
import base64
import hashlib
import hmac
import io
import zipfile
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
XPI_PATH = os.path.join(ROOT, "dist", "falsefloor-firefox.xpi")
BUILT_MANIFEST_FF = os.path.join(ROOT, "dist", "firefox", "manifest.json")
BUILD_SCRIPT = os.path.join(ROOT, "scripts", "build.py")
AMO_BASE = "https://addons.mozilla.org/api/v5"


def resolve_identity():
    """Resolve (addon_guid, addon_version) from the *built* manifest only.

    Refuses to proceed if dist/firefox/manifest.json is missing: the source manifest
    is never trusted at sign time because build.py may rewrite the gecko id.
    """
    if not os.path.exists(BUILT_MANIFEST_FF):
        print(
            f"Error: {BUILT_MANIFEST_FF} not found.\n"
            "Run 'python3 scripts/build.py' first so the signer sees the exact id used in the XPI.",
            file=sys.stderr,
        )
        sys.exit(1)
    # Delegate id resolution to build.py so signer and installer agree.
    try:
        out = subprocess.check_output(
            [sys.executable, BUILD_SCRIPT, "--print-id"],
            text=True,
        )
        guid = out.strip().split("\t", 1)[0]
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        print(f"Error: failed to invoke build.py --print-id: {exc}", file=sys.stderr)
        sys.exit(1)
    with open(BUILT_MANIFEST_FF, "r", encoding="utf-8") as mf:
        data = json.load(mf)
    if guid != data["browser_specific_settings"]["gecko"]["id"]:
        sys.exit("Firefox ID changed during signing; rebuild first.")
    return guid, data["version"]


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
        exc = RuntimeError(f"AMO HTTP {err.code}: {detail}")
        exc.status_code = err.code
        raise exc from err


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


def output_path_for(version: str) -> str:
    return os.path.join(ROOT, "dist", f"falsefloor-{version}-signed.xpi")


def _ensure_free(path: str, force: bool):
    if os.path.exists(path) and not force:
        print(
            f"Error: {path} already exists. Pass --force to overwrite.",
            file=sys.stderr,
        )
        sys.exit(1)


def do_fetch(version: str, issuer: str, secret: str, addon_guid: str, force: bool):
    out_path = output_path_for(version)
    _ensure_free(out_path, force)
    info = api_json(
        "GET",
        f"{AMO_BASE}/addons/addon/{addon_guid}/versions/{version}/",
        issuer,
        secret,
    )
    file_obj = info.get("file") or {}
    status = file_obj.get("status")
    if status != "public" or not file_obj.get("url"):
        print(f"[PENDING] Version {version} is not signed yet (status: {status}).")
        sys.exit(2)
    req = urllib.request.Request(
        file_obj["url"], headers={"Authorization": f"JWT {make_jwt(issuer, secret)}"}
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        with open(out_path, "wb") as out:
            out.write(resp.read())
    print(f"[OK] Downloaded signed {version}: {out_path}")


def do_sign(issuer, secret, addon_guid, addon_version, force):
    out_path = output_path_for(addon_version)
    _ensure_free(out_path, force)

    if not os.path.exists(XPI_PATH):
        print(f"Error: {XPI_PATH} not found. Run 'python3 scripts/build.py' first.", file=sys.stderr)
        sys.exit(1)

    with open(XPI_PATH, "rb") as f:
        xpi_bytes = f.read()

    with zipfile.ZipFile(io.BytesIO(xpi_bytes)) as archive:
        manifest = json.loads(archive.read("manifest.json"))
    if (manifest["browser_specific_settings"]["gecko"]["id"], manifest["version"]) != (addon_guid, addon_version):
        sys.exit("Firefox XPI identity changed; rebuild before signing.")

    print("[1/4] Uploading XPI to Mozilla Unlisted signing service...")
    body, ctype = build_multipart(
        {"channel": "unlisted"},
        {"upload": ("falsefloor-firefox.xpi", xpi_bytes)},
    )
    up = api_json("POST", f"{AMO_BASE}/addons/upload/", issuer, secret, body, ctype)
    uuid = up["uuid"]

    print(f"[2/4] Waiting for validation (uuid={uuid})...")
    processed = False
    for _ in range(40):
        st = api_json("GET", f"{AMO_BASE}/addons/upload/{uuid}/", issuer, secret)
        if st.get("processed"):
            if not st.get("valid"):
                raise RuntimeError(f"Validation failed: {st.get('validation')}")
            processed = True
            break
        time.sleep(3)
    if not processed:
        raise RuntimeError("AMO validation timed out; try --fetch later")

    print("[3/4] Creating private (Unlisted) version...")
    ver_body = json.dumps({"upload": uuid}).encode("utf-8")
    try:
        ver = api_json(
            "POST",
            f"{AMO_BASE}/addons/addon/{addon_guid}/versions/",
            issuer,
            secret,
            ver_body,
            "application/json",
        )
    except RuntimeError as exc:
        # Only a 404 on addons/addon/<guid>/versions/ means "addon not registered yet";
        # any other error is surfaced as-is so we never spam the first-submission endpoint.
        if getattr(exc, "status_code", None) != 404:
            raise
        create_body = json.dumps({"version": {"upload": uuid}}).encode("utf-8")
        addon = api_json(
            "POST",
            f"{AMO_BASE}/addons/addon/",
            issuer,
            secret,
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
            f"{AMO_BASE}/addons/addon/{addon_guid}/versions/{ver_id}/",
            issuer,
            secret,
        )
        file_obj = info.get("file") or {}
        if file_obj.get("status") == "public" and file_obj.get("url"):
            dl_url = file_obj["url"]
            break
        time.sleep(5)

    if not dl_url:
        raise RuntimeError("Signing timed out; you can download the signed XPI from your AMO dashboard.")

    req = urllib.request.Request(dl_url, headers={"Authorization": f"JWT {make_jwt(issuer, secret)}"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        with open(out_path, "wb") as out:
            out.write(resp.read())

    print(f"\n[OK] Signed permanent Firefox extension ready: {out_path}")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--issuer", default=os.environ.get("AMO_JWT_ISSUER", ""))
    ap.add_argument("--secret", default=os.environ.get("AMO_JWT_SECRET", ""))
    ap.add_argument("--fetch", default="", help="Check and download a previously uploaded version (e.g. 1.10.1)")
    ap.add_argument("--force", action="store_true", help="Overwrite existing dist/falsefloor-<version>-signed.xpi")
    args = ap.parse_args(argv)

    if not args.issuer or not args.secret:
        print("Usage: python3 scripts/sign-firefox-unlisted.py --issuer <KEY> --secret <SECRET>", file=sys.stderr)
        print("Get a free API key at: https://addons.mozilla.org/developers/addon/api/key/", file=sys.stderr)
        sys.exit(1)

    addon_guid, addon_version = resolve_identity()

    if args.fetch:
        do_fetch(args.fetch, args.issuer, args.secret, addon_guid, args.force)
        return 0

    do_sign(args.issuer, args.secret, addon_guid, addon_version, args.force)
    return 0


if __name__ == "__main__":
    sys.exit(main())
