#!/usr/bin/env python3
"""
Cross-platform build script for Falsefloor (macOS / Windows / Linux).
Outputs ready-to-load browser extensions in:
  - dist/chrome/  (Chrome, Edge, Brave, Opera)
  - dist/firefox/ (Firefox 115+)

Optional:
  FALSEFLOOR_FIREFOX_ID=your-addon@local.offline python3 scripts/build.py
  python3 scripts/build.py --firefox-id your-addon@local.offline
  python3 scripts/build.py --print-id       # prints resolved id and source, then exits
"""

import argparse
import json
import os
import shutil
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXT_SRC = os.path.join(ROOT, "extension")
DIST_DIR = os.path.join(ROOT, "dist")
SRC_MANIFEST_FF = os.path.join(EXT_SRC, "manifest.firefox.json")


def _manifest_default_id():
    with open(SRC_MANIFEST_FF, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data["browser_specific_settings"]["gecko"]["id"]


def resolve_firefox_id(cli_arg, env):
    """Return (id, source) where source is 'cli', 'env', or 'manifest'.

    Priority: --firefox-id CLI > FALSEFLOOR_FIREFOX_ID / KEYSTONE_FIREFOX_ID > source manifest.
    """
    if cli_arg:
        cli_arg = cli_arg.strip()
        if cli_arg:
            return cli_arg, "cli"
    for key in ("FALSEFLOOR_FIREFOX_ID", "KEYSTONE_FIREFOX_ID"):
        val = (env.get(key) or "").strip()
        if val:
            return val, "env"
    return _manifest_default_id(), "manifest"


def build_target(target_name, manifest_file, firefox_id=None):
    out_dir = os.path.join(DIST_DIR, target_name)
    if os.path.exists(out_dir):
        shutil.rmtree(out_dir)
    os.makedirs(out_dir, exist_ok=True)

    shutil.copytree(os.path.join(EXT_SRC, "src"), os.path.join(out_dir, "src"))
    shutil.copytree(os.path.join(EXT_SRC, "icons"), os.path.join(out_dir, "icons"))

    manifest_src = os.path.join(EXT_SRC, manifest_file)
    manifest_dst = os.path.join(out_dir, "manifest.json")
    if target_name == "firefox":
        with open(manifest_src, "r", encoding="utf-8") as f:
            manifest = json.load(f)
        if firefox_id:
            manifest.setdefault("browser_specific_settings", {}).setdefault("gecko", {})["id"] = firefox_id
        with open(manifest_dst, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, ensure_ascii=False)
            f.write("\n")
    else:
        shutil.copy2(manifest_src, manifest_dst)

    zip_ext = "xpi" if target_name == "firefox" else "zip"
    zip_path = os.path.join(DIST_DIR, f"falsefloor-{target_name}.{zip_ext}")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for folder, _, files in os.walk(out_dir):
            for fname in sorted(files):
                full = os.path.join(folder, fname)
                rel = os.path.relpath(full, out_dir)
                zf.write(full, rel)

    print(f"[OK] Built {target_name}: {out_dir} & {zip_path}")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Build Falsefloor for Chrome and Firefox.")
    ap.add_argument("--firefox-id", default="", help="Override Firefox gecko.id in dist/firefox/manifest.json.")
    ap.add_argument("--print-id", action="store_true", help="Print resolved Firefox id and source, then exit.")
    args = ap.parse_args(argv)

    if args.print_id:
        built = os.path.join(DIST_DIR, "firefox", "manifest.json")
        archive = os.path.join(DIST_DIR, "falsefloor-firefox.xpi")
        identity = None
        for path in (built, archive):
            if not os.path.exists(path):
                continue
            if path == built:
                with open(path, encoding="utf-8") as f:
                    data = json.load(f)
            else:
                with zipfile.ZipFile(path) as zf:
                    data = json.loads(zf.read("manifest.json"))
            current = data["browser_specific_settings"]["gecko"]["id"], data["version"]
            if identity and identity != current:
                ap.error("Firefox manifest and XPI disagree; rebuild before signing or installing.")
            identity = current
        if identity:
            ff_id, source = identity[0], "built"
            for override in (args.firefox_id, os.getenv("FALSEFLOOR_FIREFOX_ID", ""), os.getenv("KEYSTONE_FIREFOX_ID", "")):
                if override.strip() and override.strip() != ff_id:
                    ap.error(f"Requested Firefox ID conflicts with built ID {ff_id}; rebuild first.")
        else:
            ff_id, source = resolve_firefox_id(args.firefox_id, os.environ)
        print(f"{ff_id}\t{source}")
        return 0

    ff_id, _ = resolve_firefox_id(args.firefox_id, os.environ)
    os.makedirs(DIST_DIR, exist_ok=True)
    build_target("chrome", "manifest.chrome.json")
    build_target("firefox", "manifest.firefox.json", firefox_id=ff_id)
    return 0


if __name__ == "__main__":
    sys.exit(main())
