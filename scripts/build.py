#!/usr/bin/env python3
"""
Cross-platform build script for Falsefloor (macOS / Windows / Linux).
Outputs ready-to-load browser extensions in:
  - dist/chrome/  (Chrome, Edge, Brave, Opera)
  - dist/firefox/ (Firefox 115+)

Optional:
  FALSEFLOOR_FIREFOX_ID=your-addon@local.offline python3 scripts/build.py
  python3 scripts/build.py --firefox-id your-addon@local.offline
"""

import argparse
import json
import os
import shutil
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXT_SRC = os.path.join(ROOT, "extension")
DIST_DIR = os.path.join(ROOT, "dist")


def build_target(target_name, manifest_file, firefox_id=None):
    out_dir = os.path.join(DIST_DIR, target_name)
    if os.path.exists(out_dir):
        shutil.rmtree(out_dir)
    os.makedirs(out_dir, exist_ok=True)

    # Copy src/ and icons/
    shutil.copytree(os.path.join(EXT_SRC, "src"), os.path.join(out_dir, "src"))
    shutil.copytree(os.path.join(EXT_SRC, "icons"), os.path.join(out_dir, "icons"))

    manifest_src = os.path.join(EXT_SRC, manifest_file)
    manifest_dst = os.path.join(out_dir, "manifest.json")
    if target_name == "firefox" and firefox_id:
        with open(manifest_src, "r", encoding="utf-8") as f:
            manifest = json.load(f)
        manifest.setdefault("browser_specific_settings", {}).setdefault("gecko", {})["id"] = firefox_id
        with open(manifest_dst, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, ensure_ascii=False)
            f.write("\n")
    else:
        shutil.copy2(manifest_src, manifest_dst)

    # Create zip/xpi package
    zip_ext = "xpi" if target_name == "firefox" else "zip"
    zip_path = os.path.join(DIST_DIR, f"falsefloor-{target_name}.{zip_ext}")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for folder, _, files in os.walk(out_dir):
            for fname in sorted(files):
                full = os.path.join(folder, fname)
                rel = os.path.relpath(full, out_dir)
                zf.write(full, rel)

    print(f"[OK] Built {target_name}: {out_dir} & {zip_path}")


def main():
    ap = argparse.ArgumentParser(description="Build Falsefloor for Chrome and Firefox.")
    ap.add_argument(
        "--firefox-id",
        default=os.environ.get("FALSEFLOOR_FIREFOX_ID") or os.environ.get("KEYSTONE_FIREFOX_ID", ""),
        help="Override Firefox gecko.id in dist/firefox/manifest.json (for custom AMO self-signing).",
    )
    args = ap.parse_args()

    os.makedirs(DIST_DIR, exist_ok=True)
    build_target("chrome", "manifest.chrome.json")
    build_target("firefox", "manifest.firefox.json", firefox_id=args.firefox_id.strip() or None)


if __name__ == "__main__":
    main()
