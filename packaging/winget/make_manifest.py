"""Create the winget manifests for a new ChaffVault release from the newest existing ones.

    python packaging/winget/make_manifest.py 2026.12.15 <zip-sha256> [--date 2026-12-15]

Copies manifests/a/asulwer/ChaffVault/<newest>/ to <version>/ and updates the version (package
version, download URL, nested exe path, release notes link), the zip's SHA-256 and the release date.
Prints the new folder. The release workflow submits it with wingetcreate.
"""

import argparse
import re
import sys
from pathlib import Path

PKG = Path(__file__).resolve().parent / "manifests" / "a" / "asulwer" / "ChaffVault"
VERSION = re.compile(r"\d{4}\.\d{2}\.\d{2}(\.\d+)?")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("version")
    ap.add_argument("sha256")
    ap.add_argument("--date", help="release date yyyy-MM-dd (default: from the version)")
    args = ap.parse_args()

    if not VERSION.fullmatch(args.version):
        sys.exit(f"version must look like yyyy.MM.dd or yyyy.MM.dd.N, got {args.version!r}")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", args.sha256):
        sys.exit("sha256 must be 64 hex digits")
    date = args.date or args.version[:10].replace(".", "-")

    versions = sorted((p.name for p in PKG.iterdir() if p.is_dir() and VERSION.fullmatch(p.name)),
                      key=lambda v: tuple(int(x) for x in v.split(".")))
    template = versions[-1]
    if args.version == template:
        sys.exit(f"manifests for {template} already exist")
    dest = PKG / args.version
    dest.mkdir()

    for src in sorted((PKG / template).glob("*.yaml")):
        text = src.read_text(encoding="utf-8").replace(template, args.version)
        text = re.sub(r"(?m)^(\s*InstallerSha256:).*$", rf"\g<1> {args.sha256.upper()}", text)
        text = re.sub(r"(?m)^ReleaseDate:.*$", f"ReleaseDate: {date}", text)
        (dest / src.name).write_text(text, encoding="utf-8", newline="\n")

    print(dest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
