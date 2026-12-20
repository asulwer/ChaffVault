"""The WinFsp installer that ChaffVault's Windows release builds with and ships.

    python packaging/winfsp.py            download it (if needed) into artifacts/winfsp/ and check it
    python packaging/winfsp.py --install  the same, then install it with its developer files (CI: the
                                          build needs its headers and import library; admin rights)

WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos, https://github.com/winfsp/winfsp:
GPLv3 with a FLOSS exception that allows linking its DLL and shipping its unmodified installer.

The version is pinned with its SHA-256 (as GitHub lists it for the release asset), so every build uses
the same headers and every release ships the same installer, byte for byte.
"""

import argparse
import hashlib
import os
import subprocess
import sys
import urllib.request
from pathlib import Path

VERSION = "2.2.26323"
URL = f"https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-{VERSION}.msi"
SHA256 = "36ce01f9eedbbe6842b7fb4bedc79d7d4f71983e8aceb6877b46a07b331c7e19"

ROOT = Path(__file__).resolve().parent.parent
MSI = ROOT / "artifacts" / "winfsp" / f"winfsp-{VERSION}.msi"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fetch() -> Path:
    """The checked installer, downloaded if it is not there yet."""
    if MSI.exists() and sha256(MSI) == SHA256:
        return MSI
    MSI.parent.mkdir(parents=True, exist_ok=True)
    part = MSI.with_suffix(".part")
    with urllib.request.urlopen(URL, timeout=120) as r, open(part, "wb") as f:
        f.write(r.read())
    got = sha256(part)
    if got != SHA256:
        part.unlink()
        sys.exit(f"winfsp: {URL} has SHA-256 {got}, expected {SHA256}")
    os.replace(part, MSI)
    return MSI


def install(msi: Path) -> None:
    # INSTALLLEVEL=1000: every feature, the developer files (inc\, lib\) included.
    log = msi.with_suffix(".log")
    r = subprocess.run(["msiexec", "/i", str(msi), "/qn", "/norestart", "INSTALLLEVEL=1000", "/l*v", str(log)])
    if r.returncode not in (0, 3010):
        sys.exit(f"winfsp: msiexec failed with {r.returncode} (log: {log})")
    import winreg

    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WinFsp", 0, winreg.KEY_READ | winreg.KEY_WOW64_32KEY) as k:
        folder = Path(winreg.QueryValueEx(k, "InstallDir")[0])
    if not (folder / "inc" / "winfsp" / "winfsp.h").exists():
        sys.exit(f"winfsp: installed in {folder}, but without its developer files")
    print(f"WinFsp {VERSION} installed in {folder}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--install", action="store_true", help="install it (with its developer files)")
    args = ap.parse_args()
    msi = fetch()
    print(f"{msi} (SHA-256 {SHA256})")
    if args.install:
        install(msi)
    return 0


if __name__ == "__main__":
    sys.exit(main())
