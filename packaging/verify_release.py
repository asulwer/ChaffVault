"""Checks that your own build of a ChaffVault release is identical to the files GitHub published.

Build the release tag first (see docs/building.md, "Reproducible builds"), then, from the repository:

    python packaging/verify_release.py 2026.12.15                (Windows: after the msbuild step)
    python3 packaging/verify_release.py 2026.12.15               (Linux: after cmake and make_deb.sh)

It downloads SHA256SUMS.txt of release v<version> from GitHub and compares it with the SHA-256 of
your files: on Windows ChaffVault.exe, chaffvault-cli.exe (releases that list it) and the zip (made here with make_release.py, as the release
does), on Linux the .deb in dist/. Exits with status 1 if any file differs.

Only SHA256SUMS.txt is downloaded, and on Windows the pinned WinFsp installer that goes in the zip
(packaging/winfsp.py, checked against its SHA-256); nothing is uploaded. Uses only the standard library.
"""
import argparse
import hashlib
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def published_sums(repo: str, version: str) -> dict:
    url = f"https://github.com/{repo}/releases/download/v{version}/SHA256SUMS.txt"
    with urllib.request.urlopen(url, timeout=60) as r:
        text = r.read().decode("ascii")
    sums = {}
    for line in text.splitlines():
        m = re.fullmatch(r"([0-9a-f]{64}) [ *]?(.+)", line.strip())
        if m:
            sums[m[2]] = m[1]
    return sums


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("version", help="yyyy.MM.dd or yyyy.MM.dd.N")
    ap.add_argument("--repo", default="asulwer/ChaffVault")
    ap.add_argument("--sums", help="a SHA256SUMS.txt already downloaded, instead of fetching it")
    args = ap.parse_args()
    if not re.fullmatch(r"\d{4}\.\d{2}\.\d{2}(\.\d+)?", args.version):
        sys.exit(f"version must look like yyyy.MM.dd or yyyy.MM.dd.N, got {args.version!r}")
    v = args.version

    if args.sums:
        sums = {}
        for line in Path(args.sums).read_text(encoding="ascii").splitlines():
            m = re.fullmatch(r"([0-9a-f]{64}) [ *]?(.+)", line.strip())
            if m:
                sums[m[2]] = m[1]
    else:
        sums = published_sums(args.repo, v)

    mine = {}   # published name -> local file
    exe = ROOT / "bin/x64/Release/ChaffVault.exe"
    deb = ROOT / f"dist/chaffvault_{v}_amd64.deb"
    tmp = None
    if exe.is_file():
        mine["ChaffVault.exe"] = exe
        cli = exe.with_name("chaffvault-cli.exe")
        if cli.is_file() and "chaffvault-cli.exe" in sums:   # releases after 2026.12.11 list it
            mine["chaffvault-cli.exe"] = cli
        tmp = tempfile.TemporaryDirectory()
        if (ROOT / "packaging/winfsp.py").is_file():   # releases with the WinFsp installer in the zip
            subprocess.run([sys.executable, str(ROOT / "packaging/winfsp.py")], check=True, stdout=subprocess.DEVNULL)
        subprocess.run([sys.executable, str(ROOT / "packaging/make_release.py"), v, "--exe", str(exe), "--out", tmp.name],
                       check=True, stdout=subprocess.DEVNULL)
        mine[f"ChaffVault-{v}-win-x64.zip"] = Path(tmp.name) / f"ChaffVault-{v}-win-x64.zip"
    if deb.is_file():
        mine[deb.name] = deb
    if not mine:
        sys.exit("No build found: build the release tag first (bin/x64/Release/ChaffVault.exe on Windows, "
                 f"dist/chaffvault_{v}_amd64.deb on Linux).")

    bad = 0
    for name, path in mine.items():
        want = sums.get(name)
        got = sha256(path)
        if want is None:
            print(f"NOT LISTED  {name} (the release has no such file)")
            bad += 1
        elif want == got:
            print(f"identical   {got}  {name}")
        else:
            print(f"DIFFERENT   {name}\n            published {want}\n            yours     {got}")
            bad += 1
    if tmp:
        tmp.cleanup()
    if bad:
        print("\nSome files differ. Check that you built tag v" + v + " with the toolset named in its release notes, "
              "with -p:ChaffVaultVersion=" + v + " (Windows) or -DCHAFFVAULT_VERSION=" + v + " (Linux).")
        return 1
    print("\nYour build is identical to the published release.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
