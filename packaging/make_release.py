"""Package a ChaffVault release deterministically.

    python packaging/make_release.py 2026.12.01 [--exe bin/x64/Release/ChaffVault.exe] [--out dist]

Writes into the output folder:
    ChaffVault-<version>-win-x64.zip   the app, the command-line tool, the WinFsp installer (volumes as
                                       drives), LICENSE, README.md and third-party licenses
    ChaffVault.exe                     the app alone
    chaffvault-cli.exe                 the command-line tool alone
    SHA256SUMS.txt                     checksums of all three

The zip is reproducible: entries are sorted, every timestamp is the release date, text files use CRLF
line endings, permissions are fixed and nothing is compressed (deflate output differs between zlib
versions, so a compressed zip would depend on the Python build). The same exe always gives the same zip,
byte for byte, with any Python 3.

The WinFsp installer is the pinned one from packaging/winfsp.py (run that first; its SHA-256 is checked
again here).
"""

import argparse
import hashlib
import re
import shutil
import sys
import zipfile
from pathlib import Path

import winfsp

ROOT = Path(__file__).resolve().parent.parent

# (path inside the zip folder, source relative to the repository root)
TEXT_FILES = [
    ("LICENSE", "LICENSE"),
    ("README.md", "README.md"),
    ("licenses/Argon2-LICENSE.txt", "external/argon2/LICENSE"),
    ("licenses/CryptoPP-License.txt", "external/cryptopp/License.txt"),
    ("licenses/Dear-ImGui-LICENSE.txt", "external/imgui/LICENSE.txt"),
    ("licenses/mlkem-native-LICENSE.txt", "external/mlkem-native/LICENSE"),
    ("licenses/Monocypher-LICENCE.md", "external/monocypher/LICENCE.md"),
    ("licenses/EFF-Wordlist-NOTICE.txt", "packaging/EFF-Wordlist-NOTICE.txt"),
    ("licenses/WinFsp-License.txt", "packaging/WinFsp-License.txt"),
]


def crlf(data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")


def add(zf: zipfile.ZipFile, name: str, data: bytes, date_time) -> None:
    info = zipfile.ZipInfo(name, date_time=date_time)
    info.compress_type = zipfile.ZIP_STORED
    info.create_system = 0          # MS-DOS: no Unix permission bits
    info.external_attr = 0x20       # FILE_ATTRIBUTE_ARCHIVE
    zf.writestr(info, data)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("version", help="yyyy.MM.dd or yyyy.MM.dd.N")
    ap.add_argument("--exe", default=str(ROOT / "bin/x64/Release/ChaffVault.exe"))
    ap.add_argument("--cli", default=None, help="chaffvault-cli.exe (default: next to --exe)")
    ap.add_argument("--out", default=str(ROOT / "dist"))
    ap.add_argument("--winfsp", default=str(winfsp.MSI), help="the WinFsp installer (default: from packaging/winfsp.py)")
    args = ap.parse_args()

    m = re.fullmatch(r"(\d{4})\.(\d{2})\.(\d{2})(?:\.\d+)?", args.version)
    if not m:
        sys.exit(f"version must look like yyyy.MM.dd or yyyy.MM.dd.N, got {args.version!r}")
    date_time = (int(m[1]), int(m[2]), int(m[3]), 0, 0, 0)

    exe = Path(args.exe)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    folder = f"ChaffVault-{args.version}-win-x64"
    cli = Path(args.cli) if args.cli else exe.with_name("chaffvault-cli.exe")
    entries = [(f"{folder}/ChaffVault.exe", exe.read_bytes()), (f"{folder}/chaffvault-cli.exe", cli.read_bytes())]
    entries += [(f"{folder}/{name}", crlf((ROOT / src).read_bytes())) for name, src in TEXT_FILES]
    msi = Path(args.winfsp)
    if not msi.exists():
        sys.exit(f"{msi} is missing: run python packaging/winfsp.py first")
    if sha256(msi) != winfsp.SHA256:
        sys.exit(f"{msi} is not the pinned WinFsp installer (SHA-256 {winfsp.SHA256})")
    entries.append((f"{folder}/{msi.name}", msi.read_bytes()))
    entries.sort(key=lambda e: e[0])

    zip_path = out / f"{folder}.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        for name, data in entries:
            add(zf, name, data, date_time)

    copies = []
    for src, name in ((exe, "ChaffVault.exe"), (cli, "chaffvault-cli.exe")):
        dst = out / name
        if src.resolve() != dst.resolve():
            shutil.copyfile(src, dst)
        copies.append(dst)

    sums = out / "SHA256SUMS.txt"
    sums.write_text(
        "".join(f"{sha256(p)}  {p.name}\n" for p in (zip_path, *copies)), encoding="ascii", newline="\n"
    )
    print(sums.read_text(), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
