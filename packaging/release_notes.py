"""Write the GitHub release notes for a version.

    python packaging/release_notes.py 2026.12.15 dist --toolset "Visual Studio 2026 ..." \
        --linux-toolset "Ubuntu 22.04, gcc ..." --out notes.md

Combines the version's CHANGELOG.md section, the download list, the checksums from
dist/SHA256SUMS.txt and the instructions to verify the build.
"""

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = "asulwer/ChaffVault"


def changelog_section(version: str) -> str:
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    m = re.search(rf"(?ms)^## {re.escape(version)}\s*\n(.*?)(?=^## |\Z)", text)
    if not m:
        sys.exit(f"CHANGELOG.md has no '## {version}' section")
    # Changelog subsections (###) become second-level headings in the release.
    return re.sub(r"(?m)^### ", "## ", m.group(1).strip())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("version")
    ap.add_argument("dist")
    ap.add_argument("--toolset", default="Visual Studio 2026")
    ap.add_argument("--linux-toolset", default="Ubuntu 22.04")
    ap.add_argument("--out", default="notes.md")
    args = ap.parse_args()

    v = args.version
    sums = (Path(args.dist) / "SHA256SUMS.txt").read_text(encoding="ascii").strip()
    zip_name = f"ChaffVault-{v}-win-x64.zip"
    deb_name = f"chaffvault_{v}_amd64.deb"
    has_deb = (Path(args.dist) / deb_name).exists()
    linux = f"""
### Linux (Debian 12+, Ubuntu 22.04+, Kubuntu)

* **{deb_name}**: install with `sudo apt install ./{deb_name}`, or add the APT repository to get updates
  with the rest of the system (see [Install on Linux](https://asulwer.github.io/ChaffVault/linux.html)).
""" if has_deb else ""
    deb_verify = f"gh attestation verify {deb_name} --repo {REPO}\n" if has_deb else ""
    linux_built = f" and {args.linux_toolset}" if has_deb else ""

    notes = f"""{changelog_section(v)}

## Download

### Windows 10/11, 64-bit

* **{zip_name}**: the app with its license files and the WinFsp installer, which volumes need to open
  as drives (recommended).
* **ChaffVault.exe**: the app alone.
* **chaffvault-cli.exe**: the [command-line tool](https://asulwer.github.io/ChaffVault/cli.html) alone, to
  lock and unlock from scripts. It is also in the zip.

Portable executables: no installer, no registry keys or settings files. Only opening a volume as a drive
needs WinFsp: the app offers to install it from the zip.

> The executable is not code-signed, so Windows SmartScreen may show "Windows protected your PC".
> Choose *More info* → *Run anyway*, or verify it as described below.
{linux}
## Checksums (SHA-256)

```
{sums}
```

## Verify this release

These files were built by GitHub Actions from the tag `v{v}`, not on a personal computer. GitHub signed
a build provenance attestation that ties each file to that commit and workflow. With the
[GitHub CLI](https://cli.github.com/):

```
gh attestation verify {zip_name} --repo {REPO}
gh attestation verify ChaffVault.exe --repo {REPO}
gh attestation verify chaffvault-cli.exe --repo {REPO}
{deb_verify}```

The build is reproducible: building tag `v{v}` with the same toolset gives the same files, byte for
byte, and `python packaging/verify_release.py {v}` compares your build with this release (see
[Reproducible builds](https://asulwer.github.io/ChaffVault/building.html#reproducible-builds)). CI builds
every change twice and checks that the bytes match.

Built with {args.toolset}{linux_built}; all core tests pass.
"""
    Path(args.out).write_text(notes, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
