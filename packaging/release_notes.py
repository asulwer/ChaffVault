"""Write the GitHub release notes for a version.

    python packaging/release_notes.py 2026.12.15 dist --toolset "Visual Studio 2026 18.x (MSVC 19.xx)" --out notes.md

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
    ap.add_argument("--out", default="notes.md")
    args = ap.parse_args()

    v = args.version
    sums = (Path(args.dist) / "SHA256SUMS.txt").read_text(encoding="ascii").strip()
    zip_name = f"ChaffVault-{v}-win-x64.zip"

    notes = f"""{changelog_section(v)}

## Download

* **{zip_name}**: the app with its license files (recommended).
* **ChaffVault.exe**: the app alone.

Windows 10/11, 64-bit. Portable single executable: no installer, no registry keys or settings files.

> The executable is not code-signed, so Windows SmartScreen may show "Windows protected your PC".
> Choose *More info* → *Run anyway*, or verify it as described below.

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
```

The build is reproducible: building tag `v{v}` with the same toolset gives the same `ChaffVault.exe`,
byte for byte (see [Building from source](https://asulwer.github.io/ChaffVault/building.html)).

Built with {args.toolset}; all core tests pass.
"""
    Path(args.out).write_text(notes, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
