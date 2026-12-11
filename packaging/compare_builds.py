"""Compares files of two builds of ChaffVault byte for byte (the reproducibility check in CI).

    python packaging/compare_builds.py <first build folder> <second build folder> <file> [<file>...]

Each file is a path relative to both folders. Prints the SHA-256 of each pair and exits with status 1
if any pair differs or is missing.
"""
import hashlib
import sys
from pathlib import Path


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def main() -> int:
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    first, second, files = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3:]
    bad = 0
    for rel in files:
        a, b = first / rel, second / rel
        if not a.is_file() or not b.is_file():
            print(f"MISSING    {rel}")
            bad += 1
            continue
        ha, hb = sha256(a), sha256(b)
        if ha == hb:
            print(f"identical  {ha}  {rel}")
        else:
            print(f"DIFFERENT  {rel}\n           {ha}  {a}\n           {hb}  {b}")
            bad += 1
    print("\nReproducible." if not bad else f"\n{bad} of {len(files)} files differ: the build is not reproducible.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
