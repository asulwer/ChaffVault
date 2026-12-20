#!/bin/sh
# Builds the ChaffVault .deb (Debian 12+, Ubuntu 22.04+, Kubuntu) from a CMake build.
#
#   packaging/linux/make_deb.sh 2026.12.15 build dist      (or 2026.12.15.1: a further release that day)
#
# Writes dist/chaffvault_<version>_amd64.deb. Reproducible: fixed file order, owners, permissions and
# timestamps (SOURCE_DATE_EPOCH, default: the commit time), so the same binary gives the same .deb.
# Needs dpkg-dev (dpkg-shlibdeps computes the library dependencies).
set -eu

VERSION="$1"
BUILD="$2"
OUT="$3"
ROOT_DIR=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$ROOT_DIR/packaging/linux"
if ! printf '%s\n' "$VERSION" | grep -Eq '^[0-9]{4}\.[0-9]{2}\.[0-9]{2}(\.[0-9]+)?$'; then
  echo "version must look like yyyy.MM.dd or yyyy.MM.dd.N, got '$VERSION'" >&2
  exit 1
fi
: "${SOURCE_DATE_EPOCH:=$(git -C "$ROOT_DIR" log -1 --format=%ct)}"
export SOURCE_DATE_EPOCH

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
PKG="$STAGE/pkg"
DOC="$PKG/usr/share/doc/chaffvault"

install -D -m 0755 "$BUILD/chaffvault" "$PKG/usr/bin/chaffvault"
strip --strip-unneeded --remove-section=.comment --remove-section=.note "$PKG/usr/bin/chaffvault"
install -D -m 0755 "$BUILD/chaffvault-cli" "$PKG/usr/bin/chaffvault-cli"
strip --strip-unneeded --remove-section=.comment --remove-section=.note "$PKG/usr/bin/chaffvault-cli"
install -D -m 0644 "$HERE/chaffvault.desktop" "$PKG/usr/share/applications/chaffvault.desktop"
install -D -m 0644 "$HERE/chaffvault.svg" "$PKG/usr/share/icons/hicolor/scalable/apps/chaffvault.svg"
for size in 48 128 256; do   # fixed sizes for docks and menus that do not draw SVG icons
  install -D -m 0644 "$HERE/chaffvault-$size.png" "$PKG/usr/share/icons/hicolor/${size}x${size}/apps/chaffvault.png"
done
install -D -m 0644 "$HERE/io.github.asulwer.ChaffVault.metainfo.xml" \
  "$PKG/usr/share/metainfo/io.github.asulwer.ChaffVault.metainfo.xml"

# copyright (machine-readable format). Licenses that Debian ships in /usr/share/common-licenses are
# referenced; the others are included in full.
mkdir -p "$DOC"
indent() { sed -e 's/[[:space:]]*$//' -e 's/^$/./' -e 's/^/ /' "$1"; }
{
  cat <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: ChaffVault
Source: https://github.com/asulwer/ChaffVault

Files: *
Copyright: ChaffVault contributors
License: GPL-3.0+

Files: external/cryptopp/*
Copyright: Wei Dai and the Crypto++ project
License: BSL-1.0

Files: external/imgui/*
Copyright: Omar Cornut and Dear ImGui contributors
License: MIT

Files: external/argon2/*
Copyright: Daniel Dinu, Dmitry Khovratovich, Jean-Philippe Aumasson, Samuel Neves
License: CC0-1.0 or Apache-2.0

Files: external/mlkem-native/*
Copyright: The mlkem-native project authors
License: Apache-2.0 or MIT

Files: external/monocypher/*
Copyright: Loup Vaillant and Monocypher contributors
License: CC0-1.0

Files: src/ChaffCore/Wordlist.cpp
Copyright: Electronic Frontier Foundation
License: CC-BY-3.0-US

License: GPL-3.0+
 This program is free software: you can redistribute it and/or modify it under
 the terms of the GNU General Public License as published by the Free Software
 Foundation, either version 3 of the License, or (at your option) any later
 version.
 .
 On Debian systems, the complete text of the GNU General Public License version 3
 can be found in "/usr/share/common-licenses/GPL-3".

License: MIT
EOF
  indent "$ROOT_DIR/external/imgui/LICENSE.txt"
  printf '\nLicense: BSL-1.0\n'
  indent "$ROOT_DIR/external/cryptopp/License.txt"
  printf '\nLicense: CC0-1.0\n On Debian systems, the complete text of the CC0 1.0 Universal license can be\n found in "/usr/share/common-licenses/CC0-1.0".\n'
  printf '\nLicense: Apache-2.0\n On Debian systems, the complete text of the Apache License 2.0 can be found\n in "/usr/share/common-licenses/Apache-2.0".\n'
  printf '\nLicense: CC-BY-3.0-US\n'
  indent "$ROOT_DIR/packaging/EFF-Wordlist-NOTICE.txt"
} > "$DOC/copyright"
chmod 0644 "$DOC/copyright"

# Manual page.
mkdir -p "$PKG/usr/share/man/man1"
gzip -9n < "$HERE/chaffvault.1" > "$PKG/usr/share/man/man1/chaffvault.1.gz"
chmod 0644 "$PKG/usr/share/man/man1/chaffvault.1.gz"
gzip -9n < "$HERE/chaffvault-cli.1" > "$PKG/usr/share/man/man1/chaffvault-cli.1.gz"
chmod 0644 "$PKG/usr/share/man/man1/chaffvault-cli.1.gz"

# Debian changelog (required): one entry for this version.
DATE=$(date -u -d "@$SOURCE_DATE_EPOCH" -R)
printf 'chaffvault (%s) stable; urgency=medium\n\n  * ChaffVault %s. Changes:\n    https://github.com/asulwer/ChaffVault/blob/main/CHANGELOG.md\n\n -- asulwer <asulwer@users.noreply.github.com>  %s\n' \
  "$VERSION" "$VERSION" "$DATE" | gzip -9n > "$DOC/changelog.gz"
chmod 0644 "$DOC/changelog.gz"

# Library dependencies of the binary, as Debian names them (libfuse3 among them); fuse3 for
# fusermount3, which mounts a volume as a folder without root.
mkdir -p "$STAGE/debian"
printf 'Source: chaffvault\n\nPackage: chaffvault\nArchitecture: amd64\n' > "$STAGE/debian/control"
DEPENDS=$(cd "$STAGE" && dpkg-shlibdeps -O -e"pkg/usr/bin/chaffvault" -e"pkg/usr/bin/chaffvault-cli" | sed -n 's/^shlibs:Depends=//p')
[ -n "$DEPENDS" ] || { echo "dpkg-shlibdeps found no dependencies" >&2; exit 1; }

SIZE=$(du -sk --apparent-size "$PKG/usr" | cut -f1)
mkdir -p "$PKG/DEBIAN"
cat > "$PKG/DEBIAN/control" <<EOF
Package: chaffvault
Version: $VERSION
Architecture: amd64
Maintainer: asulwer <asulwer@users.noreply.github.com>
Installed-Size: $SIZE
Depends: $DEPENDS, fuse3
Recommends: zenity | kdialog
Suggests: dbus-bin | dbus
Section: utils
Priority: optional
Homepage: https://asulwer.github.io/ChaffVault/
Description: layered file encryption hidden in noise, with deniable decoys
 ChaffVault locks a copy of any file with a passphrase. The locked file has no
 header, no name and no visible structure: it looks like random bytes.
 .
 Optionally, a second, harmless decoy file is hidden in the same locked file
 with other passwords, the locked file is written as shares (any chosen number
 of which unlock it), and fake containers that cannot be told apart from real
 ones are created next to it.
 .
 Key derivation: Argon2id or scrypt. Encryption: a cascade of 1 to 3 ciphers
 with independent keys, authenticated with HMAC-SHA512 and BLAKE2b.
 .
 Volumes (experimental): encrypted containers, in a file or on a drive, that
 open as a folder (through FUSE).
EOF
chmod 0644 "$PKG/DEBIAN/control"
(cd "$PKG" && find usr -type f | LC_ALL=C sort | xargs md5sum) > "$PKG/DEBIAN/md5sums"
chmod 0644 "$PKG/DEBIAN/md5sums"

# Normalize for reproducibility, then build.
find "$PKG" -type d -exec chmod 0755 {} +
find "$PKG" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
mkdir -p "$OUT"
DEB="$OUT/chaffvault_${VERSION}_amd64.deb"
dpkg-deb --root-owner-group -Zxz --build "$PKG" "$DEB" >/dev/null
echo "$DEB"
