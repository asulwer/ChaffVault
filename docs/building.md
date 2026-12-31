---
title: Building from source
nav_order: 13
---

# Building from source
{: .no_toc }

1. TOC
{:toc}

## Requirements

* **Windows**: Windows 10/11, 64-bit, and **Visual Studio 2026** with the **Desktop development with
  C++** workload (MSVC toolset v145 and a Windows 10/11 SDK).
* **Linux**: Debian 12+ or Ubuntu 22.04+ (GCC 11 or later), CMake 3.16+ and SDL 2
  (`sudo apt install build-essential cmake libsdl2-dev libfido2-dev libfuse3-dev pkg-config git`; `fuse3` to open
  volumes).
* Git.
* Python 3, for the WinFsp download, the command-line tests, packaging and release verification.

## Get the code

The third-party libraries are git submodules, so clone recursively:

```powershell
git clone --recurse-submodules https://github.com/asulwer/ChaffVault.git
```

In an existing clone without the submodules:

```powershell
git submodule update --init
```

## Build

Open `ChaffVault.slnx` in Visual Studio, choose **Release | x64** and build. Or from a
*Developer PowerShell for VS*:

```powershell
msbuild ChaffVault.slnx -p:Configuration=Release -p:Platform=x64 -m
```

Outputs go to `bin\x64\Release\`:

| Project | Output | What |
|---|---|---|
| `src/ChaffVault` | `ChaffVault.exe` | The application (Win32 + Direct3D 11 + Dear ImGui) |
| `src/ChaffCli` | `chaffvault-cli.exe` | The command-line tool |
| `src/ChaffCore` | `ChaffCore.lib` | The engine: key derivation, ciphers, noise, formats |
| `src/ChaffVolume` | `ChaffVolume.lib` | Volumes: the encrypted file system and its WinFsp bridge |
| `tests/CoreTests` | `CoreTests.exe` | Self tests |
| `tests/VolumeTests` | `VolumeTests.exe` | Volume tests |
| `external/cryptopp/cryptlib.vcxproj` | `cryptlib.lib` | Crypto++ |

The executables are statically linked (`/MT`): they need no Visual C++ runtime on the target computer.

Opening volumes as drives needs [WinFsp](https://winfsp.dev)'s developer files at build time (its DLL is
loaded only when a volume is opened, so the programs run without it). The release uses a pinned version:

```powershell
python packaging/winfsp.py --install     # downloads it, checks its SHA-256, installs it (admin)
```

Without it the build still works, but cannot open volumes as drives; `-p:RequireWinFsp=true` (as CI and
releases use) makes that an error. `packaging/make_release.py` puts the same installer in the zip.

## Build on Linux

```sh
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
build/chaffvault
```

`CMakeLists.txt` builds Crypto++ with its own makefile (from a copy, so the submodule stays clean),
Argon2, mlkem-native, Monocypher, the engine, the volume library (with libfuse 3), Dear ImGui with its
SDL2 and OpenGL 3 backends, and:

| Output | What |
|---|---|
| `build/chaffvault` | The application (SDL2 + OpenGL 3 + Dear ImGui) |
| `build/chaffvault-cli` | The command-line tool |
| `build/CoreTests` | Engine self tests (run from the repository root, for the golden files) |
| `build/VolumeTests` | Volume tests (format, crash safety, and mounting through FUSE when it is available) |
| `build/PlatformTests` | Tests of the Linux platform layer (output files, paths) |

Everything is built with the usual hardening flags (stack protector, `_FORTIFY_SOURCE`, PIE, full RELRO,
CET) and without build paths in the binaries. `-DCHAFFVAULT_VERSION=yyyy.MM.dd[.N]` pins the version (the
default is today's date). `packaging/linux/make_deb.sh <version> build dist` packages the `.deb`; it needs
`dpkg-dev`.

## Run the tests

```powershell
.\bin\x64\Release\CoreTests.exe          # everything (includes a 40 MB file)
.\bin\x64\Release\CoreTests.exe --quick  # skips the large file test
.\bin\x64\Release\VolumeTests.exe        # volumes (--quick for a shorter run; the drive test needs WinFsp)
python tests\cli_test.py .\bin\x64\Release\chaffvault-cli.exe   # the command-line tool, end to end
```

On Linux, from the repository root:

```sh
build/CoreTests && build/VolumeTests && build/PlatformTests
python3 tests/cli_test.py build/chaffvault-cli
```

The volume tests skip the mount test when WinFsp (Windows) or FUSE (Linux) is missing.

The tests cover every cipher and noise level, decoys, keyfiles, wrong passwords, tampering, streaming,
format versions and statistics. They also open the **golden files** in `tests/CoreTests/golden/`: one
real locked file per released format. If a change ever breaks the ability to open old files, these tests
fail.

{: .warning }
`CoreTests.exe --make-golden` regenerates the golden files. Only do this when **adding** a new format,
never to make a failing test pass.

## Fuzzing

`tests/Fuzz` is a libFuzzer + AddressSanitizer build of the engine (not part of the solution). It feeds
random containers, damaged (compressed) containers, random round trips with and without compression, and
random splits and joins of shares to the engine, and stops on any crash, memory error, unlock or join that
returns anything but the exact original data, or join that rebuilds something from too few shares.

```powershell
msbuild tests\Fuzz\Fuzz.vcxproj -p:Configuration=Release -p:Platform=x64
# The AddressSanitizer runtime DLL is in the MSVC bin folder:
$env:PATH = "$(Split-Path (Get-Command cl).Source);$env:PATH"   # from a Developer PowerShell
mkdir corpus; .\bin\x64\Release\Fuzz.exe -max_total_time=600 corpus
```

## Version number

The version is the build date. An MSBuild step in `src/ChaffVault/ChaffVault.vcxproj` writes
`BuildInfo.h` (version string and Windows version resource) before compiling. Release builds pin it to
the release tag with `-p:ChaffVaultVersion=yyyy.MM.dd` (or `yyyy.MM.dd.N` for a further release on the same
day).

## Reproducible builds

Builds are deterministic, so anyone can rebuild a release and check that it is exactly the published
one, byte for byte:

* **Windows** (`Directory.Build.targets`: `/Brepro`, `/experimental:deterministic`, `/pathmap`,
  `/PDBALTPATH`): no timestamps and no build folder paths end up in `ChaffVault.exe` and
  `chaffvault-cli.exe`. The zip is made with fixed order and timestamps and no compression.
* **Linux** (`-ffile-prefix-map`, no debug info, `--build-id=sha1`): no build paths in the binaries. The
  `.deb` has fixed file order, owners, permissions and timestamps (`SOURCE_DATE_EPOCH`, the commit time).

CI checks this on every change: it builds each commit twice, in two folders with different names, on
Windows and on Linux, and fails if any byte of the app, the command-line tool, the zip or the `.deb`
differs (`packaging/compare_builds.py`).

To check an official release yourself, build its tag with the toolset named in the release notes, then
run `packaging/verify_release.py`, which downloads the release's `SHA256SUMS.txt` and compares (here
for a version 2026.12.20):

```powershell
git clone --recurse-submodules --branch v2026.12.20 https://github.com/asulwer/ChaffVault.git
cd ChaffVault
python packaging/winfsp.py --install   # releases from 2026.12.20 on
msbuild ChaffVault.slnx -p:Configuration=Release -p:Platform=x64 -p:ChaffVaultVersion=2026.12.20 -p:RequireWinFsp=true -m
python packaging/verify_release.py 2026.12.20
```

From 2026.12.20 on, releases are built with the pinned WinFsp's developer files installed, and a build
without them gives a different exe. Version 2026.12.19 was built without WinFsp: rebuild it on a computer
without WinFsp's developer files, and without `-p:RequireWinFsp=true`. Older releases do not use WinFsp.
`verify_release.py` downloads the pinned WinFsp installer itself, to rebuild the zip.

On Linux (Ubuntu 22.04, like the release):

```sh
git clone --recurse-submodules --branch v2026.12.20 https://github.com/asulwer/ChaffVault.git
cd ChaffVault
cmake -B build -DCMAKE_BUILD_TYPE=Release -DCHAFFVAULT_VERSION=2026.12.20 && cmake --build build -j"$(nproc)"
packaging/linux/make_deb.sh 2026.12.20 build dist
python3 packaging/verify_release.py 2026.12.20
```

On Windows the release notes name the Visual Studio version, the MSVC tools version and the Windows SDK
build; use the same ones. The compiler's own architecture matters too: the x86-hosted and the
x64-hosted MSVC compilers generate different code from the same source. From 2026.12.11 on,
`Directory.Build.props` always picks the x64-hosted one, so it doesn't matter which `msbuild` you run
(CI checks this by building one copy with each). Releases up to 2026.12.06.3 were built with the
x86-hosted compiler: to rebuild one of those, run the 32-bit MSBuild,
`"C:\Program Files\Microsoft Visual Studio\18\<edition>\MSBuild\Current\Bin\MSBuild.exe"`, not the one
in `Bin\amd64`.

`verify_release.py` is in releases after 2026.12.06.3; for older tags, run it from a newer checkout's
`packaging` folder copied into the old one.

{: .note }
In 2026.12.02 the exe is reproducible, but the zip was still compressed, and compressed bytes depend on
the zlib version of the Python that made it. Its contents are identical to a local build; compare the
files inside, or the exe, rather than the zip checksum. Later zips are stored uncompressed.

{: .note }
Version 2026.12.01 was built on a personal computer before deterministic builds and attestations were
added; it cannot be reproduced byte for byte or verified with `gh attestation`. Later releases can.

## Verify a downloaded release

Releases are built by GitHub Actions (`.github/workflows/release.yml`) from the tagged commit, and each
file carries a signed [build provenance attestation](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations).
With the [GitHub CLI](https://cli.github.com/):

```powershell
gh attestation verify ChaffVault.exe --repo asulwer/ChaffVault
```

This confirms that the file was built by this repository's release workflow, and from which commit.

## Continuous integration

Every push to main and every pull request is built and tested (`ci.yml`), and the code is scanned by
CodeQL (`codeql.yml`). The Windows job installs the pinned WinFsp and builds with
`-p:RequireWinFsp=true`. Both jobs run the engine, volume and command-line tests. The Linux job builds on
Ubuntu 22.04, also runs `PlatformTests`, builds the `.deb`, checks it with `lintian`, installs it and
starts the app on a virtual display. `fuzz.yml` fuzzes the engine for 5 minutes on every pull request that changes it or a library under `external/` (before merging), for 15 minutes after each such change reaches main, and for 30 minutes every night. Dependabot keeps the workflow actions current, and `dependencies.yml` checks every week and opens an
issue when Crypto++, Dear ImGui, Argon2, mlkem-native or Monocypher publish a new release, and when a
commit after the pinned one in Crypto++, Argon2, mlkem-native or Monocypher looks like a fix.

## Third-party code

| Component | Version | License |
|---|---|---|
| [Dear ImGui](https://github.com/ocornut/imgui) | v1.93.1 | MIT |
| [Crypto++](https://github.com/weidai11/cryptopp) | 8.9.0 + upstream fixes (`a0156e2`, 2026-12-18) | Boost Software License 1.0 |
| [Argon2](https://github.com/P-H-C/phc-winner-argon2) | 20190702 | CC0 1.0 / Apache 2.0 |
| [mlkem-native](https://github.com/pq-code-package/mlkem-native) | v2.1.0 | Apache 2.0 / ISC / MIT |
| [Monocypher](https://github.com/LoupVaillant/Monocypher) | 4.0.3 + 18 commits (`00264d3`, 2026-12-21) | CC0 1.0 / BSD 2-clause |
| [EFF Large Wordlist](https://www.eff.org/dice) | 2016 | CC BY 3.0 US (embedded in `src/ChaffCore/Wordlist.cpp`) |
| [WinFsp](https://github.com/winfsp/winfsp) | 2.2 (2.2.26323, pinned in `packaging/winfsp.py`) | GPLv3 with a FLOSS exception (linked to its DLL; its installer is in the release zip) |
| [libfuse](https://github.com/libfuse/libfuse) | 3, from the distribution | LGPL 2.1 (Linux) |
| [libfido2](https://github.com/Yubico/libfido2) | from the distribution | BSD 2-clause (Linux; Windows uses its WebAuthn API) |
| [SDL 2](https://www.libsdl.org/) | from the distribution | zlib (Linux) |

Crypto++ is pinned to a commit of its `master` branch rather than the 8.9.0 release (2023), for fixes
that are not released yet: among them a wrong ChaCha/XChaCha20 keystream on the SSE2 code path
([#1362](https://github.com/weidai11/cryptopp/issues/1362)) and a buffer overrun in the DEFLATE decoder
([#1368](https://github.com/weidai11/cryptopp/issues/1368)). `CoreTests` checks that the AVX2, SSE2 and
plain ChaCha code give the same keystream, using the upstream test vectors and an XChaCha20 case.

The submodules are unmodified. Two forced-include headers in `build/` adapt them:
`cryptopp_msvc_shim.h` (Visual Studio 2026 removed `stdext::make_checked_array_iterator`; applied to
Crypto++ by `Directory.Build.props`) and `argon2_msvc_shim.h` (keeps Argon2 from exporting symbols out of
the executable).

## Adding a container format

Formats are listed in `Formats()` in `src/ChaffCore/Crypto.cpp`, newest first.

1. Add a new entry with a new id and label, before the entries it should be tried before (the first entry
   with a KDF is the one Lock uses). To try it at no extra cost, give it the `kdfLabel`/`kdfId` of an
   existing format with the same KDF and list it next to that format. **Never edit or remove an existing
   entry.**
2. Add the new format to `MakeGolden` / `TestGolden` in `tests/CoreTests/main.cpp` and generate its golden
   file with `--make-golden` (check that the existing golden files are unchanged).
3. Run the tests.
