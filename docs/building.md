---
title: Building from source
nav_order: 13
---

# Building from source
{: .no_toc }

1. TOC
{:toc}

## Requirements

* Windows 10/11, 64-bit.
* **Visual Studio 2026** with the **Desktop development with C++** workload (MSVC toolset v145 and a
  Windows 10/11 SDK).
* Git.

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
| `src/ChaffCore` | `ChaffCore.lib` | The engine: key derivation, ciphers, noise, formats |
| `tests/CoreTests` | `CoreTests.exe` | Self tests |
| `external/cryptopp/cryptlib.vcxproj` | `cryptlib.lib` | Crypto++ |

The executable is statically linked (`/MT`): it needs no Visual C++ runtime on the target computer.

## Run the tests

```powershell
.\bin\x64\Release\CoreTests.exe          # everything (includes a 40 MB file)
.\bin\x64\Release\CoreTests.exe --quick  # skips the large file test
```

The tests cover every cipher and noise level, decoys, keyfiles, wrong passwords, tampering, streaming,
format versions and statistics. They also open the **golden files** in `tests/CoreTests/golden/`: one
real locked file per released format. If a change ever breaks the ability to open old files, these tests
fail.

{: .warning }
`CoreTests.exe --make-golden` regenerates the golden files. Only do this when **adding** a new format,
never to make a failing test pass.

## Version number

The version is the build date. An MSBuild step in `src/ChaffVault/ChaffVault.vcxproj` writes
`BuildInfo.h` (version string and Windows version resource) before compiling.

## Third-party code

| Component | Version | License |
|---|---|---|
| [Dear ImGui](https://github.com/ocornut/imgui) | v1.93.1 | MIT |
| [Crypto++](https://github.com/weidai11/cryptopp) | 8.9 | Boost Software License 1.0 |
| [Argon2](https://github.com/P-H-C/phc-winner-argon2) | 20190702 | CC0 1.0 / Apache 2.0 |
| [EFF Large Wordlist](https://www.eff.org/dice) | 2016 | CC BY 3.0 US (embedded in `src/ChaffCore/Wordlist.cpp`) |

The submodules are unmodified. Two forced-include headers in `build/` adapt them:
`cryptopp_msvc_shim.h` (Visual Studio 2026 removed `stdext::make_checked_array_iterator`; applied to
Crypto++ by `Directory.Build.props`) and `argon2_msvc_shim.h` (keeps Argon2 from exporting symbols out of
the executable).

## Adding a container format

Formats are listed in `Formats()` in `src/ChaffCore/Crypto.cpp`, newest first.

1. Add a new entry at the top with a new id and label. **Never edit or remove an existing entry.**
2. Add the new format to `MakeGolden` / `TestGolden` in `tests/CoreTests/main.cpp` and generate its golden
   file with `--make-golden` (check that the existing golden files are unchanged).
3. Run the tests.
