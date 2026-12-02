# winget package

`manifests/` mirrors the layout of [microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs).
The package installs the portable `ChaffVault.exe` from the release zip and adds a `chaffvault`
command alias.

## Validate

```powershell
winget validate --manifest .\manifests\a\asulwer\ChaffVault\2026.12.01
```

## Test locally (optional, needs admin once)

```powershell
winget settings --enable LocalManifestFiles
winget install --manifest .\manifests\a\asulwer\ChaffVault\2026.12.01
```

## Submit

Copy the version folder into a fork of `microsoft/winget-pkgs` at the same path and open a pull request,
or use [wingetcreate](https://github.com/microsoft/winget-create):

```powershell
wingetcreate submit .\manifests\a\asulwer\ChaffVault\2026.12.01
```

## New release

Create a folder for the new version, update `PackageVersion`, `InstallerUrl`, `InstallerSha256`
(SHA-256 of the release zip, upper case), `RelativeFilePath`, `ReleaseDate` and `ReleaseNotesUrl`.
