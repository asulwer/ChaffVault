# winget package

`manifests/` mirrors the layout of [microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs).
The package installs the portable `ChaffVault.exe` from the release zip and adds a `chaffvault`
command alias.

## New release (automatic)

Publishing a GitHub release runs `.github/workflows/winget.yml`. It downloads the release zip, checks its
build provenance attestation, creates the manifests with `make_manifest.py` and submits them with
[wingetcreate](https://github.com/microsoft/winget-create).

It needs a repository secret **`WINGET_TOKEN`**: a classic personal access token with the `public_repo`
scope (Settings → Developer settings → Personal access tokens → Tokens (classic)). Without it the job is
skipped. The workflow can also be started by hand (Actions → winget → Run workflow) with a tag.

## New release (by hand)

```powershell
python packaging\winget\make_manifest.py 2026.12.15 <SHA-256 of the release zip>
winget validate --manifest .\packaging\winget\manifests\a\asulwer\ChaffVault\2026.12.15
wingetcreate submit .\packaging\winget\manifests\a\asulwer\ChaffVault\2026.12.15
```

`make_manifest.py` copies the newest version folder and updates the version, download URL, nested exe
path, release notes link, SHA-256 and release date.

## Test locally (optional, needs admin once)

```powershell
winget settings --enable LocalManifestFiles
winget install --manifest .\manifests\a\asulwer\ChaffVault\2026.12.01
```
