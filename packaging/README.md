# Packaging

The repository doubles as a Homebrew tap and a Scoop bucket for the latest
release binaries and ships a winget singleton manifest.

Package paths and identifiers:

| Channel | File | Identifier |
|---|---|---|
| Homebrew | [`Formula/aig.rb`](../Formula/aig.rb) | formula/class `aig` / `Aig` |
| Scoop | [`bucket/aig.json`](../bucket/aig.json) | manifest `aig` |
| winget | [`packaging/winget/Amirhosseing.Aig.yaml`](winget/Amirhosseing.Aig.yaml) | `Amirhosseing.Aig` |

## Homebrew (macOS and Linux)

```sh
brew tap Amirhosseing/agent-identity-graph https://github.com/Amirhosseing/agent-identity-graph && brew install aig
```

The formula uses `livecheck` with the GitHub latest-release strategy and installs
the `aig` binary from the `aig_<version>_<os>_<arch>.tar.gz` release archive.

## Scoop (Windows)

```powershell
scoop bucket add agent-identity-graph https://github.com/Amirhosseing/agent-identity-graph && scoop install aig
```

The manifest extracts `aig_<version>_windows_amd64.zip` and exposes `aig.exe` as
`aig`. `checkver` uses the GitHub latest release; `autoupdate` reads the hash
from the release `checksums.txt`.

## winget (Windows)

A winget singleton manifest (schema `1.6.0`) is maintained at
[`packaging/winget/Amirhosseing.Aig.yaml`](winget/Amirhosseing.Aig.yaml) with the
PackageIdentifier **`Amirhosseing.Aig`** (chosen to match the `aig` command and
package name used by Homebrew and Scoop). It installs the zip archive via
`NestedInstallerType: portable` with `PortableCommandAlias: aig`.

The release workflow refreshes `PackageVersion`, `InstallerUrl`,
`RelativeFilePath` and `InstallerSha256` from `dist/checksums.txt` after each
release. **Submission to the winget community repository is manual** and is not
automated by this repository: open a pull request against
[microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs) with the
manifest (for example `wingetcreate submit packaging/winget/Amirhosseing.Aig.yaml`).
Until that PR is merged, use Homebrew, Scoop, `go install` or the release archives.

## Updating manifests

[`scripts/update_packaging.py`](../scripts/update_packaging.py) is stdlib-only and
rewrites the version, URLs and SHA-256 hashes in all three manifests from a
release `checksums.txt`:

```sh
python3 scripts/update_packaging.py --version 0.6.1 --checksums dist/checksums.txt
python3 scripts/update_packaging.py --version 0.6.1 --checksums dist/checksums.txt --check
```

Release archives also ship CycloneDX SBOMs, cosign bundles and build-provenance
attestations; see the README section "Verifying releases".
