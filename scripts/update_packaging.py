#!/usr/bin/env python3
"""Update Agent Identity Graph Homebrew, Scoop and winget manifests from checksums.txt.

Usage:
  python3 scripts/update_packaging.py --version 0.6.1 --checksums dist/checksums.txt
  python3 scripts/update_packaging.py --version 0.6.1 --checksums dist/checksums.txt --repo . --check

The release workflow runs this after publishing a release; it rewrites the
version, download URLs, extract directory, test version and SHA-256 hashes in
Formula/aig.rb, bucket/aig.json and packaging/winget/Amirhosseing.Aig.yaml.
Stdlib only and deterministic: running it twice produces identical files.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

REPO = "Amirhosseing/agent-identity-graph"
FORMULA_REL = Path("Formula") / "aig.rb"
BUCKET_REL = Path("bucket") / "aig.json"
WINGET_REL = Path("packaging") / "winget" / "Amirhosseing.Aig.yaml"

PLATFORMS = (
    "darwin_amd64",
    "darwin_arm64",
    "linux_amd64",
    "linux_arm64",
    "windows_amd64",
)


def assets_for(version: str) -> dict[str, str]:
    assets = {}
    for platform in PLATFORMS:
        suffix = ".zip" if platform.startswith("windows_") else ".tar.gz"
        assets[platform] = f"aig_{version}_{platform}{suffix}"
    return assets


def parse_checksums(path: Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        parts = raw.split()
        if len(parts) < 2:
            continue
        digest, name = parts[0].lower(), parts[-1].lstrip("*")
        if re.fullmatch(r"[0-9a-f]{64}", digest):
            sums[name] = digest
    return sums


def render_formula(text: str, version: str, sums: dict[str, str], assets: dict[str, str]) -> str:
    out = re.sub(r'(?m)^(\s*version\s+)"[^"]+"', rf'\g<1>"{version}"', text)
    out = re.sub(r"(releases/download/)v[^/]+/", rf"\g<1>v{version}/", out)
    out = re.sub(
        r"aig_[0-9A-Za-z.+-]+_((?:darwin|linux)_(?:amd64|arm64)\.tar\.gz)",
        rf"aig_{version}_\1",
        out,
    )
    out = re.sub(r'"aig [0-9A-Za-z.+-]+"', f'"aig {version}"', out)
    lines = out.splitlines()
    for i, line in enumerate(lines):
        match = re.search(r'releases/download/v[^/]+/(aig_[^"/]+\.tar\.gz)"', line)
        if match and i + 1 < len(lines) and "sha256" in lines[i + 1]:
            asset = match.group(1)
            if asset not in sums:
                raise SystemExit(f"missing checksum for {asset}")
            lines[i + 1] = re.sub(
                r'sha256 "[0-9a-f]{64}"', f'sha256 "{sums[asset]}"', lines[i + 1]
            )
    return "\n".join(lines) + "\n"


def render_bucket(text: str, version: str, sums: dict[str, str], assets: dict[str, str]) -> str:
    data = json.loads(text)
    data["version"] = version
    asset = assets["windows_amd64"]
    if asset not in sums:
        raise SystemExit(f"missing checksum for {asset}")
    entry = data["architecture"]["64bit"]
    entry["url"] = f"https://github.com/{REPO}/releases/download/v{version}/{asset}"
    entry["hash"] = sums[asset]
    data["extract_dir"] = f"aig_{version}_windows_amd64"
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def render_winget(text: str, version: str, sums: dict[str, str], assets: dict[str, str]) -> str:
    asset = assets["windows_amd64"]
    extract_dir = f"aig_{version}_windows_amd64"
    lines = text.splitlines()
    out = []
    pending = ""
    for line in lines:
        stripped = line.strip()
        indent = line[: len(line) - len(line.lstrip())]
        if line.startswith("PackageVersion:"):
            line = f"PackageVersion: {version}"
        elif "releases/download/v" in line and "aig_" in line and "_windows_amd64.zip" in line:
            line = re.sub(r"releases/download/v[^/]+/", f"releases/download/v{version}/", line)
            line = re.sub(r"aig_[0-9A-Za-z.+-]+_windows_amd64\.zip", asset, line)
            pending = asset
        elif "RelativeFilePath:" in line and "aig_" in line:
            prefix = line[: line.index("RelativeFilePath:")]
            line = f"{prefix}RelativeFilePath: {extract_dir}/aig.exe"
        elif stripped.startswith("InstallerSha256:") and pending:
            if pending not in sums:
                raise SystemExit(f"missing checksum for {pending}")
            line = f"{indent}InstallerSha256: {sums[pending].upper()}"
            pending = ""
        out.append(line)
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Refresh Homebrew, Scoop and winget manifests from release checksums.txt."
    )
    parser.add_argument("--version", required=True, help="release version (leading v is optional)")
    parser.add_argument("--checksums", required=True, type=Path, help="path to release checksums.txt")
    parser.add_argument(
        "--repo",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="repository root containing Formula/, bucket/ and packaging/ (default: this script's repo)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify the manifests are up to date without writing changes",
    )
    args = parser.parse_args(argv)

    version = args.version.strip().lstrip("v")
    if not re.fullmatch(r"[0-9A-Za-z.+-]+", version):
        print(f"invalid version: {args.version!r}", file=sys.stderr)
        return 2
    if not args.checksums.is_file():
        print(f"checksums file not found: {args.checksums}", file=sys.stderr)
        return 2
    sums = parse_checksums(args.checksums)
    assets = assets_for(version)
    missing = [asset for asset in assets.values() if asset not in sums]
    if missing:
        print("checksums file is missing: " + ", ".join(missing), file=sys.stderr)
        return 2

    root = args.repo.resolve()
    targets = (
        (FORMULA_REL, render_formula),
        (BUCKET_REL, render_bucket),
        (WINGET_REL, render_winget),
    )
    stale = []
    for rel, renderer in targets:
        path = root / rel
        if not path.is_file():
            print(f"missing manifest: {path}", file=sys.stderr)
            return 2
        current = path.read_text(encoding="utf-8")
        updated = renderer(current, version, sums, assets)
        if current == updated:
            print(f"unchanged {rel.as_posix()} for v{version}")
            continue
        if args.check:
            stale.append(rel.as_posix())
            continue
        path.write_text(updated, encoding="utf-8", newline="\n")
        print(f"updated {rel.as_posix()} for v{version}")

    if args.check and stale:
        print("out of date: " + ", ".join(stale), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
