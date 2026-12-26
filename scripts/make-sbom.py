#!/usr/bin/env python3
"""Generate CycloneDX 1.5 SBOMs for release archives and rewrite checksums.txt.

Usage:
    python3 scripts/make-sbom.py --dist DIR --tool "Tool Name" --version X.Y.Z \
        [--timestamp RFC3339] [--binary aig]

For every dist/*.tar.gz and dist/*.zip archive, each regular file member is
hashed (SHA-256) and recorded as a CycloneDX component in
dist/<archive stem>.cdx.json. Afterwards dist/checksums.txt is rewritten from
scratch to cover all archives and SBOMs. Stdlib only; deterministic output.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import sys
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

SBOM_TOOL_NAME = "agentsec-make-sbom"
SBOM_TOOL_VERSION = "1.0.0"
ARCHIVE_SUFFIXES = (".tar.gz", ".zip")
CHUNK_SIZE = 1024 * 1024


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate CycloneDX 1.5 SBOMs for release archives and rewrite checksums.txt."
    )
    parser.add_argument("--dist", required=True, help="directory containing release archives")
    parser.add_argument("--tool", required=True, help="tool display name (e.g. 'Agent Identity Graph')")
    parser.add_argument("--version", required=True, help="release version without leading v")
    parser.add_argument("--timestamp", default=None, help="RFC 3339 timestamp for metadata.timestamp")
    parser.add_argument(
        "--binary",
        default="aig",
        help="main executable name inside archives, with or without .exe (default: aig)",
    )
    return parser.parse_args(argv)


def resolve_timestamp(explicit: str | None) -> str:
    if explicit:
        return explicit
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch:
        return datetime.fromtimestamp(int(epoch), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_member_path(name: str) -> str:
    path = name.replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path


def archive_stem(archive_name: str) -> str:
    for suffix in ARCHIVE_SUFFIXES:
        if archive_name.endswith(suffix):
            return archive_name[: -len(suffix)]
    raise ValueError(f"unsupported archive name: {archive_name}")


def sbom_name_for(archive_name: str) -> str:
    return archive_stem(archive_name) + ".cdx.json"


def iter_archive_members(path: Path):
    """Yield (member_path, readable_binary_stream) for regular files only."""
    name = path.name
    if name.endswith(".tar.gz"):
        with tarfile.open(path, "r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                stream = tf.extractfile(member)
                if stream is None:
                    continue
                yield member.name, stream
    elif name.endswith(".zip"):
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                # Skip symlinks stored in zip archives.
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    continue
                with zf.open(info) as stream:
                    yield info.filename, stream
    else:
        raise ValueError(f"unsupported archive name: {name}")


def hash_stream(stream) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    while True:
        chunk = stream.read(CHUNK_SIZE)
        if not chunk:
            break
        digest.update(chunk)
        size += len(chunk)
    return digest.hexdigest(), size


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_components(archive_path: Path, version: str, binary_names: set[str]) -> list[dict]:
    archive_name = archive_path.name
    components = []
    for raw_path, stream in iter_archive_members(archive_path):
        digest, size = hash_stream(stream)
        path = normalize_member_path(raw_path)
        base = posixpath.basename(path)
        comp_type = "application" if base in binary_names else "file"
        components.append(
            {
                "type": comp_type,
                "name": path,
                "version": version,
                "hashes": [{"alg": "SHA-256", "content": digest}],
                "properties": [
                    {"name": "archive", "value": archive_name},
                    {"name": "path", "value": path},
                    {"name": "size_bytes", "value": str(size)},
                ],
            }
        )
    return components


def build_sbom(tool: str, version: str, timestamp: str, components: list[dict]) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": SBOM_TOOL_NAME,
                        "version": SBOM_TOOL_VERSION,
                    }
                ]
            },
            "component": {"type": "application", "name": tool, "version": version},
        },
        "components": components,
    }


def rewrite_checksums(dist: Path) -> int:
    entries = sorted(
        p
        for p in dist.iterdir()
        if p.is_file()
        and (p.name.endswith(".tar.gz") or p.name.endswith(".zip") or p.name.endswith(".cdx.json"))
    )
    lines = [f"{sha256_file(p)}  {p.name}" for p in entries]
    (dist / "checksums.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return len(lines)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    dist = Path(args.dist)
    if not dist.is_dir():
        print(f"error: dist directory not found: {dist}", file=sys.stderr)
        return 1
    archives = sorted(
        p for p in dist.iterdir() if p.is_file() and p.name.endswith(ARCHIVE_SUFFIXES)
    )
    if not archives:
        print(f"error: no .tar.gz or .zip archives found in {dist}", file=sys.stderr)
        return 1
    timestamp = resolve_timestamp(args.timestamp)
    binary_names = {args.binary, args.binary + ".exe"}

    for archive_path in archives:
        components = build_components(archive_path, args.version, binary_names)
        # Deterministic ordering: by (archive, path).
        components.sort(
            key=lambda c: (
                next(p["value"] for p in c["properties"] if p["name"] == "archive"),
                next(p["value"] for p in c["properties"] if p["name"] == "path"),
            )
        )
        sbom = build_sbom(args.tool, args.version, timestamp, components)
        out_path = dist / sbom_name_for(archive_path.name)
        out_path.write_text(json.dumps(sbom, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        print(f"wrote {out_path} ({len(components)} components)")

    count = rewrite_checksums(dist)
    print(f"wrote {dist / 'checksums.txt'} ({count} entries)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
