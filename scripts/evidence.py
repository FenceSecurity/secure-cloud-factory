#!/usr/bin/env python3
"""Build and verify portable, explicitly labeled JSON evidence bundles."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys

MAX_BYTES = 2 * 1024 * 1024
LABEL = re.compile(r"^[a-z][a-z0-9_-]{0,47}$")
REVISION = re.compile(r"^[0-9a-f]{40}$")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def create_bundle(out: Path, inputs: dict[str, Path], mode: str, revision: str) -> dict:
    if mode not in {"synthetic", "observed"}:
        raise ValueError("Mode must be synthetic or observed")
    if not inputs:
        raise ValueError("Select at least one sanitized JSON report")
    if revision != "uncommitted" and not REVISION.fullmatch(revision):
        raise ValueError("Revision must be a full lower-case Git SHA or uncommitted")
    if out.exists():
        raise ValueError("Output already exists; choose a new directory to preserve prior evidence")
    payloads: list[tuple[str, bytes]] = []
    for label, path in inputs.items():
        if not LABEL.fullmatch(label) or label == "manifest":
            raise ValueError("Evidence labels use lower-case letters, digits, underscores and hyphens")
        if path.is_symlink() or not path.is_file() or path.suffix.lower() != ".json":
            raise ValueError("Only regular sanitized JSON report files are accepted")
        if path.stat().st_size > MAX_BYTES:
            raise ValueError("Evidence report is larger than the 2 MiB limit")
        raw = path.read_bytes()
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError("Each JSON report must be an object")
        if any(key in parsed for key in ("planned_values", "resource_changes", "terraform_version", "serial", "private_key", "access_token")):
            raise ValueError("Raw Terraform state/plans and credential payloads are not evidence reports")
        if mode == "observed" and (parsed.get("fixture") is True or "synthetic" in str(parsed.get("source_kind", ""))):
            raise ValueError("Synthetic reports cannot be labeled observed")
        payloads.append((f"{label}.json", raw))
    manifest = {
        "schema_version": "1.0",
        "project": "secure-cloud-factory",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "evidence_mode": mode,
        "source_revision": revision,
        "assertion": "Demonstration evidence; no certification, independent audit, or production effectiveness claim",
        "files": [{"path": name, "sha256": sha256(raw), "size_bytes": len(raw)} for name, raw in payloads],
    }
    out.mkdir(parents=True, exist_ok=False)
    for name, raw in payloads:
        (out / name).write_bytes(raw)
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def verify_bundle(root: Path) -> list[str]:
    errors: list[str] = []
    manifest_path = root / "manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        return ["Missing regular manifest.json"]
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ["Unreadable manifest"]
    if not isinstance(manifest, dict) or manifest.get("schema_version") != "1.0":
        return ["Unsupported manifest schema"]
    entries = manifest.get("files")
    if not isinstance(entries, list) or not entries:
        return ["Manifest must list at least one file"]
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            errors.append("Malformed manifest file entry")
            continue
        name = entry.get("path")
        if not isinstance(name, str) or not LABEL.fullmatch(name.removesuffix(".json")) or not name.endswith(".json"):
            errors.append("Unsafe manifest filename")
            continue
        if name in seen or name == "manifest.json":
            errors.append("Duplicate or reserved manifest filename")
            continue
        seen.add(name)
        path = root / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
            errors.append(f"Missing, symlinked, or oversized evidence: {name}")
            continue
        raw = path.read_bytes()
        if len(raw) != entry.get("size_bytes") or sha256(raw) != entry.get("sha256"):
            errors.append(f"Integrity mismatch: {name}")
    extra = {path.name for path in root.iterdir()} - seen - {"manifest.json"}
    if extra:
        errors.append("Unlisted files are present")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create")
    create.add_argument("--output", required=True, type=Path)
    create.add_argument("--mode", required=True, choices=["synthetic", "observed"])
    create.add_argument("--revision", default="uncommitted")
    create.add_argument("--input", action="append", required=True, help="label=path-to-sanitized-report.json")
    verify = commands.add_parser("verify")
    verify.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "create":
            inputs = {}
            for item in args.input:
                if "=" not in item:
                    raise ValueError("Use --input label=path.json")
                label, path = item.split("=", 1)
                if label in inputs or label == "manifest":
                    raise ValueError("Duplicate or reserved input label")
                inputs[label] = Path(path)
            result = create_bundle(args.output, inputs, args.mode, args.revision)
            print(json.dumps({"created": str(args.output), "evidence_mode": result["evidence_mode"], "files": len(result["files"])}, indent=2))
            return 0
        errors = verify_bundle(args.directory)
        print(json.dumps({"integrity_verified": not errors, "errors": errors}, indent=2))
        return 1 if errors else 0
    except (OSError, ValueError, TypeError) as exc:
        print(f"Evidence operation failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

