#!/usr/bin/env python3
"""Validate the pinned, passive Pulse Hive profile manifest."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any


INTEGRATION_ROOT = Path(__file__).resolve().parent
REPOSITORY_ROOT = INTEGRATION_ROOT.parents[1]
MANIFEST_PATH = INTEGRATION_ROOT / "manifest.json"
ALLOWED_ROLES = {"mapper", "analyst", "hunter", "validator", "reporter"}
ALLOWED_RISKS = {"safe", "active", "intrusive"}
FORBIDDEN_PROFILE_MARKERS = (
    "curl ",
    "ffuf ",
    "masscan ",
    "nmap ",
    "nuclei ",
    "sqlmap ",
    "| bash",
    "| sh",
    "reverse shell",
    "credential stuffing",
)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_path(root: Path, relative: Any) -> Path:
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
        raise ValueError(f"invalid relative path: {relative!r}")
    unresolved = root.resolve() / relative
    candidate = unresolved.resolve()
    if root.resolve() not in candidate.parents or unresolved.is_symlink():
        raise ValueError(f"path escapes integration boundary: {relative}")
    if not candidate.is_file():
        raise ValueError(f"missing pinned file: {relative}")
    return candidate


def require_digest(path: Path, expected: Any) -> None:
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError(f"invalid SHA-256 for {path}")
    actual = sha256(path)
    if actual != expected:
        raise ValueError(f"digest mismatch for {path.relative_to(REPOSITORY_ROOT)}")


def validate() -> dict[str, Any]:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != 1:
        raise ValueError("unsupported manifest schema")
    if manifest.get("mode") != "passive-read-only":
        raise ValueError("integration must remain passive-read-only")
    if manifest.get("allowed_severities") != ["critical", "high"]:
        raise ValueError("severity allowlist must be exactly critical/high")
    if not re.fullmatch(r"[0-9a-f]{40}", str(manifest.get("source_commit") or "")):
        raise ValueError("source_commit must be a full Git object id")

    sources = manifest.get("source_agents")
    if not isinstance(sources, list) or not sources:
        raise ValueError("source_agents must be a non-empty list")
    source_names: set[str] = set()
    for source in sources:
        if not isinstance(source, dict):
            raise ValueError("invalid source agent entry")
        name = source.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9-]+", name):
            raise ValueError(f"invalid source agent name: {name!r}")
        if name in source_names:
            raise ValueError(f"duplicate source agent: {name}")
        if source.get("risk") not in ALLOWED_RISKS:
            raise ValueError(f"invalid risk tier for {name}")
        source_names.add(name)
        require_digest(safe_path(REPOSITORY_ROOT, source.get("file")), source.get("sha256"))

    profiles = manifest.get("profiles")
    if not isinstance(profiles, dict) or set(profiles) != ALLOWED_ROLES:
        raise ValueError("profiles must define the exact Pulse Hive role set")
    for role, profile in profiles.items():
        if not isinstance(profile, dict):
            raise ValueError(f"invalid profile for {role}")
        profile_path = safe_path(INTEGRATION_ROOT, profile.get("file"))
        require_digest(profile_path, profile.get("sha256"))
        text = profile_path.read_text(encoding="utf-8")
        if "PASSIVE REFERENCE PROFILE" not in text:
            raise ValueError(f"profile {role} lacks the passive marker")
        lowered = text.lower()
        marker = next((item for item in FORBIDDEN_PROFILE_MARKERS if item in lowered), None)
        if marker:
            raise ValueError(f"profile {role} contains forbidden marker: {marker}")
        provenance = profile.get("source_agents")
        if not isinstance(provenance, list) or not provenance:
            raise ValueError(f"profile {role} lacks source provenance")
        unknown = set(provenance) - source_names
        if unknown:
            raise ValueError(f"profile {role} references unknown source agents: {sorted(unknown)}")

    return {
        "ok": True,
        "source_commit": manifest["source_commit"],
        "source_agents": len(source_names),
        "profiles": sorted(profiles),
        "allowed_severities": manifest["allowed_severities"],
    }


def main() -> int:
    try:
        result = validate()
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"pulse-hive validation failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
