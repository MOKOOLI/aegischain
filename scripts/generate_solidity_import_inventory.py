#!/usr/bin/env python3
"""Build a local Solidity import/source inventory without claiming advisory coverage."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

IMPORT_RE = re.compile(r"""\bimport\s+(?:[^;]*?\s+from\s+)?["']([^"']+)["']\s*;""", re.DOTALL)


def mask_comments(source: str) -> str:
    """Replace comments with spaces while preserving strings and line positions."""
    out = list(source)
    i = 0
    state = "code"
    while i < len(source):
        ch = source[i]
        nxt = source[i + 1] if i + 1 < len(source) else ""
        if state == "code":
            if ch == "/" and nxt == "/":
                out[i] = out[i + 1] = " "
                i += 2
                state = "line"
                continue
            if ch == "/" and nxt == "*":
                out[i] = out[i + 1] = " "
                i += 2
                state = "block"
                continue
            if ch in {"'", '"'}:
                state = "single" if ch == "'" else "double"
        elif state == "line":
            if ch == "\n":
                state = "code"
            else:
                out[i] = " "
        elif state == "block":
            if ch == "*" and nxt == "/":
                out[i] = out[i + 1] = " "
                i += 2
                state = "code"
                continue
            if ch != "\n":
                out[i] = " "
        elif state in {"single", "double"}:
            quote = "'" if state == "single" else '"'
            if ch == "\\\\":
                i += 2
                continue
            if ch == quote:
                state = "code"
        i += 1
    return "".join(out)


def parse_remappings(text: str) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        left, target = line.split("=", 1)
        prefix = left.rsplit(":", 1)[-1]
        if not prefix or not target:
            raise ValueError(f"invalid Foundry remapping: {raw!r}")
        rows.append((prefix, target))
    return sorted(set(rows), key=lambda row: (-len(row[0]), row[0], row[1]))


def configured_roots(config: dict[str, Any]) -> list[str]:
    profile = config.get("profile", {}).get("default", {})
    roots = []
    for key in ("src", "test", "script", "libs"):
        value = profile.get(key)
        if isinstance(value, str):
            roots.append(value)
        elif isinstance(value, list):
            roots.extend(str(item) for item in value)
    return sorted(set(roots))


def _inside(root: Path, candidate: Path) -> bool:
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


def _safe_resolve(root: Path, candidate: Path) -> Path | None:
    cursor = candidate
    while cursor != root:
        if cursor.is_symlink():
            return None
        cursor = cursor.parent
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if not _inside(root, resolved) or not resolved.is_file():
        return None
    return resolved


def _resolve_import(
    root: Path, source: Path, specifier: str, remappings: list[tuple[str, str]]
) -> dict[str, str | None]:
    if specifier.startswith("."):
        target = _safe_resolve(root, source.parent / specifier)
        return {
            "resolution": "resolved_relative" if target else "unresolved_local",
            "resolved_path": target.relative_to(root).as_posix() if target else None,
            "remapping_prefix": None,
            "package_hint": None,
        }

    for prefix, destination in remappings:
        if specifier.startswith(prefix):
            candidate = root / destination / specifier[len(prefix):]
            target = _safe_resolve(root, candidate)
            return {
                "resolution": "resolved_remapped" if target else "unresolved_local",
                "resolved_path": target.relative_to(root).as_posix() if target else None,
                "remapping_prefix": prefix,
                "package_hint": prefix.rstrip("/"),
            }

    direct = _safe_resolve(root, root / specifier)
    if direct:
        return {
            "resolution": "resolved_root",
            "resolved_path": direct.relative_to(root).as_posix(),
            "remapping_prefix": None,
            "package_hint": None,
        }
    parts = specifier.split("/")
    hint = "/".join(parts[:2]) if specifier.startswith("@") and len(parts) > 1 else parts[0]
    return {
        "resolution": "unresolved_external",
        "resolved_path": None,
        "remapping_prefix": None,
        "package_hint": hint,
    }



def validate_external_import_policy(
    external_imports: list[dict[str, Any]], policy: dict[str, Any],
    *, now: datetime | None = None,
) -> list[dict[str, str]]:
    if policy.get("schema_version") != "1.0" or policy.get("default_action") != "deny":
        raise ValueError("Solidity import policy must use schema_version 1.0 and default_action deny")
    approvals = policy.get("approved_external_imports")
    if not isinstance(approvals, list):
        raise ValueError("approved_external_imports must be a list")
    current = now or datetime.now(timezone.utc)
    violations: list[dict[str, str]] = []
    for item in external_imports:
        specifier = str(item["specifier"])
        matches = [
            approval for approval in approvals
            if isinstance(approval, dict)
            and isinstance(approval.get("import_prefix"), str)
            and specifier.startswith(approval["import_prefix"])
        ]
        matches.sort(key=lambda approval: len(approval["import_prefix"]), reverse=True)
        if not matches:
            violations.append({"specifier": specifier, "reason": "no_explicit_approval"})
            continue
        approval = matches[0]
        required = (
            "approval_status", "package_name", "package_version", "owner", "approval_reference",
            "reviewed_at_utc", "expires_at_utc", "advisory_review_outcome",
            "advisory_review_evidence",
        )
        missing = [key for key in required if not str(approval.get(key, "")).strip()]
        if missing:
            violations.append({
                "specifier": specifier,
                "reason": "approval_missing_fields:" + ",".join(missing),
            })
            continue
        if approval["approval_status"] != "approved":
            violations.append({"specifier": specifier, "reason": "approval_not_approved"})
            continue
        if approval["package_version"].lower() in {"unknown", "latest", "*"}:
            violations.append({"specifier": specifier, "reason": "package_version_not_pinned"})
            continue
        if approval["advisory_review_outcome"] not in {"no_known_findings", "findings_triaged"}:
            violations.append({"specifier": specifier, "reason": "advisory_review_not_complete"})
            continue
        if not str(approval["advisory_review_evidence"]).startswith(("https://", "http://")):
            violations.append({"specifier": specifier, "reason": "advisory_review_evidence_not_url"})
            continue
        try:
            reviewed = datetime.fromisoformat(str(approval["reviewed_at_utc"]).replace("Z", "+00:00"))
            expires = datetime.fromisoformat(str(approval["expires_at_utc"]).replace("Z", "+00:00"))
            if reviewed.tzinfo is None or expires.tzinfo is None:
                raise ValueError("timestamps must include timezone")
        except ValueError:
            violations.append({"specifier": specifier, "reason": "approval_timestamps_invalid"})
            continue
        if expires <= current:
            violations.append({"specifier": specifier, "reason": "approval_expired"})
            continue
        if reviewed > current:
            violations.append({"specifier": specifier, "reason": "review_timestamp_in_future"})
            continue
    return violations

def build_inventory(
    *, repository_root: Path, foundry_config: Path, remappings_text: str = "",
    timestamp: str | None = None, import_policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    root = repository_root.resolve(strict=True)
    config = tomllib.loads(foundry_config.read_text(encoding="utf-8"))
    roots = configured_roots(config)
    if not roots:
        raise ValueError("Foundry config does not declare any Solidity source roots")
    remappings = parse_remappings(remappings_text)
    files: list[dict[str, Any]] = []
    all_imports: list[dict[str, Any]] = []
    for root_name in roots:
        directory = root / root_name
        if not directory.exists():
            continue
        resolved_dir = directory.resolve(strict=True)
        if not _inside(root, resolved_dir) or directory.is_symlink():
            raise ValueError(f"unsafe Solidity source root: {root_name}")
        for path in sorted(directory.rglob("*.sol")):
            if path.is_symlink():
                continue
            resolved = _safe_resolve(root, path)
            if resolved is None:
                continue
            relative = resolved.relative_to(root).as_posix()
            raw = resolved.read_bytes()
            source = raw.decode("utf-8")
            masked = mask_comments(source)
            imports = []
            for match in IMPORT_RE.finditer(masked):
                specifier = match.group(1)
                line = masked.count("\n", 0, match.start()) + 1
                result = _resolve_import(root, resolved, specifier, remappings)
                item = {
                    "source_path": relative,
                    "line": line,
                    "specifier": specifier,
                    **result,
                }
                imports.append(item)
                all_imports.append(item)
            files.append({
                "path": relative,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "size_bytes": len(raw),
                "import_count": len(imports),
                "imports": imports,
            })
    if not files:
        raise ValueError("No Solidity source files were found in configured Foundry roots")

    counts: dict[str, int] = {}
    for item in all_imports:
        counts[item["resolution"]] = counts.get(item["resolution"], 0) + 1
    unresolved_local = [item for item in all_imports if item["resolution"] == "unresolved_local"]
    unresolved_external = [item for item in all_imports if item["resolution"] == "unresolved_external"]
    policy = import_policy if import_policy is not None else {"schema_version": "1.0", "default_action": "deny", "approved_external_imports": []}
    policy_violations = validate_external_import_policy(unresolved_external, policy)
    return {
        "schema_version": "1.0",
        "document_type": "solidity_source_and_import_inventory",
        "source_commit": None,
        "captured_at_utc": timestamp or datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "inventory_scope": {
            "foundry_config": foundry_config.name,
            "source_roots": roots,
            "remappings": [{"prefix": p, "target": t} for p, t in remappings],
            "advisory_status": "not_scanned",
            "completeness": "source-file-and-import-reference-inventory-only",
            "limitations": [
                "Does not resolve package versions from import names.",
                "Does not query vulnerability databases or advisory services.",
                "Does not prove runtime reachability or deployed bytecode composition.",
                "Does not treat unresolved external imports as clean.",
                "Does not parse arbitrary package-manager lockfiles or compiler-generated artifacts.",
            ],
        },
        "summary": {
            "solidity_files": len(files),
            "import_references": len(all_imports),
            "resolution_counts": dict(sorted(counts.items())),
            "unresolved_local_imports": len(unresolved_local),
            "unresolved_external_imports": len(unresolved_external),
            "advisory_scans_performed": 0,
        },
        "unresolved_external_imports": unresolved_external,
        "unresolved_local_imports": unresolved_local,
        "external_import_policy": {
            "schema_version": policy["schema_version"],
            "default_action": policy["default_action"],
            "approved_external_imports": len(policy.get("approved_external_imports", [])),
            "status": "blocked" if policy_violations else "passed",
            "violations": policy_violations,
            "note": "Approval and advisory review references are human attestations; the inventory does not authenticate them or perform an advisory scan.",
        },
        "files": files,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--foundry-config", type=Path, default=Path("foundry.toml"))
    parser.add_argument("--remappings", type=Path)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--source-commit")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    remappings_text = args.remappings.read_text(encoding="utf-8") if args.remappings else ""
    policy = json.loads(args.policy.read_text(encoding="utf-8"))
    inventory = build_inventory(
        repository_root=args.root,
        foundry_config=args.root / args.foundry_config if not args.foundry_config.is_absolute() else args.foundry_config,
        remappings_text=remappings_text,
        import_policy=policy,
    )
    inventory["source_commit"] = args.source_commit
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(inventory, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), "source_commit": args.source_commit, **inventory["summary"]}, sort_keys=True))
    if inventory["summary"]["unresolved_local_imports"]:
        print("Unresolved local Solidity imports were found.", flush=True)
        return 1
    if inventory["external_import_policy"]["violations"]:
        print("External Solidity imports failed the explicit approval/advisory-review policy.", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
