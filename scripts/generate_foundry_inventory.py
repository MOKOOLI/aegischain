#!/usr/bin/env python3
"""Create a scoped CycloneDX inventory of Foundry tools and Git submodules.

This does not infer arbitrary Solidity package imports or perform vulnerability
analysis. An incomplete composition is intentional and must remain visible.
"""
from __future__ import annotations
import argparse, hashlib, json, re, uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

REPO_URL = "https://github.com/MOKOOLI/aegischain"

def parse_submodules(text: str) -> list[dict[str, str]]:
    rows = []
    states = {" ": "checked_out", "+": "revision_mismatch", "-": "not_initialized", "U": "merge_conflict"}
    for line in text.splitlines():
        if not line.strip():
            continue
        match = re.match(r"^([ +-U]?)([0-9a-fA-F]{40})\\s+(\\S+)(?:\\s+\\(([^)]+)\\))?$", line)
        if not match:
            raise ValueError(f"Unrecognized git submodule status line: {line!r}")
        prefix, revision, path, description = match.groups()
        rows.append({"path": path, "revision": revision.lower(), "state": states[prefix or " "], "description": description or ""})
    return sorted(rows, key=lambda row: row["path"])

def parse_solidity_source_units(text: str) -> list[dict[str, str]]:
    units = {}
    for line in text.splitlines():
        match = re.match(r"^\\s*(?:[├└]──\\s*)?(.+?\\.sol)\\s+=([^\\s]+)\\s*$", line)
        if match:
            path, compiler = match.groups()
            units[path] = compiler
    return [{"path": path, "compiler": units[path]} for path in sorted(units)]

def purl(kind: str, name: str, version: str) -> str:
    return f"pkg:generic/{kind}/{quote(name, safe='-._~')}@{quote(version, safe='-._~')}"

def build_bom(*, source_commit: str, forge_version: str, cast_version: str,
              solc_version: str, submodules_text: str, forge_tree_text: str,
              timestamp: str, project_version: str = "0.1.0") -> dict:
    if not re.fullmatch(r"[0-9a-fA-F]{40}", source_commit):
        raise ValueError("source_commit must be a full 40-character Git SHA")
    submodules = parse_submodules(submodules_text)
    source_units = parse_solidity_source_units(forge_tree_text)
    root_ref = purl("application", "aegischain", source_commit.lower())
    components, dependency_refs = [], []
    for item in submodules:
        ref = purl("git-submodule", item["path"], item["revision"])
        components.append({
            "type": "library", "bom-ref": ref, "name": item["path"],
            "version": item["revision"], "purl": ref,
            "properties": [
                {"name": "aegischain:git:path", "value": item["path"]},
                {"name": "aegischain:git:revision", "value": item["revision"]},
                {"name": "aegischain:git:checkout-state", "value": item["state"]},
            ],
        })
        dependency_refs.append(ref)
    source_digest = hashlib.sha256(json.dumps(source_units, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    properties = [
        {"name": "aegischain:source:commit", "value": source_commit.lower()},
        {"name": "aegischain:inventory:scope", "value": "Foundry toolchain and exact Git submodule revisions; not a complete Solidity package or vulnerability inventory"},
        {"name": "aegischain:foundry:submodule-count", "value": str(len(submodules))},
        {"name": "aegischain:solidity:source-unit-count", "value": str(len(source_units))},
        {"name": "aegischain:solidity:source-units-sha256", "value": source_digest},
        {"name": "aegischain:inventory:external-solidity-libraries", "value": "not-inferred-from-import-graph"},
        {"name": "aegischain:toolchain:forge-version", "value": forge_version},
        {"name": "aegischain:toolchain:cast-version", "value": cast_version},
        {"name": "aegischain:toolchain:solc-version", "value": solc_version},
    ]
    if not submodules:
        properties.append({"name": "aegischain:foundry:submodule-status", "value": "no Git submodules declared or checked out at this commit"})
    tools = [
        {"type": "application", "name": "Foundry Forge", "version": forge_version, "purl": purl("foundry-forge", "tool", forge_version)},
        {"type": "application", "name": "Foundry Cast", "version": cast_version, "purl": purl("foundry-cast", "tool", cast_version)},
        {"type": "application", "name": "Solidity Compiler", "version": solc_version, "purl": purl("solc", "tool", solc_version)},
    ]
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, f"{REPO_URL}@{source_commit.lower()}")),
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "component": {
                "type": "application", "bom-ref": root_ref, "name": "AegisChain",
                "version": project_version, "purl": root_ref,
                "externalReferences": [{"type": "vcs", "url": f"{REPO_URL}/tree/{source_commit.lower()}"}],
                "properties": properties,
            },
            "tools": {"components": tools},
        },
        "components": components,
        "dependencies": [{"ref": root_ref, "dependsOn": sorted(dependency_refs)},
                         *[{"ref": ref, "dependsOn": []} for ref in sorted(dependency_refs)]],
        "compositions": [{"aggregate": "incomplete", "assemblies": [root_ref, *sorted(dependency_refs)]}],
    }

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-commit", required=True)
    ap.add_argument("--forge-version", required=True)
    ap.add_argument("--cast-version", required=True)
    ap.add_argument("--solc-version", required=True)
    ap.add_argument("--submodules", type=Path, required=True)
    ap.add_argument("--forge-tree", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--timestamp")
    args = ap.parse_args()
    submodules = args.submodules.read_text(encoding="utf-8")
    forge_tree = args.forge_tree.read_text(encoding="utf-8")
    bom = build_bom(source_commit=args.source_commit, forge_version=args.forge_version,
                    cast_version=args.cast_version, solc_version=args.solc_version,
                    submodules_text=submodules, forge_tree_text=forge_tree,
                    timestamp=args.timestamp or datetime.now(timezone.utc).replace(microsecond=0).isoformat())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(bom, indent=2, sort_keys=True) + "\\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), "source_commit": args.source_commit,
                      "foundry_submodules": len(parse_submodules(submodules)),
                      "solidity_source_units": len(parse_solidity_source_units(forge_tree)),
                      "scope": "Foundry toolchain and exact Git submodule revisions; incomplete by design"}, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
