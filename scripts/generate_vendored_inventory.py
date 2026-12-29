#!/usr/bin/env python3
"""Inventory configured Foundry vendored roots and exact package lockfile identities.

The report is a bounded, local-only CycloneDX SBOM. It hashes the complete
configured source roots, resolves exact package identities only from supported
lockfiles, and leaves the composition incomplete when formats are unsupported.
It performs no network access and no vulnerability/advisory scan.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import tomllib
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

REPO_URL = "https://github.com/MOKOOLI/aegischain"
MAX_FILES = 25_000
MAX_TOTAL_BYTES = 500_000_000
MAX_MANIFEST_BYTES = 10_000_000
SUPPORTED_LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "Cargo.lock", "foundry.lock"}
UNSUPPORTED_LOCKFILES = {"pnpm-lock.yaml", "yarn.lock", "poetry.lock", "Pipfile.lock", "uv.lock"}
DECLARATION_MANIFESTS = {"package.json", "Cargo.toml"}


class InventoryError(ValueError):
    """A configured vendored root or lockfile is unsafe or malformed."""


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InventoryError("duplicate JSON object key")
        result[key] = value
    return result


def _purl(kind: str, name: str, version: str) -> str:
    return f"pkg:{kind}/{quote(name, safe='-._~/')}@{quote(version, safe='-._~')}"


def _inside(root: Path, candidate: Path) -> bool:
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


def _read_manifest(path: Path) -> bytes:
    try:
        info = path.stat(follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_MANIFEST_BYTES:
            raise InventoryError(f"unsafe or oversized manifest: {path.name}")
        raw = path.read_bytes()
        if len(raw) > MAX_MANIFEST_BYTES:
            raise InventoryError(f"oversized manifest: {path.name}")
        return raw
    except OSError:
        raise InventoryError(f"cannot read manifest: {path.name}") from None


def _npm_components(path: Path, relative: str) -> list[dict]:
    payload = json.loads(_read_manifest(path).decode("utf-8"), object_pairs_hook=_unique_object)
    packages = payload.get("packages", {})
    if not isinstance(packages, dict):
        raise InventoryError("package-lock.json packages must be an object")
    result = []
    for key, item in sorted(packages.items()):
        if not key or not isinstance(item, dict):
            continue
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            parts = key.split("node_modules/")
            name = parts[-1] if len(parts) > 1 else ""
        version = item.get("version")
        if not name or not isinstance(version, str) or not version.strip():
            continue
        result.append({
            "ecosystem": "npm",
            "name": name,
            "version": version,
            "purl": _purl("npm", name, version),
            "manifest": relative,
            **({"integrity": item["integrity"]} if isinstance(item.get("integrity"), str) else {}),
            **({"resolved": item["resolved"]} if isinstance(item.get("resolved"), str) else {}),
        })
    return result


def _cargo_components(path: Path, relative: str) -> list[dict]:
    payload = tomllib.loads(_read_manifest(path).decode("utf-8"))
    packages = payload.get("package", [])
    if not isinstance(packages, list):
        raise InventoryError("Cargo.lock package entries must be an array")
    result = []
    for item in packages:
        if not isinstance(item, dict):
            raise InventoryError("Cargo.lock contains a malformed package entry")
        name, version = item.get("name"), item.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            continue
        record = {
            "ecosystem": "cargo",
            "name": name,
            "version": version,
            "purl": _purl("cargo", name, version),
            "manifest": relative,
        }
        if isinstance(item.get("source"), str):
            record["source"] = item["source"]
        if isinstance(item.get("checksum"), str):
            record["checksum"] = item["checksum"]
        result.append(record)
    return result


def _foundry_components(path: Path, relative: str) -> list[dict]:
    payload = json.loads(_read_manifest(path).decode("utf-8"), object_pairs_hook=_unique_object)
    entries = payload.get("lib", payload.get("dependencies", []))
    if isinstance(entries, dict):
        entries = list(entries.values())
    if not isinstance(entries, list):
        raise InventoryError("foundry.lock dependency entries must be an array or object")
    result = []
    for item in entries:
        if not isinstance(item, dict):
            raise InventoryError("foundry.lock contains a malformed dependency entry")
        name = item.get("name")
        version = item.get("version") or item.get("tag") or item.get("rev") or item.get("commit")
        if not isinstance(name, str) or not name.strip():
            continue
        if not isinstance(version, str) or not version.strip():
            continue
        result.append({
            "ecosystem": "foundry",
            "name": name,
            "version": version,
            "purl": _purl("generic", f"foundry/{name}", version),
            "manifest": relative,
            **({"commit": item["commit"]} if isinstance(item.get("commit"), str) else {}),
            **({"revision": item["rev"]} if isinstance(item.get("rev"), str) else {}),
        })
    return result


def inventory_roots(workspace_root: str | Path, roots: list[str]) -> dict:
    workspace = Path(workspace_root).resolve(strict=True)
    if not workspace.is_dir():
        raise InventoryError("workspace root must be a directory")
    root_records, package_records, unsupported, declarations = [], [], [], []
    manifests_to_process = []
    total_files = total_bytes = 0
    for filename in sorted(SUPPORTED_LOCKFILES | UNSUPPORTED_LOCKFILES | DECLARATION_MANIFESTS):
        path = workspace / filename
        if path.is_symlink():
            raise InventoryError(f"symlinked workspace manifest: {filename}")
        if not path.exists():
            continue
        try:
            info = path.stat(follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):
                raise InventoryError(f"workspace manifest is not a regular file: {filename}")
        except OSError:
            raise InventoryError(f"cannot inspect workspace manifest: {filename}") from None
        manifests_to_process.append((path, path.relative_to(workspace).as_posix(), filename))
    for raw_root in sorted(set(roots)):
        relative_root = Path(raw_root)
        if relative_root.is_absolute() or relative_root == Path(".") or not raw_root.strip() or ".." in relative_root.parts:
            raise InventoryError("vendored root must be a safe workspace-relative path")
        candidate = workspace / relative_root
        current = workspace
        for part in relative_root.parts:
            current = current / part
            if current.is_symlink():
                raise InventoryError(f"symlinked vendored root component: {raw_root}")
        if not candidate.exists():
            root_records.append({"path": relative_root.as_posix(), "status": "missing", "file_count": 0, "total_bytes": 0})
            continue
        resolved = candidate.resolve(strict=True)
        if not _inside(workspace, resolved) or not resolved.is_dir():
            raise InventoryError(f"vendored root is not a directory inside workspace: {raw_root}")

        file_entries = []
        root_bytes = 0
        def walk_error(error):
            raise InventoryError(f"cannot traverse vendored root: {error.filename}") from None

        for directory, dirnames, filenames in os.walk(resolved, topdown=True, followlinks=False, onerror=walk_error):
            dirnames.sort()
            filenames.sort()
            if ".git" in dirnames:
                dirnames.remove(".git")
            for dirname in list(dirnames):
                path = Path(directory) / dirname
                if path.is_symlink():
                    raise InventoryError(f"symlinked directory in vendored root: {path.relative_to(workspace)}")
            for filename in filenames:
                path = Path(directory) / filename
                if filename == ".git":
                    continue
                if path.is_symlink():
                    raise InventoryError(f"symlinked file in vendored root: {path.relative_to(workspace)}")
                try:
                    info = path.stat(follow_symlinks=False)
                    if not stat.S_ISREG(info.st_mode):
                        raise InventoryError(f"non-regular file in vendored root: {path.relative_to(workspace)}")
                    if info.st_size > MAX_TOTAL_BYTES:
                        raise InventoryError("single vendored file exceeds total byte limit")
                    digest = hashlib.sha256()
                    with path.open("rb") as stream:
                        while True:
                            chunk = stream.read(1024 * 1024)
                            if not chunk:
                                break
                            digest.update(chunk)
                    file_relative = path.relative_to(workspace).as_posix()
                    file_entries.append({"path": file_relative, "sha256": digest.hexdigest(), "size_bytes": info.st_size})
                    root_bytes += info.st_size
                    total_files += 1
                    if total_files > MAX_FILES:
                        raise InventoryError("vendored inventory exceeds file-count limit")
                    if total_bytes + root_bytes > MAX_TOTAL_BYTES:
                        raise InventoryError("vendored inventory exceeds byte limit")
                    if filename in SUPPORTED_LOCKFILES or filename in UNSUPPORTED_LOCKFILES or filename in DECLARATION_MANIFESTS:
                        manifests_to_process.append((path, file_relative, filename))
                except OSError:
                    raise InventoryError(f"cannot inventory vendored file: {path.relative_to(workspace)}") from None

        tree_hash = hashlib.sha256()
        for item in sorted(file_entries, key=lambda value: value["path"]):
            tree_hash.update(item["path"].encode("utf-8"))
            tree_hash.update(b"\0")
            tree_hash.update(bytes.fromhex(item["sha256"]))
            tree_hash.update(item["size_bytes"].to_bytes(8, "big"))
        total_bytes += root_bytes
        root_records.append({
            "path": relative_root.as_posix(),
            "status": "inventoried" if file_entries else "present_empty",
            "file_count": len(file_entries),
            "total_bytes": root_bytes,
            "tree_sha256": tree_hash.hexdigest(),
        })

    for manifest_path, manifest_relative, filename in sorted(manifests_to_process, key=lambda item: item[1]):
        manifest_digest = hashlib.sha256(_read_manifest(manifest_path)).hexdigest()
        if filename in UNSUPPORTED_LOCKFILES:
            unsupported.append({"path": manifest_relative, "format": filename, "sha256": manifest_digest})
            continue
        if filename in {"package-lock.json", "npm-shrinkwrap.json"}:
            parsed_packages = _npm_components(manifest_path, manifest_relative)
        elif filename == "Cargo.lock":
            parsed_packages = _cargo_components(manifest_path, manifest_relative)
        elif filename == "foundry.lock":
            parsed_packages = _foundry_components(manifest_path, manifest_relative)
        else:
            parsed_packages = []
        for package in parsed_packages:
            package["manifest_sha256"] = manifest_digest
        package_records.extend(parsed_packages)
        if filename in DECLARATION_MANIFESTS:
            declarations.append({"path": manifest_relative, "format": filename, "sha256": manifest_digest})

    unique = {}
    for item in package_records:
        key = item["purl"]
        previous = unique.get(key)
        identity_fields = ("ecosystem", "name", "version", "purl", "source", "checksum", "integrity", "resolved", "commit", "revision")
        if previous:
            if any(previous.get(field) != item.get(field) for field in identity_fields):
                raise InventoryError(f"conflicting lockfile identity for {key}")
            if "manifest_paths" not in previous:
                previous["manifest_paths"] = [previous.pop("manifest")]
                previous["manifest_hashes"] = [previous.pop("manifest_sha256")]
            previous["manifest_paths"].append(item["manifest"])
            previous["manifest_hashes"].append(item["manifest_sha256"])
        else:
            record = dict(item)
            record["manifest_paths"] = [record.pop("manifest")]
            record["manifest_hashes"] = [record.pop("manifest_sha256")]
            unique[key] = record
    packages = [unique[key] for key in sorted(unique)]
    return {
        "roots": root_records,
        "packages": packages,
        "unsupported_lockfiles": sorted(unsupported, key=lambda item: item["path"]),
        "declaration_manifests": sorted(declarations, key=lambda item: item["path"]),
        "file_count": total_files,
        "total_bytes": total_bytes,
        "composition": "incomplete",
    }


def build_bom(*, source_commit: str, workspace_root: str | Path, roots: list[str],
              timestamp: str, project_version: str = "0.1.0") -> dict:
    if not re.fullmatch(r"[0-9a-fA-F]{40}", source_commit):
        raise InventoryError("source_commit must be a full 40-character Git SHA")
    inventory = inventory_roots(workspace_root, roots)
    stable_name = f"{REPO_URL}@{source_commit.lower()}#vendored"
    root_ref = "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, stable_name))
    components = []
    dependency_refs = []
    for root in inventory["roots"]:
        if root["file_count"] == 0:
            continue
        ref = f"urn:aegischain:vendored:{quote(root['path'], safe='-._~/')}:{root['tree_sha256']}"
        components.append({
            "type": "library",
            "bom-ref": ref,
            "name": f"Foundry vendored source tree ({root['path']})",
            "hashes": [{"alg": "SHA-256", "content": root["tree_sha256"]}],
            "properties": [
                {"name": "aegischain:vendored:path", "value": root["path"]},
                {"name": "aegischain:vendored:file-count", "value": str(root["file_count"])},
                {"name": "aegischain:vendored:total-bytes", "value": str(root["total_bytes"])},
            ],
        })
        dependency_refs.append(ref)
    for item in inventory["packages"]:
        ref = item["purl"]
        component = {
            "type": "library",
            "bom-ref": ref,
            "name": item["name"],
            "version": item["version"],
            "purl": item["purl"],
            "properties": [
                {"name": "aegischain:lockfile:ecosystem", "value": item["ecosystem"]},
                {"name": "aegischain:lockfile:paths", "value": ",".join(item["manifest_paths"])},
                {"name": "aegischain:lockfile:sha256", "value": ",".join(item["manifest_hashes"])},
            ],
        }
        if item.get("source"):
            component["properties"].append({"name": "aegischain:lockfile:source", "value": item["source"]})
        if item.get("checksum"):
            component["hashes"] = [{"alg": "SHA-256", "content": item["checksum"]}]
        if item.get("integrity"):
            component["properties"].append({"name": "aegischain:npm:integrity", "value": item["integrity"]})
        if item.get("resolved"):
            component["properties"].append({"name": "aegischain:npm:resolved", "value": item["resolved"]})
        if item.get("commit"):
            component["properties"].append({"name": "aegischain:foundry:commit", "value": item["commit"]})
        if item.get("revision"):
            component["properties"].append({"name": "aegischain:foundry:revision", "value": item["revision"]})
        components.append(component)
        dependency_refs.append(ref)
    properties = [
        {"name": "aegischain:source:commit", "value": source_commit.lower()},
        {"name": "aegischain:inventory:scope", "value": "Configured Foundry library roots; source-tree hashes and exact identities from supported lockfiles only"},
        {"name": "aegischain:vendored:configured-roots", "value": ",".join(sorted(set(roots)))},
        {"name": "aegischain:vendored:root-record-count", "value": str(len(inventory["roots"]))},
        {"name": "aegischain:vendored:file-count", "value": str(inventory["file_count"])},
        {"name": "aegischain:vendored:total-bytes", "value": str(inventory["total_bytes"])},
        {"name": "aegischain:vendored:exact-package-count", "value": str(len(inventory["packages"]))},
        {"name": "aegischain:vendored:unsupported-lockfile-count", "value": str(len(inventory["unsupported_lockfiles"]))},
        {"name": "aegischain:vendored:declaration-manifest-count", "value": str(len(inventory["declaration_manifests"]))},
        {"name": "aegischain:advisory-status", "value": "not_scanned"},
    ]
    for index, root in enumerate(inventory["roots"]):
        properties.append({"name": f"aegischain:vendored:root:{index}", "value": f"{root['path']}:{root['status']}"})
    for index, lockfile in enumerate(inventory["unsupported_lockfiles"]):
        properties.append({"name": f"aegischain:vendored:unsupported-lockfile:{index}", "value": f"{lockfile['path']}:{lockfile['format']}"})
    for index, manifest in enumerate(inventory["declaration_manifests"]):
        properties.append({"name": f"aegischain:vendored:declaration-manifest:{index}", "value": f"{manifest['path']}:{manifest['format']}"})
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": root_ref,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": "AegisChain Foundry vendored dependency inventory",
                "version": project_version,
                "externalReferences": [{"type": "vcs", "url": f"{REPO_URL}/tree/{source_commit.lower()}"}],
                "properties": properties,
            },
            "tools": {"components": [{"type": "application", "name": "AegisChain vendored inventory generator", "version": "0.1.0"}]},
        },
        "components": components,
        "dependencies": [{"ref": root_ref, "dependsOn": sorted(dependency_refs)}] + [{"ref": ref, "dependsOn": []} for ref in sorted(dependency_refs)],
        "compositions": [{"aggregate": "incomplete", "assemblies": [root_ref, *sorted(dependency_refs)]}],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--workspace-root", type=Path, default=Path("."))
    parser.add_argument("--root", action="append", default=["lib"], help="configured Foundry library root; repeat for multiple roots")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timestamp")
    args = parser.parse_args()
    bom = build_bom(
        source_commit=args.source_commit,
        workspace_root=args.workspace_root,
        roots=args.root,
        timestamp=args.timestamp or datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(bom, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    props = {item["name"]: item["value"] for item in bom["metadata"]["component"]["properties"]}
    print(json.dumps({
        "output": str(args.output),
        "source_commit": args.source_commit,
        "vendored_roots": props["aegischain:vendored:root-record-count"],
        "vendored_files": props["aegischain:vendored:file-count"],
        "exact_packages": props["aegischain:vendored:exact-package-count"],
        "unsupported_lockfiles": props["aegischain:vendored:unsupported-lockfile-count"],
        "declaration_manifests": props["aegischain:vendored:declaration-manifest-count"],
        "advisory_status": "not_scanned",
        "composition": "incomplete",
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
