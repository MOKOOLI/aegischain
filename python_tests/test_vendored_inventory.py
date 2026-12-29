import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from scripts.generate_vendored_inventory import (
    InventoryError,
    build_bom,
    inventory_roots,
)


class VendoredInventoryTests(unittest.TestCase):
    def test_missing_foundry_lib_root_is_explicit(self):
        with TemporaryDirectory() as workspace:
            inventory = inventory_roots(workspace, ["lib"])
        self.assertEqual(inventory["roots"][0]["status"], "missing")
        self.assertEqual(inventory["file_count"], 0)
        self.assertEqual(inventory["packages"], [])

    def test_workspace_foundry_lock_is_scanned_even_when_lib_is_missing(self):
        with TemporaryDirectory() as workspace:
            Path(workspace, "foundry.lock").write_text(json.dumps({
                "lib": [{"name": "forge-std", "version": "1.9.6", "rev": "b12c3d"}],
            }), encoding="utf-8")
            inventory = inventory_roots(workspace, ["lib"])
        self.assertEqual(inventory["roots"][0]["status"], "missing")
        self.assertEqual(inventory["packages"][0]["name"], "forge-std")

    def test_same_exact_package_across_lockfiles_is_deduplicated(self):
        with TemporaryDirectory() as workspace:
            Path(workspace, "package-lock.json").write_text(json.dumps({
                "packages": {"node_modules/left-pad": {"name": "left-pad", "version": "1.3.0"}}
            }), encoding="utf-8")
            lib = Path(workspace, "lib")
            lib.mkdir()
            (lib / "package-lock.json").write_text(json.dumps({
                "packages": {"node_modules/left-pad": {"name": "left-pad", "version": "1.3.0"}}
            }), encoding="utf-8")
            inventory = inventory_roots(workspace, ["lib"])
        self.assertEqual(len(inventory["packages"]), 1)
        self.assertEqual(len(inventory["packages"][0]["manifest_paths"]), 2)
        self.assertEqual(len(inventory["packages"][0]["manifest_hashes"]), 2)

    def test_rejects_symlinked_workspace_lockfile(self):
        with TemporaryDirectory() as workspace, TemporaryDirectory() as outside:
            source = Path(outside, "foundry.lock")
            source.write_text('{"lib": []}', encoding="utf-8")
            Path(workspace, "foundry.lock").symlink_to(source)
            with self.assertRaises(InventoryError):
                inventory_roots(workspace, ["lib"])

    def test_present_empty_root_is_explicit(self):
        with TemporaryDirectory() as workspace:
            Path(workspace, "lib").mkdir()
            inventory = inventory_roots(workspace, ["lib"])
        self.assertEqual(inventory["roots"][0]["status"], "present_empty")

    def test_package_lock_resolves_exact_npm_versions(self):
        with TemporaryDirectory() as workspace:
            lib = Path(workspace, "lib")
            (lib / "node_modules").mkdir(parents=True)
            (lib / "package-lock.json").write_text(json.dumps({
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "fixture", "version": "1.0.0"},
                    "node_modules/left-pad": {"name": "left-pad", "version": "1.3.0", "integrity": "sha512-fixture"},
                    "node_modules/@scope/tool": {"name": "@scope/tool", "version": "2.4.1"},
                },
            }), encoding="utf-8")
            inventory = inventory_roots(workspace, ["lib"])
        versions = {item["name"]: item["version"] for item in inventory["packages"]}
        self.assertEqual(versions, {"@scope/tool": "2.4.1", "left-pad": "1.3.0"})
        left_pad = next(item for item in inventory["packages"] if item["name"] == "left-pad")
        self.assertEqual(left_pad["integrity"], "sha512-fixture")
        self.assertEqual(inventory["roots"][0]["status"], "inventoried")

    def test_cargo_lock_resolves_exact_versions_and_checksums(self):
        with TemporaryDirectory() as workspace:
            lib = Path(workspace, "lib")
            lib.mkdir()
            (lib / "Cargo.lock").write_text(
                'version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.219"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                'checksum = "' + "a" * 64 + '"\n',
                encoding="utf-8",
            )
            inventory = inventory_roots(workspace, ["lib"])
        self.assertEqual(inventory["packages"][0]["purl"], "pkg:cargo/serde@1.0.219")
        self.assertEqual(inventory["packages"][0]["checksum"], "a" * 64)

    def test_foundry_lock_resolves_revision_and_version(self):
        with TemporaryDirectory() as workspace:
            lib = Path(workspace, "lib")
            lib.mkdir()
            (lib / "foundry.lock").write_text(json.dumps({
                "lib": [{"name": "forge-std", "version": "1.9.6", "rev": "b12c3d"}],
            }), encoding="utf-8")
            inventory = inventory_roots(workspace, ["lib"])
        self.assertEqual(inventory["packages"][0]["name"], "forge-std")
        self.assertEqual(inventory["packages"][0]["version"], "1.9.6")
        self.assertEqual(inventory["packages"][0]["revision"], "b12c3d")

    def test_source_tree_hash_is_stable_and_changes_with_content(self):
        with TemporaryDirectory() as workspace:
            lib = Path(workspace, "lib")
            lib.mkdir()
            file = lib / "Example.sol"
            file.write_text("contract Example {}", encoding="utf-8")
            first = inventory_roots(workspace, ["lib"])["roots"][0]["tree_sha256"]
            second = inventory_roots(workspace, ["lib"])["roots"][0]["tree_sha256"]
            file.write_text("contract Example { uint256 x; }", encoding="utf-8")
            third = inventory_roots(workspace, ["lib"])["roots"][0]["tree_sha256"]
        self.assertEqual(first, second)
        self.assertNotEqual(first, third)

    def test_bom_records_incomplete_scope_and_no_advisory_scan(self):
        with TemporaryDirectory() as workspace:
            bom = build_bom(
                source_commit="1" * 40,
                workspace_root=workspace,
                roots=["lib"],
                timestamp="2026-01-01T00:00:00+00:00",
            )
        self.assertEqual(bom["specVersion"], "1.6")
        self.assertEqual(bom["components"], [])
        self.assertEqual(bom["compositions"][0]["aggregate"], "incomplete")
        props = {item["name"]: item["value"] for item in bom["metadata"]["component"]["properties"]}
        self.assertEqual(props["aegischain:advisory-status"], "not_scanned")
        self.assertEqual(props["aegischain:vendored:exact-package-count"], "0")

    def test_rejects_workspace_root_as_vendor_root(self):
        with TemporaryDirectory() as workspace:
            with self.assertRaises(InventoryError):
                inventory_roots(workspace, ["."])

    def test_rejects_parent_traversal_root(self):
        with TemporaryDirectory() as workspace:
            with self.assertRaises(InventoryError):
                inventory_roots(workspace, ["../outside"])

    def test_rejects_symlinked_root(self):
        with TemporaryDirectory() as workspace, TemporaryDirectory() as outside:
            Path(workspace, "lib").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(InventoryError):
                inventory_roots(workspace, ["lib"])

    def test_rejects_nested_symlink(self):
        with TemporaryDirectory() as workspace, TemporaryDirectory() as outside:
            lib = Path(workspace, "lib")
            lib.mkdir()
            (lib / "linked").symlink_to(Path(outside), target_is_directory=True)
            with self.assertRaises(InventoryError):
                inventory_roots(workspace, ["lib"])

    def test_rejects_duplicate_json_keys(self):
        with TemporaryDirectory() as workspace:
            lib = Path(workspace, "lib")
            lib.mkdir()
            (lib / "package-lock.json").write_text(
                '{"packages": {}, "packages": {}}', encoding="utf-8"
            )
            with self.assertRaises(InventoryError):
                inventory_roots(workspace, ["lib"])

    def test_unsupported_lockfile_keeps_scope_incomplete(self):
        with TemporaryDirectory() as workspace:
            lib = Path(workspace, "lib")
            lib.mkdir()
            (lib / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")
            inventory = inventory_roots(workspace, ["lib"])
        self.assertEqual(inventory["unsupported_lockfiles"][0]["format"], "pnpm-lock.yaml")

    def test_declaration_only_manifest_is_not_misreported_as_exact(self):
        with TemporaryDirectory() as workspace:
            lib = Path(workspace, "lib")
            lib.mkdir()
            (lib / "package.json").write_text(json.dumps({
                "name": "fixture", "dependencies": {"left-pad": "^1.3.0"}
            }), encoding="utf-8")
            inventory = inventory_roots(workspace, ["lib"])
        self.assertEqual(inventory["packages"], [])
        self.assertEqual(inventory["declaration_manifests"][0]["format"], "package.json")

    def test_rejects_symlinked_file(self):
        with TemporaryDirectory() as workspace, TemporaryDirectory() as outside:
            lib = Path(workspace, "lib")
            lib.mkdir()
            source = Path(outside, "outside.txt")
            source.write_text("outside", encoding="utf-8")
            (lib / "linked.txt").symlink_to(source)
            with self.assertRaises(InventoryError):
                inventory_roots(workspace, ["lib"])

    def test_total_byte_limit_fails_closed(self):
        with TemporaryDirectory() as workspace:
            lib = Path(workspace, "lib")
            lib.mkdir()
            (lib / "large.txt").write_text("12345", encoding="utf-8")
            with patch("scripts.generate_vendored_inventory.MAX_TOTAL_BYTES", 4):
                with self.assertRaises(InventoryError):
                    inventory_roots(workspace, ["lib"])

    def test_file_count_limit_fails_closed(self):
        with TemporaryDirectory() as workspace:
            lib = Path(workspace, "lib")
            lib.mkdir()
            (lib / "one.txt").write_text("1", encoding="utf-8")
            (lib / "two.txt").write_text("2", encoding="utf-8")
            with patch("scripts.generate_vendored_inventory.MAX_FILES", 1):
                with self.assertRaises(InventoryError):
                    inventory_roots(workspace, ["lib"])


if __name__ == "__main__":
    unittest.main()
