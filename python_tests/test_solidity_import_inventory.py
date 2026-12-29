import json
import tempfile
import unittest
from pathlib import Path

from scripts.generate_solidity_import_inventory import (
    build_inventory, mask_comments, parse_remappings,
)


class SolidityImportInventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "contracts").mkdir()
        (self.root / "test").mkdir()
        (self.root / "lib" / "pkg" / "src").mkdir(parents=True)
        (self.root / "foundry.toml").write_text(
            '[profile.default]\nsrc = "contracts"\ntest = "test"\nlibs = ["lib"]\n',
            encoding="utf-8",
        )
        (self.root / "lib/pkg/src/Token.sol").write_text(
            "pragma solidity ^0.8.0; contract Token {}\n", encoding="utf-8"
        )

    def tearDown(self):
        self.temp.cleanup()

    def write_contract(self, path, source):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source, encoding="utf-8")
        return target

    def build(self, remappings=""):
        return build_inventory(
            repository_root=self.root,
            foundry_config=self.root / "foundry.toml",
            remappings_text=remappings,
            timestamp="2026-12-29T00:00:00+00:00",
        )

    def test_masks_line_and_block_comments_without_removing_string_literals(self):
        source = '// import "fake.sol";\nstring memory x = "/* not a comment */"; /* import "no.sol"; */'
        masked = mask_comments(source)
        self.assertNotIn('fake.sol', masked)
        self.assertIn('/* not a comment */', masked)
        self.assertNotIn('no.sol', masked)

    def test_resolves_relative_import_and_records_line_and_hash(self):
        self.write_contract("contracts/Lib.sol", "pragma solidity ^0.8.0;\n")
        self.write_contract("contracts/Main.sol", 'pragma solidity ^0.8.0;\nimport "./Lib.sol";\n')
        result = self.build()
        item = result["files"][1]["imports"][0]
        self.assertEqual(item["resolution"], "resolved_relative")
        self.assertEqual(item["resolved_path"], "contracts/Lib.sol")
        self.assertEqual(item["line"], 2)
        self.assertEqual(len(result["files"][1]["sha256"]), 64)

    def test_resolves_foundry_remapping_and_longest_prefix(self):
        self.write_contract("contracts/Main.sol", 'import {Token} from "pkg/src/Token.sol";')
        result = self.build("pkg/=lib/pkg/\npkg/src/=lib/pkg/src/\n")
        item = result["files"][0]["imports"][0]
        self.assertEqual(item["resolution"], "resolved_remapped")
        self.assertEqual(item["resolved_path"], "lib/pkg/src/Token.sol")
        self.assertEqual(item["remapping_prefix"], "pkg/src/")

    def test_records_unknown_external_import_as_unresolved_not_clean(self):
        self.write_contract("contracts/Main.sol", 'import "@vendor/unknown/Thing.sol";')
        result = self.build()
        self.assertEqual(result["summary"]["unresolved_external_imports"], 1)
        self.assertEqual(result["unresolved_external_imports"][0]["package_hint"], "@vendor/unknown")
        self.assertEqual(result["inventory_scope"]["advisory_status"], "not_scanned")
        self.assertEqual(result["summary"]["advisory_scans_performed"], 0)

    def test_reports_missing_relative_import_as_local_error(self):
        self.write_contract("contracts/Main.sol", 'import "./Missing.sol";')
        result = self.build()
        self.assertEqual(result["summary"]["unresolved_local_imports"], 1)

    def test_detects_imports_with_named_symbols_and_multiline_format(self):
        self.write_contract(
            "contracts/Main.sol",
            'import {\n Token,\n Other\n} from "./Lib.sol";',
        )
        self.write_contract("contracts/Lib.sol", "contract Lib {}")
        result = self.build()
        self.assertEqual(result["summary"]["import_references"], 1)
        self.assertEqual(result["files"][1]["imports"][0]["resolution"], "resolved_relative")

    def test_does_not_follow_symlinked_source_files(self):
        outside = self.root.parent / (self.root.name + "-outside.sol")
        outside.write_text("contract Outside {}", encoding="utf-8")
        try:
            (self.root / "contracts" / "Escape.sol").symlink_to(outside)
            self.write_contract("contracts/Local.sol", "contract Local {}")
            result = self.build()
            self.assertEqual(result["summary"]["solidity_files"], 1)
        finally:
            outside.unlink(missing_ok=True)

    def test_does_not_resolve_import_through_symlinked_parent(self):
        outside = self.root.parent / (self.root.name + "-outside-dir")
        outside.mkdir()
        (outside / "Hidden.sol").write_text("contract Hidden {}", encoding="utf-8")
        try:
            (self.root / "contracts" / "linked").symlink_to(outside, target_is_directory=True)
            self.write_contract("contracts/Main.sol", 'import "./linked/Hidden.sol";')
            result = self.build()
            self.assertEqual(result["summary"]["unresolved_local_imports"], 1)
        finally:
            (outside / "Hidden.sol").unlink(missing_ok=True)
            outside.rmdir()

    def test_rejects_source_root_symlink(self):
        outside = self.root.parent / (self.root.name + "-outside")
        outside.mkdir()
        try:
            (self.root / "contracts").rmdir()
            (self.root / "contracts").symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "unsafe Solidity source root"):
                self.build()
        finally:
            outside.rmdir()

    def test_rejects_empty_configured_source_tree(self):
        with self.assertRaisesRegex(ValueError, "No Solidity source files"):
            self.build()

    def test_parses_contextual_and_orders_longest_remapping_first(self):
        rows = parse_remappings("src:pkg/=lib/pkg/\npkg/src/=lib/pkg/src/\n")
        self.assertEqual(rows[0], ("pkg/src/", "lib/pkg/src/"))
        self.assertIn(("pkg/", "lib/pkg/"), rows)

    def test_rejects_invalid_remapping(self):
        with self.assertRaises(ValueError):
            parse_remappings("=lib/pkg/")

    def test_reports_configured_roots_and_file_count(self):
        self.write_contract("contracts/A.sol", "contract A {}")
        self.write_contract("test/A.t.sol", "contract ATest {}")
        result = self.build()
        self.assertEqual(result["summary"]["solidity_files"], 2)
        self.assertEqual(result["inventory_scope"]["source_roots"], ["contracts", "lib", "test"])

    def test_inventory_is_deterministic_except_capture_time(self):
        self.write_contract("contracts/A.sol", "contract A {}")
        first = self.build()
        second = self.build()
        self.assertEqual(first["files"], second["files"])
        self.assertEqual(first["summary"], second["summary"])

    def test_external_import_is_not_reported_as_local_failure(self):
        self.write_contract("contracts/A.sol", 'import "openzeppelin-contracts/token/ERC20.sol";')
        result = self.build()
        self.assertEqual(result["summary"]["unresolved_local_imports"], 0)
        self.assertEqual(result["summary"]["unresolved_external_imports"], 1)


if __name__ == "__main__":
    unittest.main()
