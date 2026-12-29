import unittest
from scripts.generate_foundry_inventory import build_bom, parse_solidity_source_units, parse_submodules

class FoundryInventoryTests(unittest.TestCase):
    def test_submodule_states_and_exact_revisions(self):
        rows = parse_submodules(f" {'a'*40} lib/forge-std (v1.9.0)\\n+{'b'*40} lib/openzeppelin\\n-{'c'*40} lib/missing\\n")
        self.assertEqual([r["path"] for r in rows], ["lib/forge-std", "lib/missing", "lib/openzeppelin"])
        self.assertEqual(rows[0]["state"], "checked_out")
        self.assertEqual(rows[1]["state"], "not_initialized")
        self.assertEqual(rows[2]["state"], "revision_mismatch")

    def test_rejects_malformed_submodule_output(self):
        with self.assertRaises(ValueError):
            parse_submodules("not a valid submodule status")

    def test_source_unit_parser_deduplicates_tree_entries(self):
        rows = parse_solidity_source_units("contracts/A.sol =0.8.24\\ntest/A.t.sol =0.8.24\\n├── contracts/A.sol =0.8.24\\n")
        self.assertEqual(rows, [{"path":"contracts/A.sol","compiler":"0.8.24"},{"path":"test/A.t.sol","compiler":"0.8.24"}])

    def test_bom_records_toolchain_and_incomplete_scope(self):
        bom = build_bom(source_commit="1"*40, forge_version="1.11.0", cast_version="1.11.0",
                        solc_version="0.8.24", submodules_text="", forge_tree_text="contracts/A.sol =0.8.24\\n",
                        timestamp="2026-01-01T00:00:00+00:00")
        self.assertEqual(bom["specVersion"], "1.6")
        self.assertEqual(bom["components"], [])
        self.assertEqual(len(bom["metadata"]["tools"]["components"]), 3)
        self.assertEqual(bom["compositions"][0]["aggregate"], "incomplete")
        props = {p["name"]:p["value"] for p in bom["metadata"]["component"]["properties"]}
        self.assertEqual(props["aegischain:foundry:submodule-count"], "0")
        self.assertEqual(props["aegischain:solidity:source-unit-count"], "1")
        self.assertIn("not a complete", props["aegischain:inventory:scope"])

if __name__ == "__main__":
    unittest.main()
