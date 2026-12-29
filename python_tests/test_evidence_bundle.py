from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from scripts.validate_evidence_bundle import EvidenceValidationError, verify_bundle


class EvidenceBundleVerifierTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.write("host.txt", "kernel=fixture\n")
        self.write("nested/report.json", '{"ok": true}\n')
        self.refresh_manifest()

    def tearDown(self):
        self.temp.cleanup()

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def refresh_manifest(self):
        rows = []
        for path in sorted(p for p in self.root.rglob("*") if p.is_file() and p.name != "SHA256SUMS.txt"):
            rows.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(self.root).as_posix()}")
        (self.root / "SHA256SUMS.txt").write_text("\n".join(rows) + "\n", encoding="utf-8")

    def test_valid_nested_bundle(self):
        result = verify_bundle(self.root)
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["verified_files"], 2)
        self.assertGreater(result["total_bytes"], 0)

    def test_detects_tampering(self):
        self.write("host.txt", "kernel=changed\n")
        with self.assertRaisesRegex(EvidenceValidationError, "checksum mismatch"):
            verify_bundle(self.root)

    def test_detects_missing_file(self):
        (self.root / "host.txt").unlink()
        with self.assertRaisesRegex(EvidenceValidationError, "missing evidence file"):
            verify_bundle(self.root)

    def test_detects_unlisted_file(self):
        self.write("extra.txt", "untracked evidence")
        with self.assertRaisesRegex(EvidenceValidationError, "unlisted evidence"):
            verify_bundle(self.root)

    def test_can_allow_unlisted_file_when_explicit(self):
        self.write("extra.txt", "untracked evidence")
        self.assertEqual(verify_bundle(self.root, reject_unlisted=False)["status"], "verified")

    def test_rejects_empty_manifest(self):
        (self.root / "SHA256SUMS.txt").write_text("\n", encoding="utf-8")
        with self.assertRaisesRegex(EvidenceValidationError, "no evidence entries"):
            verify_bundle(self.root)

    def test_rejects_malformed_digest(self):
        (self.root / "SHA256SUMS.txt").write_text("bad  host.txt\n", encoding="utf-8")
        with self.assertRaisesRegex(EvidenceValidationError, "malformed checksum"):
            verify_bundle(self.root)

    def test_rejects_duplicate_entries(self):
        line = (self.root / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines()[0]
        (self.root / "SHA256SUMS.txt").write_text(line + "\n" + line + "\n", encoding="utf-8")
        with self.assertRaisesRegex(EvidenceValidationError, "duplicate manifest"):
            verify_bundle(self.root)

    def test_rejects_parent_traversal(self):
        digest = hashlib.sha256(b"x").hexdigest()
        (self.root / "SHA256SUMS.txt").write_text(f"{digest}  ../outside.txt\n", encoding="utf-8")
        with self.assertRaisesRegex(EvidenceValidationError, "unsafe manifest path"):
            verify_bundle(self.root)

    def test_rejects_absolute_path(self):
        digest = hashlib.sha256(b"x").hexdigest()
        (self.root / "SHA256SUMS.txt").write_text(f"{digest}  /tmp/outside.txt\n", encoding="utf-8")
        with self.assertRaisesRegex(EvidenceValidationError, "unsafe manifest path"):
            verify_bundle(self.root)

    def test_rejects_windows_separator(self):
        digest = hashlib.sha256(b"x").hexdigest()
        (self.root / "SHA256SUMS.txt").write_text(f"{digest}  nested\\report.json\n", encoding="utf-8")
        with self.assertRaisesRegex(EvidenceValidationError, "invalid manifest path"):
            verify_bundle(self.root)

    def test_rejects_manifest_self_reference(self):
        digest = hashlib.sha256(b"x").hexdigest()
        (self.root / "SHA256SUMS.txt").write_text(f"{digest}  SHA256SUMS.txt\n", encoding="utf-8")
        with self.assertRaisesRegex(EvidenceValidationError, "must not attempt"):
            verify_bundle(self.root)

    def test_rejects_symlink_entry(self):
        target = self.root / "host.txt"
        link = self.root / "linked.txt"
        link.symlink_to(target)
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        (self.root / "SHA256SUMS.txt").write_text(f"{digest}  linked.txt\n", encoding="utf-8")
        with self.assertRaisesRegex(EvidenceValidationError, "symlink is not allowed"):
            verify_bundle(self.root)

    def test_rejects_unlisted_symlink(self):
        (self.root / "unlisted-link").symlink_to(self.root / "host.txt")
        with self.assertRaisesRegex(EvidenceValidationError, "symlink is not allowed"):
            verify_bundle(self.root)

    def test_rejects_symlinked_parent_directory_even_for_manifest_entry(self):
        external = self.root / "outside"
        external.mkdir()
        (external / "payload.txt").write_text("payload", encoding="utf-8")
        (self.root / "linked-dir").symlink_to(external, target_is_directory=True)
        digest = hashlib.sha256(b"payload").hexdigest()
        (self.root / "SHA256SUMS.txt").write_text(
            f"{digest}  linked-dir/payload.txt\\n", encoding="utf-8"
        )
        with self.assertRaisesRegex(EvidenceValidationError, "symlink is not allowed"):
            verify_bundle(self.root, reject_unlisted=False)

    def test_rejects_directory_as_bundle(self):
        with tempfile.NamedTemporaryFile() as file:
            with self.assertRaises((EvidenceValidationError, NotADirectoryError, OSError)):
                verify_bundle(file.name)

    def test_rejects_missing_manifest(self):
        (self.root / "SHA256SUMS.txt").unlink()
        with self.assertRaisesRegex(EvidenceValidationError, "required manifest"):
            verify_bundle(self.root)

    def test_rejects_invalid_utf8_manifest(self):
        (self.root / "SHA256SUMS.txt").write_bytes(b"\xff")
        with self.assertRaises(UnicodeError):
            verify_bundle(self.root)

    def test_reports_stable_sorted_paths(self):
        result = verify_bundle(self.root)
        self.assertEqual([item["path"] for item in result["files"]], ["host.txt", "nested/report.json"])

    def test_nested_manifest_does_not_replace_root_manifest(self):
        (self.root / "nested" / "SHA256SUMS.txt").write_text("nested", encoding="utf-8")
        with self.assertRaisesRegex(EvidenceValidationError, "unlisted evidence"):
            verify_bundle(self.root)

    def test_detects_changed_nested_file(self):
        self.write("nested/report.json", '{"ok": false}\n')
        with self.assertRaisesRegex(EvidenceValidationError, "checksum mismatch"):
            verify_bundle(self.root)

    def test_empty_files_are_valid_when_checksummed(self):
        self.write("empty.txt", "")
        self.refresh_manifest()
        self.assertEqual(verify_bundle(self.root)["status"], "verified")


if __name__ == "__main__":
    unittest.main()
