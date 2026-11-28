import json
from pathlib import Path
import tempfile
import unittest

from scripts.evidence import create_bundle, verify_bundle


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.report = self.root / "report.json"
        self.report.write_text(json.dumps({"source_kind": "synthetic-fixture", "passed": True}))
        self.out = self.root / "bundle"

    def build(self):
        return create_bundle(self.out, {"policy": self.report}, "synthetic", "uncommitted")

    def test_round_trip_preserves_bytes_and_metadata(self):
        manifest = self.build()
        self.assertEqual("synthetic", manifest["evidence_mode"])
        self.assertEqual(self.report.read_bytes(), (self.out / "policy.json").read_bytes())
        self.assertEqual([], verify_bundle(self.out))

    def test_modified_report_is_detected(self):
        self.build()
        (self.out / "policy.json").write_text('{"passed":false}')
        self.assertTrue(any("Integrity mismatch" in error for error in verify_bundle(self.out)))

    def test_missing_report_is_detected(self):
        self.build()
        (self.out / "policy.json").unlink()
        self.assertTrue(verify_bundle(self.out))

    def test_unlisted_report_is_detected(self):
        self.build()
        (self.out / "extra.json").write_text("{}")
        self.assertIn("Unlisted files are present", verify_bundle(self.out))

    def test_synthetic_evidence_cannot_be_called_observed(self):
        with self.assertRaises(ValueError):
            create_bundle(self.out, {"policy": self.report}, "observed", "uncommitted")
        self.assertFalse(self.out.exists())

    def test_raw_plan_cannot_be_copied_into_bundle(self):
        self.report.write_text(json.dumps({"planned_values": {}}))
        with self.assertRaises(ValueError):
            self.build()

    def test_existing_evidence_cannot_be_silently_overwritten(self):
        self.build()
        with self.assertRaises(ValueError):
            self.build()

    def test_path_traversal_label_rejected_before_write(self):
        with self.assertRaises(ValueError):
            create_bundle(self.out, {"../escape": self.report}, "synthetic", "uncommitted")
        self.assertFalse(self.out.exists())

    def test_manifest_label_is_reserved(self):
        with self.assertRaises(ValueError):
            create_bundle(self.out, {"manifest": self.report}, "synthetic", "uncommitted")

    def test_symlink_input_is_rejected(self):
        alias = self.root / "alias.json"
        alias.symlink_to(self.report)
        with self.assertRaises(ValueError):
            create_bundle(self.out, {"policy": alias}, "synthetic", "uncommitted")

    def test_manifest_path_traversal_is_rejected(self):
        self.build()
        manifest = json.loads((self.out / "manifest.json").read_text())
        manifest["files"][0]["path"] = "../report.json"
        (self.out / "manifest.json").write_text(json.dumps(manifest))
        self.assertIn("Unsafe manifest filename", verify_bundle(self.out))


if __name__ == "__main__":
    unittest.main()
