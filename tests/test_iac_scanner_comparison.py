from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import compare_iac_scanners as comparison


FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "iac-scanner-comparison"


def encoded(value):
    return json.dumps(value).encode()


def checkov_report(status="PASS", identifier="CKV_AWS_21", resource="aws_s3_bucket.subject"):
    item = {"check_id": identifier, "resource": resource, "file_path": "/main.tf",
            "check_result": {"result": {"PASS": "PASSED", "FAIL": "FAILED", "SKIP": "SKIPPED"}[status]}}
    return {"check_type": "terraform", "results": {
        "passed_checks": [item] if status == "PASS" else [],
        "failed_checks": [item] if status == "FAIL" else [],
        "skipped_checks": [item] if status == "SKIP" else [], "parsing_errors": []},
        "summary": {"passed": int(status == "PASS"), "failed": int(status == "FAIL"),
                    "skipped": int(status == "SKIP"), "parsing_errors": 0,
                    "resource_count": 1, "checkov_version": "3.4.11"}}


def trivy_report(status="PASS", identifier="AWS-0090", resource=None, source="."):
    item = {"ID": identifier, "Status": status, "CauseMetadata": {"Provider": "AWS", "Service": "s3"}}
    if resource is not None:
        item["CauseMetadata"]["Resource"] = resource
    return {"SchemaVersion": 2, "Trivy": {"Version": "0.76.2"}, "Results": [{
        "Target": source, "Class": "config", "Type": "terraform", "Misconfigurations": [item],
        "MisconfSummary": {"Successes": int(status == "PASS"), "Failures": int(status == "FAIL"),
                           "Exceptions": int(status == "EXCEPTION")}}]}


def case_and_control(kind="secure"):
    case = {"id": "versioning-" + kind, "control_id": "CKV_AWS_21", "kind": kind,
            "directory": "versioning-" + kind, "resource": "aws_s3_bucket.subject",
            "source_file": "main.tf", "trivy_resource": "aws_s3_bucket_versioning.subject",
            "expected_checkov_status": "PASS" if kind == "secure" else "FAIL"}
    control = {"id": "CKV_AWS_21", "title": "Versioning", "trivy_ids": ["AVD-AWS-0090"],
               "mapping_status": "candidate", "mapping_note": "Fixture-scoped candidate mapping.",
               "source_urls": ["https://avd.aquasec.com/"]}
    return case, control


class ReportParsingTests(unittest.TestCase):
    def test_duplicate_json_keys_and_nonfinite_values_are_rejected(self):
        for raw in (b'{"results": [], "results": [1]}', b'{"value": NaN}', b'{"value": Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(comparison.AssessmentError):
                comparison.strict_json(raw, "scanner")

    def test_checkov_requires_pass_records_not_quiet_summary_only(self):
        report = checkov_report()
        del report["results"]["passed_checks"]
        with self.assertRaisesRegex(comparison.AssessmentError, "quiet"):
            comparison.parse_checkov(encoded(report), {"main.tf"}, "3.4.11")

    def test_checkov_parsing_failure_cannot_be_a_successful_scan(self):
        report = checkov_report()
        report["results"]["parsing_errors"] = ["/main.tf"]
        report["summary"]["parsing_errors"] = 1
        with self.assertRaisesRegex(comparison.AssessmentError, "parsing errors"):
            comparison.parse_checkov(encoded(report), {"main.tf"}, "3.4.11")

    def test_checkov_counts_and_version_must_match_records(self):
        for change in ({"passed": 2}, {"checkov_version": "99.0.0"}, {"resource_count": 0}):
            report = checkov_report()
            report["summary"].update(change)
            with self.subTest(change=change), self.assertRaises(comparison.AssessmentError):
                comparison.parse_checkov(encoded(report), {"main.tf"}, "3.4.11")

    def test_checkov_does_not_accept_unselected_check_identity(self):
        with self.assertRaisesRegex(comparison.AssessmentError, "unexpected check"):
            comparison.parse_checkov(encoded(checkov_report(identifier="CKV_AWS_999")), {"main.tf"}, "3.4.11")

    def test_trivy_normalizes_only_the_established_avd_prefix_alias(self):
        short = comparison.parse_trivy(encoded(trivy_report()), {"main.tf"}, "0.76.2")
        full = comparison.parse_trivy(encoded(trivy_report(identifier="AVD-AWS-0090")), {"main.tf"}, "0.76.2")
        self.assertEqual(short, full)
        for identifier in ("AWS-0090-other", "aws-s3-enable-versioning", "AWS-00900"):
            with self.subTest(identifier=identifier), self.assertRaises(comparison.AssessmentError):
                comparison.parse_trivy(encoded(trivy_report(identifier=identifier)), {"main.tf"}, "0.76.2")

    def test_trivy_conflicting_identifier_aliases_are_rejected(self):
        report = trivy_report()
        report["Results"][0]["Misconfigurations"][0]["AVDID"] = "AVD-AWS-0092"
        with self.assertRaisesRegex(comparison.AssessmentError, "conflicting ID"):
            comparison.parse_trivy(encoded(report), {"main.tf"}, "0.76.2")

    def test_unrelated_provider_passes_do_not_prove_aws_target_coverage(self):
        observations = comparison.parse_trivy(encoded(trivy_report(identifier="AZU-0090")), {"main.tf"}, "0.76.2")
        case, control = case_and_control()
        baseline = [comparison.Finding(case["control_id"], "PASS", case["resource"], "main.tf")]
        result = comparison.compare_case(case, control, baseline, observations)
        self.assertEqual("coverage_gap", result["coverage_status"])
        self.assertEqual([], result["trivy_exact"])
        self.assertEqual([], result["trivy_aggregate"])

    def test_empty_trivy_results_cannot_be_a_clean_scan(self):
        report = trivy_report()
        report["Results"] = []
        with self.assertRaisesRegex(comparison.AssessmentError, "no scan results"):
            comparison.parse_trivy(encoded(report), {"main.tf"}, "0.76.2")

    def test_trivy_summary_mismatch_and_unknown_status_fail(self):
        report = trivy_report()
        report["Results"][0]["MisconfSummary"]["Successes"] = 2
        with self.assertRaisesRegex(comparison.AssessmentError, "summary disagrees"):
            comparison.parse_trivy(encoded(report), {"main.tf"}, "0.76.2")
        report = trivy_report(status="UNKNOWN")
        with self.assertRaisesRegex(comparison.AssessmentError, "unknown result"):
            comparison.parse_trivy(encoded(report), {"main.tf"}, "0.76.2")

    def test_unhashable_enum_fields_fail_as_invalid_reports(self):
        for malformed in ([], {}):
            with self.subTest(malformed=malformed):
                report = trivy_report()
                report["Results"][0]["Misconfigurations"][0]["Status"] = malformed
                with self.assertRaises(comparison.AssessmentError):
                    comparison.parse_trivy(encoded(report), {"main.tf"}, "0.76.2")
                report = checkov_report()
                report["results"]["passed_checks"][0]["check_id"] = malformed
                with self.assertRaises(comparison.AssessmentError):
                    comparison.parse_checkov(encoded(report), {"main.tf"}, "3.4.11")

    def test_duplicate_or_conflicting_findings_cannot_pad_proof(self):
        report = trivy_report()
        result = report["Results"][0]
        result["Misconfigurations"].append(copy.deepcopy(result["Misconfigurations"][0]))
        result["MisconfSummary"]["Successes"] = 2
        with self.assertRaisesRegex(comparison.AssessmentError, "duplicate or contradictory"):
            comparison.parse_trivy(encoded(report), {"main.tf"}, "0.76.2")

    def test_finding_cannot_escape_scanned_files(self):
        for source in ("../main.tf", "/etc/passwd", "unscanned.tf"):
            with self.subTest(source=source), self.assertRaises(comparison.AssessmentError):
                comparison.parse_trivy(encoded(trivy_report(source=source)), {"main.tf"}, "0.76.2")

    def test_unexpected_process_exit_cannot_override_valid_json(self):
        findings = [comparison.Finding("AVD-AWS-0090", "FAIL", "aws_s3_bucket.subject", "main.tf")]
        with self.assertRaisesRegex(comparison.AssessmentError, "exit status disagrees"):
            comparison.validate_returncode({"returncode": 0}, findings, "trivy")
        comparison.validate_returncode({"returncode": 1}, findings, "trivy")

    def test_expected_embedded_fallback_is_distinct_from_a_parse_error(self):
        comparison.inspect_diagnostics(b'ERROR [misconfig] Falling back to embedded checks err="cache does not exist"', "trivy")
        for diagnostic in (b"ERROR failed to parse main.tf", b"WARN could not parse main.tf", b"ERROR unexpected evaluator failure"):
            with self.subTest(diagnostic=diagnostic), self.assertRaises(comparison.AssessmentError):
                comparison.inspect_diagnostics(diagnostic, "trivy")


class ExactEvidenceTests(unittest.TestCase):
    def compare(self, kind, trivy):
        case, control = case_and_control(kind)
        baseline = [comparison.Finding("CKV_AWS_21", case["expected_checkov_status"], case["resource"], "main.tf")]
        return comparison.compare_case(case, control, baseline, trivy)

    def test_resource_less_pass_is_preserved_but_unproven(self):
        observations = comparison.parse_trivy(encoded(trivy_report()), {"main.tf"}, "0.76.2")
        result = self.compare("secure", observations)
        self.assertEqual("coverage_unproven", result["coverage_status"])
        self.assertEqual([], result["trivy_exact"])
        self.assertEqual("PASS", result["trivy_aggregate"][0]["status"])

    def test_exact_negative_proof_survives_aggregate_positive_noise(self):
        observations = [comparison.Finding("AVD-AWS-0090", "PASS", None, None),
                        comparison.Finding("AVD-AWS-0090", "FAIL", "aws_s3_bucket_versioning.subject", "main.tf")]
        result = self.compare("unsafe", observations)
        self.assertEqual("exact_observation", result["coverage_status"])
        self.assertEqual("FAIL", result["trivy_exact"][0]["status"])
        self.assertEqual("PASS", result["trivy_aggregate"][0]["status"])

    def test_wrong_resource_or_file_cannot_satisfy_target(self):
        for resource, source in (("aws_s3_bucket_versioning.other", "main.tf"),
                                 ("aws_s3_bucket_versioning.subject", "other.tf")):
            with self.subTest(resource=resource, source=source):
                result = self.compare("unsafe", [comparison.Finding("AVD-AWS-0090", "FAIL", resource, source)])
                self.assertEqual("coverage_gap", result["coverage_status"])
                self.assertEqual([], result["trivy_exact"])
                self.assertEqual(1, len(result["trivy_other_targets"]))

    def test_exact_false_positive_is_not_parity(self):
        result = self.compare("secure", [comparison.Finding("AVD-AWS-0090", "FAIL", "aws_s3_bucket_versioning.subject", "main.tf")])
        self.assertEqual("coverage_gap", result["coverage_status"])

    def test_excepted_and_missing_candidates_are_not_passes(self):
        for observations in ([], [comparison.Finding("AVD-AWS-0090", "EXCEPTION", "aws_s3_bucket_versioning.subject", "main.tf")]):
            with self.subTest(observations=observations):
                self.assertEqual("coverage_gap", self.compare("secure", observations)["coverage_status"])

    def test_baseline_skip_wrong_target_or_unexpected_status_invalidates_assessment(self):
        case, control = case_and_control()
        for observations in ([], [comparison.Finding("CKV_AWS_21", "SKIP", case["resource"], "main.tf")],
                             [comparison.Finding("CKV_AWS_21", "PASS", "aws_s3_bucket.other", "main.tf")],
                             [comparison.Finding("CKV_AWS_21", "FAIL", case["resource"], "main.tf")]):
            with self.subTest(observations=observations), self.assertRaisesRegex(comparison.AssessmentError, "baseline expectation"):
                comparison.compare_case(case, control, observations, [])

    def test_one_exact_negative_does_not_make_control_ready(self):
        case, control = case_and_control("unsafe")
        row = self.compare("unsafe", [comparison.Finding("AVD-AWS-0090", "FAIL", case["trivy_resource"], "main.tf")])
        result = comparison.summarize_controls([control], [row])[0]
        self.assertEqual(1, result["exact_negative_observations"])
        self.assertEqual(0, result["exact_positive_observations"])
        self.assertFalse(result["fixture_parity_demonstrated"])


class InputAndExecutionBoundaryTests(unittest.TestCase):
    def test_real_manifest_covers_the_exact_selected_controls(self):
        document, snapshots, inputs = comparison.load_manifest(FIXTURE_ROOT / "manifest.json", comparison.REPO_ROOT / ".checkov.yml")
        self.assertEqual(comparison.BASELINE_IDS, {control["id"] for control in document["controls"]})
        self.assertEqual(len(document["cases"]), len(snapshots))
        self.assertTrue(all(item["sha256"] for item in inputs))

    def test_baseline_comments_do_not_define_control_identity(self):
        data = (comparison.REPO_ROOT / ".checkov.yml").read_bytes()
        altered = b"\n".join(line.split(b"#", 1)[0] for line in data.splitlines())
        self.assertEqual(comparison.baseline_ids(data), comparison.baseline_ids(altered))

    def test_module_suppression_and_symlink_inputs_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "main.tf"
            for content in ('module "outside" { source = "https://example.invalid/module" }',
                            'module /* comment */ "outside" { source = "https://example.invalid/outside" }',
                            'module // comment\n "outside" { source = "https://example.invalid/outside" }',
                            '#checkov:skip=CKV_AWS_21\nresource "aws_s3_bucket" "subject" {}',
                            '# trivy:ignore:AWS-0090\nresource "aws_s3_bucket" "subject" {}'):
                source.write_text(content)
                with self.subTest(content=content), self.assertRaises(comparison.AssessmentError):
                    comparison.fixture_files(root)
            source.unlink()
            source.symlink_to(Path(__file__))
            with self.assertRaisesRegex(comparison.AssessmentError, "symlink"):
                comparison.fixture_files(root)

    def test_output_cannot_overwrite_or_overlap_inputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            inputs = root / "fixtures"
            inputs.mkdir()
            sentinel = inputs / "evidence.txt"
            sentinel.write_text("preserve")
            for output in (inputs, inputs / "new-output", root):
                with self.subTest(output=output), self.assertRaises(comparison.AssessmentError):
                    comparison.validate_output(output, inputs)
            self.assertEqual("preserve", sentinel.read_text())

    def test_manifest_cannot_inject_a_command_or_traversing_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "fixtures"
            shutil.copytree(FIXTURE_ROOT, root)
            path = root / "manifest.json"
            original = json.loads(path.read_text())
            for mutation in ("command", "traversal", "wrong-expectation"):
                document = copy.deepcopy(original)
                if mutation == "command":
                    document["cases"][0]["command"] = "echo should-never-execute"
                elif mutation == "traversal":
                    document["cases"][0]["directory"] = "../outside"
                else:
                    document["cases"][0]["expected_checkov_status"] = "FAIL"
                path.write_text(json.dumps(document))
                with self.subTest(mutation=mutation), self.assertRaises(comparison.AssessmentError):
                    comparison.load_manifest(path, comparison.REPO_ROOT / ".checkov.yml")

    def test_unhashable_manifest_enums_fail_as_invalid_input(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "fixtures"
            shutil.copytree(FIXTURE_ROOT, root)
            path = root / "manifest.json"
            original = json.loads(path.read_text())
            for section, field in (("controls", "id"), ("controls", "mapping_status"),
                                   ("cases", "control_id"), ("cases", "kind")):
                document = copy.deepcopy(original)
                document[section][0][field] = []
                path.write_text(json.dumps(document))
                with self.subTest(section=section, field=field), self.assertRaises(comparison.AssessmentError):
                    comparison.load_manifest(path, comparison.REPO_ROOT / ".checkov.yml")

    def test_child_environment_does_not_inherit_credentials_or_scanner_overrides(self):
        with patch.dict(os.environ, {"AWS_ACCESS_KEY_ID": "seeded-test-value", "BC_API_KEY": "seeded-test-value",
                                     "TRIVY_IGNORE_POLICY": "untrusted.rego", "PYTHONPATH": "untrusted-module-dir"}):
            environment = comparison.clean_environment(Path("/temporary-test-path"))
        for key in ("AWS_ACCESS_KEY_ID", "BC_API_KEY", "TRIVY_IGNORE_POLICY", "PYTHONPATH"):
            self.assertNotIn(key, environment)

    def test_timeout_stops_a_child_and_retains_diagnostic_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "raw").mkdir()
            record = comparison.run_process([sys.executable, "-c", "import time; print('started', flush=True); time.sleep(5)"],
                                            root, comparison.clean_environment(root), root, "timeout", 0.1)
            self.assertEqual("Scanner timed out", record["error"])
            self.assertIsNotNone(record["returncode"])
            self.assertTrue((root / record["stdout"]).is_file())
            self.assertEqual(comparison.file_digest(root / record["stdout"]), record["stdout_sha256"])


class AssessmentIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads((FIXTURE_ROOT / "manifest.json").read_text())
        self.cases = {case["id"]: case for case in self.manifest["cases"]}
        self.controls = {control["id"]: control for control in self.manifest["controls"]}
        self.break_baseline = False
        self.wrong_version = False
        self.commands = []

    def fake_scanner(self, command, cwd, environment, output, prefix, timeout):
        self.commands.append(command)
        if prefix.endswith("-version"):
            name = prefix.removesuffix("-version")
            version = "99.0.0" if self.wrong_version else self.manifest["scanners"][name]["version"]
            raw = (version if name == "checkov" else "Version: " + version).encode()
            code = 0
        else:
            name = "checkov" if prefix.endswith("-checkov") else "trivy"
            case = self.cases[prefix.removesuffix("-" + name)]
            expected = case["expected_checkov_status"]
            if name == "checkov":
                observed = "FAIL" if self.break_baseline and expected == "PASS" else expected
                raw = encoded(checkov_report(observed, case["control_id"], case["resource"]))
                code = int(observed == "FAIL")
            else:
                identifier = (self.controls[case["control_id"]]["trivy_ids"] or ["AVD-AWS-9999"])[0]
                raw = encoded(trivy_report(expected, identifier,
                                           case.get("trivy_resource", case["resource"]) if expected == "FAIL" else None,
                                           case.get("trivy_source_file", case["source_file"]) if expected == "FAIL" else "."))
                code = int(expected == "FAIL")
        out, err = output / "raw" / (prefix + ".stdout"), output / "raw" / (prefix + ".stderr")
        out.write_bytes(raw)
        err.write_bytes(b"")
        return {"command": command, "returncode": code, "error": None, "duration_seconds": 0,
                "stdout": str(out.relative_to(output)), "stderr": str(err.relative_to(output)),
                "stdout_sha256": comparison.digest(raw), "stderr_sha256": comparison.digest(b""),
                "stdout_bytes": len(raw), "stderr_bytes": 0}

    def assess(self, output, require_parity=False):
        with patch.object(comparison, "run_process", side_effect=self.fake_scanner):
            return comparison.assess(FIXTURE_ROOT / "manifest.json", sys.executable, sys.executable,
                                     output, "local-uncommitted", require_parity=require_parity)

    def test_complete_assessment_with_gaps_is_not_replacement_approval(self):
        with tempfile.TemporaryDirectory() as temporary:
            report, code = self.assess(Path(temporary) / "observed")
            self.assertEqual(0, code)
            self.assertEqual("complete", report["assessment_status"])
            self.assertFalse(report["replacement_ready"])
            self.assertFalse(report["migration_approved"])
            self.assertEqual(len(self.cases), len(report["cases"]))
            self.assertEqual("uncommitted inputs", report["revision_binding"])
            self.assertTrue(any(row["exact_negative_observations"] for row in report["controls"]))
            self.assertTrue(all(row["exact_positive_observations"] == 0 for row in report["controls"]))
            self.assertIn("not migration approval", (Path(temporary) / "observed" / "report.md").read_text())
            self.assertTrue(all(isinstance(command, list) for command in self.commands))

    def test_require_parity_exits_one_for_the_same_valid_gaps(self):
        with tempfile.TemporaryDirectory() as temporary:
            report, code = self.assess(Path(temporary) / "observed", require_parity=True)
            self.assertEqual(1, code)
            self.assertEqual("complete", report["assessment_status"])
            self.assertFalse(report["replacement_ready"])

    def test_bad_baseline_exits_two_without_requiring_parity(self):
        self.break_baseline = True
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "observed"
            report, code = self.assess(output)
            self.assertEqual(2, code)
            self.assertEqual("invalid", report["assessment_status"])
            self.assertIn("baseline expectation", report["errors"][0])
            self.assertTrue((output / "report.json").is_file())
            self.assertTrue(list((output / "raw").glob("*.stdout")))

    def test_wrong_version_stops_before_any_fixture_execution(self):
        self.wrong_version = True
        with tempfile.TemporaryDirectory() as temporary:
            report, code = self.assess(Path(temporary) / "observed")
            self.assertEqual(2, code)
            self.assertEqual([], report["cases"])
            self.assertEqual(1, len(self.commands))
            self.assertIn("version pin mismatch", report["errors"][0])


if __name__ == "__main__":
    unittest.main()
