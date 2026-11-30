#!/usr/bin/env python3
"""Observe the selected Checkov baseline and a candidate Trivy mapping.

This is a fixture comparison, not permission to replace a scanner. A completed
assessment can contain coverage gaps. Exit 0 means the assessment is valid;
--require-parity makes gaps exit 1. Invalid input, tool execution, baseline
expectations, or report parsing exits 2. No shell or manifest-supplied command
is executed. Only synthetic, module-free Terraform fixture directories are
supported. The original dependency and infrastructure gates are unaffected.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[1]
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_FIXTURE_BYTES = 1024 * 1024
BASELINE_IDS = frozenset({
    "CKV_AWS_19", "CKV_AWS_20", "CKV_AWS_21", "CKV_AWS_36",
    "CKV_AWS_50", "CKV_AWS_53", "CKV_AWS_54", "CKV_AWS_55",
    "CKV_AWS_56", "CKV_AWS_57", "CKV_AWS_130",
})
VERSION = re.compile(r"\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?")
CASE_ID = re.compile(r"[a-z][a-z0-9-]{0,79}")
RESOURCE = re.compile(r"aws_[a-z0-9_]+\.[A-Za-z0-9_-]+")


class AssessmentError(ValueError):
    """A result cannot support a trustworthy comparison."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssessmentError(message)


def strict_json(data: bytes, label: str) -> Any:
    require(0 < len(data) <= MAX_JSON_BYTES, f"{label}: empty or oversized JSON")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            require(key not in result, f"{label}: duplicate JSON key {key!r}")
            result[key] = value
        return result

    def constant(value: str) -> None:
        raise AssessmentError(f"{label}: non-finite JSON number {value}")

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=pairs,
                          parse_constant=constant)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise AssessmentError(f"{label}: malformed UTF-8 JSON: {exc}") from exc


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_digest(path: Path) -> str:
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def text_field(value: Any, label: str, maximum: int = 4096) -> str:
    require(isinstance(value, str) and 0 < len(value) <= maximum,
            f"{label}: expected a nonempty bounded string")
    require(not any(ord(char) < 32 and char not in "\n\t" for char in value),
            f"{label}: unsupported control character")
    return value


def relative_path(value: Any, label: str) -> str:
    value = text_field(value, label, 512)
    require("\\" not in value and ":" not in value, f"{label}: use a relative POSIX path")
    path = PurePosixPath(value)
    require(not path.is_absolute() and path.parts and
            all(part not in {"", ".", ".."} for part in value.split("/")),
            f"{label}: absolute, empty, or traversing path")
    return path.as_posix()


def check_keys(value: Any, required: set[str], optional: set[str], label: str) -> None:
    require(isinstance(value, dict), f"{label}: expected an object")
    require(required <= value.keys(), f"{label}: missing fields {sorted(required - value.keys())}")
    require(value.keys() <= required | optional,
            f"{label}: unsupported fields {sorted(value.keys() - required - optional)}")


def baseline_ids(data: bytes) -> list[str]:
    """Read only the maintained simple YAML check-list; reject other shapes."""
    try:
        lines = data.decode("utf-8").splitlines()
    except UnicodeError as exc:
        raise AssessmentError("Baseline configuration is not UTF-8") from exc
    active = False
    sections = 0
    result: list[str] = []
    for line in lines:
        body = line.split("#", 1)[0].rstrip()
        if not body.strip():
            continue
        if not body.startswith((" ", "\t", "-")):
            active = body == "check:"
            if body.startswith("check:"):
                require(active, "Baseline check field must be a block list")
                sections += 1
            continue
        if active:
            match = re.fullmatch(r"[ ]*- (CKV_AWS_\d+)", body)
            require(match is not None, "Unsupported baseline check-list entry")
            result.append(match.group(1))
    require(sections == 1 and len(result) == len(set(result)),
            "Baseline must contain one nonduplicated check list")
    require(set(result) == BASELINE_IDS, "Baseline selected controls changed; review this harness scope")
    return result


def fixture_files(directory: Path) -> dict[str, bytes]:
    require(directory.is_dir() and not directory.is_symlink(), "Fixture must be a regular directory")
    result: dict[str, bytes] = {}
    total = 0
    entries = list(directory.rglob("*"))
    require(len(entries) <= 50, "Fixture contains too many filesystem entries")
    for path in sorted(entries):
        require(not path.is_symlink(), "Fixture symlinks are not supported")
        require(not path.name.startswith("."), "Hidden fixture files or directories are not supported")
        if path.is_dir():
            continue
        require(path.is_file() and (path.name.endswith(".tf") or path.name.endswith(".tf.json")),
                "Only regular .tf and .tf.json files belong in scanner fixture directories")
        require(path.stat().st_size <= MAX_FIXTURE_BYTES, "Oversized Terraform fixture")
        data = path.read_bytes()
        total += len(data)
        require(total <= MAX_FIXTURE_BYTES, "Oversized Terraform fixture directory")
        try:
            content = data.decode("utf-8")
        except UnicodeError as exc:
            raise AssessmentError("Terraform fixture must be UTF-8") from exc
        require(not re.search(r"(?i)(checkov\s*:\s*skip|trivy\s*:\s*ignore|tfsec\s*:\s*ignore)", content),
                "Fixture suppression directives are not permitted")
        if path.name.endswith(".tf.json"):
            document = strict_json(data, "Terraform JSON fixture")
            require(isinstance(document, dict) and "module" not in document,
                    "Terraform module blocks are outside the isolated-fixture contract")
        else:
            # Deliberately narrow grammar: even a module keyword in a comment is
            # rejected, so HCL comments cannot split a module declaration.
            require(not re.search(r"\bmodule\b", content),
                    "Terraform module blocks are outside the isolated-fixture contract")
        result[path.relative_to(directory).as_posix()] = data
    require(bool(result), "Empty Terraform fixture directory")
    return result


def load_manifest(path: Path, config_path: Path) -> tuple[dict[str, Any], dict[str, dict[str, bytes]], list[dict[str, Any]]]:
    require(path.is_file() and not path.is_symlink(), "Manifest must be a regular file")
    manifest_bytes = path.read_bytes()
    document = strict_json(manifest_bytes, "Manifest")
    check_keys(document, {"schema_version", "scanners", "controls", "cases"}, set(), "Manifest")
    require(type(document["schema_version"]) is int and document["schema_version"] == 1,
            "Unsupported manifest schema version")
    check_keys(document["scanners"], {"checkov", "trivy"}, set(), "Scanner pins")
    for name, item in document["scanners"].items():
        check_keys(item, {"version"}, set(), f"{name} pin")
        require(isinstance(item["version"], str) and VERSION.fullmatch(item["version"]) is not None,
                f"{name}: invalid pinned version")
    config_bytes = config_path.read_bytes()
    selected = baseline_ids(config_bytes)
    controls = document["controls"]
    require(isinstance(controls, list) and len(controls) == len(selected), "Expected the complete selected control set")
    control_ids: set[str] = set()
    for item in controls:
        check_keys(item, {"id", "title", "trivy_ids", "mapping_status", "mapping_note", "source_urls"}, set(), "Control")
        require(isinstance(item["id"], str) and item["id"] in selected and item["id"] not in control_ids,
                "Unknown or duplicate control")
        control_ids.add(item["id"])
        text_field(item["title"], "Control title", 200)
        text_field(item["mapping_note"], "Mapping note")
        require(isinstance(item["mapping_status"], str) and item["mapping_status"] in {"candidate", "verified", "unsupported"},
                "Unknown mapping status")
        require(isinstance(item["trivy_ids"], list) and len(item["trivy_ids"]) <= 1,
                "Manifest v1 supports at most one candidate Trivy check per control")
        for identifier in item["trivy_ids"]:
            require(isinstance(identifier, str) and re.fullmatch(r"AVD-AWS-\d{4}", identifier) is not None,
                    "Candidate Trivy identifiers must use canonical AVD-AWS-NNNN form")
        require(item["trivy_ids"] or item["mapping_status"] == "unsupported", "An absent mapping must be explicitly unsupported")
        require(isinstance(item["source_urls"], list) and 0 < len(item["source_urls"]) <= 20,
                "Control mapping requires source references")
        for url in item["source_urls"]:
            require(text_field(url, "Source URL", 2048).startswith("https://"), "Only HTTPS source references are supported")
    require(control_ids == set(selected), "Manifest and selected Checkov controls differ")
    cases = document["cases"]
    require(isinstance(cases, list) and 22 <= len(cases) <= 100, "Expected secure and unsafe cases for all 11 controls")
    case_ids: set[str] = set()
    kinds: dict[str, set[str]] = {identifier: set() for identifier in selected}
    snapshots: dict[str, dict[str, bytes]] = {}
    source_root = path.parent.resolve()
    inputs = [
        {"role": "manifest", "path": str(path.resolve()), "sha256": digest(manifest_bytes)},
        {"role": "baseline_config", "path": str(config_path.resolve()), "sha256": digest(config_bytes)},
    ]
    for case in cases:
        check_keys(case, {"id", "control_id", "kind", "directory", "resource", "source_file", "expected_checkov_status"},
                   {"trivy_resource", "trivy_source_file"}, "Case")
        require(isinstance(case["id"], str) and CASE_ID.fullmatch(case["id"]) is not None and
                case["id"] not in case_ids, "Invalid or duplicate case identifier")
        case_ids.add(case["id"])
        require(isinstance(case["control_id"], str) and case["control_id"] in control_ids and
                isinstance(case["kind"], str) and case["kind"] in {"secure", "unsafe"}, "Invalid case control or kind")
        expected = "PASS" if case["kind"] == "secure" else "FAIL"
        require(case["expected_checkov_status"] == expected, "Case kind and Checkov expectation disagree")
        kinds[case["control_id"]].add(case["kind"])
        rel = relative_path(case["directory"], "Fixture directory")
        directory = source_root / rel
        require(directory.resolve().is_relative_to(source_root), "Fixture escapes manifest directory")
        for part in [directory, *directory.parents]:
            if part == source_root:
                break
            require(not part.is_symlink(), "Fixture directory ancestors cannot be symlinks")
        files = fixture_files(directory)
        for field in ("resource", "trivy_resource"):
            if field in case:
                require(isinstance(case[field], str) and RESOURCE.fullmatch(case[field]) is not None,
                        f"Invalid exact {field}")
        for field in ("source_file", "trivy_source_file"):
            if field in case:
                require(relative_path(case[field], field) in files, f"{field} is not a fixture input")
        snapshots[case["id"]] = files
        for name, data in files.items():
            inputs.append({"role": "fixture", "case_id": case["id"], "path": str(directory / name),
                           "sha256": digest(data), "size_bytes": len(data)})
    require(all(values == {"secure", "unsafe"} for values in kinds.values()),
            "Every control requires a secure and an unsafe case")
    return document, snapshots, inputs


@dataclass(frozen=True)
class Finding:
    check_id: str
    status: str
    resource: str | None
    source_file: str | None


def scanner_source(value: Any, files: set[str], scanner: str) -> str | None:
    require(isinstance(value, str), f"{scanner}: missing source-file field")
    if scanner == "trivy" and value == ".":
        return None
    # Checkov's documented file_path is rooted at the scanned directory, e.g. /main.tf.
    normalized = value[1:] if scanner == "checkov" and value.startswith("/") else value
    normalized = relative_path(normalized, f"{scanner} source-file")
    require(normalized in files, f"{scanner}: finding refers to an unscanned file {normalized!r}")
    return normalized


def nonnegative_int(value: Any, label: str) -> int:
    require(type(value) is int and value >= 0, f"{label}: expected a nonnegative integer")
    return value


def ensure_unique(findings: list[Finding], scanner: str) -> None:
    keys: set[tuple[str, str | None, str | None]] = set()
    for item in findings:
        key = (item.check_id, item.resource, item.source_file)
        require(key not in keys, f"{scanner}: duplicate or contradictory finding identity {key}")
        keys.add(key)


def parse_checkov(data: bytes, files: set[str], expected_version: str) -> list[Finding]:
    root = strict_json(data, "Checkov report")
    if isinstance(root, list):
        require(len(root) == 1, "Checkov: expected exactly one Terraform report")
        root = root[0]
    require(isinstance(root, dict) and root.get("check_type") == "terraform", "Checkov: unsupported report shape/framework")
    results, summary = root.get("results"), root.get("summary")
    require(isinstance(results, dict) and isinstance(summary, dict), "Checkov: missing results or summary")
    require(results.get("parsing_errors") == [] and type(summary.get("parsing_errors")) is int and summary["parsing_errors"] == 0,
            "Checkov reported Terraform parsing errors")
    require(summary.get("checkov_version") == expected_version, "Checkov report version does not match the pin")
    require(nonnegative_int(summary.get("resource_count"), "Checkov resource count") > 0,
            "Checkov evaluated no resources")
    findings: list[Finding] = []
    for key, summary_key, raw_status, status in (
        ("passed_checks", "passed", "PASSED", "PASS"),
        ("failed_checks", "failed", "FAILED", "FAIL"),
        ("skipped_checks", "skipped", "SKIPPED", "SKIP"),
    ):
        values = results.get(key)
        require(isinstance(values, list), f"Checkov: missing {key}; do not use --quiet")
        require(nonnegative_int(summary.get(summary_key), f"Checkov {summary_key}") == len(values),
                f"Checkov: {summary_key} summary disagrees with records")
        for entry in values:
            require(isinstance(entry, dict) and isinstance(entry.get("check_id"), str) and entry["check_id"] in BASELINE_IDS,
                    "Checkov: unexpected check identifier")
            require(isinstance(entry.get("check_result"), dict) and
                    entry["check_result"].get("result") == raw_status, "Checkov: contradictory result status")
            resource = text_field(entry.get("resource"), "Checkov resource", 512)
            findings.append(Finding(entry["check_id"], status, resource,
                                    scanner_source(entry.get("file_path"), files, "checkov")))
    require(bool(findings), "Checkov returned no evaluated checks")
    ensure_unique(findings, "Checkov")
    return findings


def canonical_trivy_id(value: Any) -> str:
    require(isinstance(value, str), "Trivy: missing check identifier")
    # The pinned binary also emits unrelated Azure/GCP aggregate checks. Preserve
    # those for report consistency; they cannot match an AWS manifest control.
    if re.fullmatch(r"(?:AWS|AZU|GCP)-\d{4}", value):
        return "AVD-" + value
    require(re.fullmatch(r"AVD-(?:AWS|AZU|GCP)-\d{4}", value) is not None, "Trivy: unsupported check identifier")
    return value


def parse_trivy(data: bytes, files: set[str], expected_version: str) -> list[Finding]:
    root = strict_json(data, "Trivy report")
    require(isinstance(root, dict) and type(root.get("SchemaVersion")) is int and root["SchemaVersion"] == 2,
            "Trivy: unsupported report schema")
    require(isinstance(root.get("Trivy"), dict) and root["Trivy"].get("Version") == expected_version,
            "Trivy report version does not match the pin")
    require(not root.get("Errors"), "Trivy reported scanner errors")
    results = root.get("Results")
    require(isinstance(results, list) and bool(results), "Trivy returned no scan results")
    findings: list[Finding] = []
    for result in results:
        require(isinstance(result, dict) and result.get("Class") == "config" and result.get("Type") == "terraform",
                "Trivy: unexpected result type")
        require(not result.get("Errors"), "Trivy reported configuration parsing errors")
        source = scanner_source(result.get("Target"), files, "trivy")
        entries, summary = result.get("Misconfigurations"), result.get("MisconfSummary")
        require(isinstance(entries, list) and isinstance(summary, dict), "Trivy: missing misconfiguration records or summary")
        counts: Counter[str] = Counter()
        for entry in entries:
            require(isinstance(entry, dict), "Trivy: invalid finding record")
            identifier = canonical_trivy_id(entry.get("ID"))
            if entry.get("AVDID") is not None:
                require(canonical_trivy_id(entry["AVDID"]) == identifier, "Trivy: conflicting ID aliases")
            status = entry.get("Status")
            require(isinstance(status, str) and status in {"PASS", "FAIL", "EXCEPTION"}, "Trivy: unknown result status")
            counts[status] += 1
            metadata = entry.get("CauseMetadata")
            require(isinstance(metadata, dict), "Trivy: missing cause metadata")
            resource = metadata.get("Resource")
            if resource is not None:
                resource = text_field(resource, "Trivy resource", 512)
            # Resource-less aggregate PASS is valid report data, not proof for the target.
            findings.append(Finding(identifier, status, resource, source))
        for status, key in (("PASS", "Successes"), ("FAIL", "Failures"), ("EXCEPTION", "Exceptions")):
            require(nonnegative_int(summary.get(key, 0), f"Trivy {key}") == counts[status],
                    f"Trivy: {key} summary disagrees with records")
    require(bool(findings), "Trivy returned no evaluated checks")
    ensure_unique(findings, "Trivy")
    return findings


def compare_case(case: dict[str, Any], control: dict[str, Any], checkov: list[Finding], trivy: list[Finding]) -> dict[str, Any]:
    expected = case["expected_checkov_status"]
    baseline = [f for f in checkov if (f.check_id, f.resource, f.source_file) ==
                (case["control_id"], case["resource"], case["source_file"])]
    require(len(baseline) == 1 and baseline[0].status == expected,
            f"{case['id']}: baseline expectation {expected} was not observed at the exact resource/file")
    candidate_ids = set(control["trivy_ids"])
    candidate = [f for f in trivy if f.check_id in candidate_ids]
    exact = [f for f in candidate if (f.resource, f.source_file) ==
             (case.get("trivy_resource", case["resource"]), case.get("trivy_source_file", case["source_file"]))]
    aggregate = [f for f in candidate if f.resource is None or f.source_file is None]
    wrong_target = [f for f in candidate if f not in exact and f not in aggregate]
    if control["mapping_status"] == "unsupported" or not candidate_ids:
        status, reason = "coverage_gap", "No supported candidate mapping is declared."
    elif len(exact) == 1 and exact[0].status == expected:
        status, reason = "exact_observation", f"Expected {expected} observed for the exact candidate check, resource, and file."
    elif exact:
        status, reason = "coverage_gap", "The exact target result disagrees with the baseline expectation or is excepted."
    elif aggregate:
        status, reason = "coverage_unproven", "Only aggregate candidate results were emitted; target attribution is absent."
    elif wrong_target:
        status, reason = "coverage_gap", "Candidate finding exists only for a different resource or source file."
    else:
        status, reason = "coverage_gap", "The candidate check did not appear in the evaluated results."
    return {
        "case_id": case["id"], "control_id": case["control_id"], "kind": case["kind"],
        "expected_status": expected, "resource": case["resource"], "source_file": case["source_file"],
        "trivy_resource": case.get("trivy_resource", case["resource"]),
        "trivy_source_file": case.get("trivy_source_file", case["source_file"]),
        "checkov": asdict(baseline[0]), "trivy_exact": [asdict(f) for f in exact],
        "trivy_aggregate": [asdict(f) for f in aggregate], "trivy_other_targets": [asdict(f) for f in wrong_target],
        "coverage_status": status, "reason": reason,
        "all_checkov_counts": dict(Counter(f.status for f in checkov)),
        "all_trivy_counts": dict(Counter(f.status for f in trivy)),
    }


def validate_output(output: Path, fixture_root: Path) -> Path:
    absolute = output.absolute()
    require(not absolute.exists() and not absolute.is_symlink(), "Output must be a new directory; existing evidence is never overwritten")
    for ancestor in absolute.parents:
        require(not ancestor.is_symlink(), "Output ancestors cannot be symlinks")
    target = absolute.resolve()
    source = fixture_root.resolve()
    require(not target.is_relative_to(source) and not source.is_relative_to(target),
            "Output and fixture input trees must be disjoint")
    return target


def executable(path: str, fixture_root: Path) -> Path:
    value = Path(path)
    require(value.is_absolute(), "Scanner executable paths must be absolute")
    require(value.is_file() and os.access(value, os.X_OK), f"Scanner executable is missing or not executable: {value}")
    resolved = value.resolve()
    require(not resolved.is_relative_to(fixture_root.resolve()), "Scanner executable cannot come from fixture inputs")
    return resolved


def clean_environment(scratch: Path) -> dict[str, str]:
    result = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "WINDIR") if key in os.environ}
    result.update({"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "NO_COLOR": "1", "TERM": "dumb", "CI": "true",
                   "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8",
                   "TMPDIR": str(scratch), "TEMP": str(scratch), "TMP": str(scratch)})
    return result


def run_process(command: list[str], cwd: Path, environment: dict[str, str], output: Path,
                prefix: str, timeout: float) -> dict[str, Any]:
    stdout = output / "raw" / f"{prefix}.stdout"
    stderr = output / "raw" / f"{prefix}.stderr"
    started = time.monotonic()
    failure = None
    returncode = None
    with stdout.open("xb") as out_stream, stderr.open("xb") as err_stream:
        try:
            process = subprocess.Popen(command, shell=False, cwd=cwd, env=environment,
                                       stdin=subprocess.DEVNULL, stdout=out_stream, stderr=err_stream,
                                       start_new_session=(os.name == "posix"))
            try:
                while process.poll() is None:
                    if time.monotonic() - started > timeout:
                        failure = "Scanner timed out"
                        break
                    if stdout.stat().st_size > MAX_JSON_BYTES or stderr.stat().st_size > MAX_JSON_BYTES:
                        failure = "Scanner output exceeded the size limit"
                        break
                    time.sleep(0.02)
            finally:
                if process.poll() is None:
                    if os.name == "posix":
                        os.killpg(process.pid, signal.SIGKILL)
                    else:
                        process.kill()
                returncode = process.wait()
        except OSError as exc:
            failure = f"Could not execute scanner: {exc}"
    if stdout.stat().st_size > MAX_JSON_BYTES or stderr.stat().st_size > MAX_JSON_BYTES:
        failure = "Scanner output exceeded the size limit"
    return {
        "command": command, "returncode": returncode, "error": failure,
        "duration_seconds": round(time.monotonic() - started, 3),
        "stdout": str(stdout.relative_to(output)), "stderr": str(stderr.relative_to(output)),
        "stdout_sha256": file_digest(stdout), "stderr_sha256": file_digest(stderr),
        "stdout_bytes": stdout.stat().st_size, "stderr_bytes": stderr.stat().st_size,
    }


def process_bytes(record: dict[str, Any], output: Path, field: str) -> bytes:
    require(not record["error"], record["error"] or "Scanner execution failed")
    return (output / record[field]).read_bytes()


def inspect_diagnostics(data: bytes, scanner: str) -> None:
    try:
        text = data.decode("utf-8")
    except UnicodeError as exc:
        raise AssessmentError(f"{scanner}: diagnostics are not UTF-8") from exc
    for line in text.splitlines():
        # A fresh cache intentionally makes Trivy announce its embedded checks as ERROR.
        if scanner == "trivy" and "[misconfig] Falling back to embedded checks" in line and "cache does not exist" in line:
            continue
        require(not re.search(r"(?i)(\bERROR\b|failed to parse|error parsing|could not parse|traceback \(most recent)", line),
                f"{scanner}: error diagnostic requires investigation: {line[:500]}")


def validate_returncode(record: dict[str, Any], findings: list[Finding], scanner: str) -> None:
    expected = 1 if any(item.status == "FAIL" for item in findings) else 0
    require(record["returncode"] == expected,
            f"{scanner}: exit status disagrees with the parsed findings (expected {expected}, got {record['returncode']})")


def summarize_controls(controls: list[dict[str, Any]], cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for control in controls:
        relevant = [case for case in cases if case["control_id"] == control["id"]]
        counts = Counter(case["coverage_status"] for case in relevant)
        kinds = {case["kind"] for case in relevant}
        complete = kinds == {"secure", "unsafe"} and all(case["coverage_status"] == "exact_observation" for case in relevant)
        rows.append({**control, "cases_observed": len(relevant), "case_status_counts": dict(counts),
                     "exact_positive_observations": sum(c["kind"] == "secure" and c["coverage_status"] == "exact_observation" for c in relevant),
                     "exact_negative_observations": sum(c["kind"] == "unsafe" and c["coverage_status"] == "exact_observation" for c in relevant),
                     "fixture_parity_demonstrated": complete,
                     "coverage_status": "demonstrated_for_fixtures" if complete else
                     ("unexecuted" if not relevant else "gap_or_unproven")})
    return rows


def markdown_cell(value: Any) -> str:
    return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|").replace("\r", " ").replace("\n", " ").replace("`", "'")


def render_markdown(report: dict[str, Any]) -> str:
    lines = ["# Observed IaC scanner comparison", "", f"Assessment: **{report['assessment_status']}**",
             f"Source revision: `{report['source_revision']}`", f"Replacement ready: **{str(report['replacement_ready']).lower()}**", "",
             "This comparison is not migration approval. It uses synthetic static fixtures; it does not deploy infrastructure, remove Checkov, or suppress the open dependency finding.", "",
             "Resource-less aggregate PASS records do not prove that a particular resource passed. An exact negative finding remains useful evidence even when positive attribution is unproven.", "",
             "## Control summary", "", "| Checkov control | Candidate Trivy ID | Exact positive cases | Exact negative cases | Result |",
             "|---|---|---:|---:|---|"]
    for row in report["controls"]:
        lines.append("| " + " | ".join(map(markdown_cell, [row["id"], ", ".join(row["trivy_ids"]) or "none",
                     row["exact_positive_observations"], row["exact_negative_observations"], row["coverage_status"]])) + " |")
    lines += ["", "## Individual cases", "", "| Case | Expected | Checkov exact | Trivy exact | Trivy aggregate | Coverage |",
              "|---|---|---|---|---|---|"]
    for case in report["cases"]:
        lines.append("| " + " | ".join(map(markdown_cell, [case["case_id"], case["expected_status"], case["checkov"]["status"],
                     ", ".join(item["status"] for item in case["trivy_exact"]) or "absent",
                     ", ".join(item["status"] for item in case["trivy_aggregate"]) or "absent", case["coverage_status"]])) + " |")
    lines += ["", "## Mapping limits", ""]
    for control in report["controls"]:
        lines.append(f"- **{control['id']}**: {markdown_cell(control['mapping_note'])}")
    lines += ["", "## Assessment errors", ""]
    lines += [f"- {markdown_cell(error)}" for error in report["errors"]] or ["None."]
    lines += ["", "## Evidence", "", "`report.json` records input hashes, executable hashes, versions, exact commands, raw-report hashes, and per-case observations. `raw/` retains scanner output and diagnostics.", "",
              "The revision label is supplied by the caller; input hashes identify the exact material evaluated. A local-uncommitted run is not evidence from a published commit. Fixture parity is limited to these cases and is not proof of general scanner equivalence.", ""]
    return "\n".join(lines)


def assess(manifest_path: Path, checkov_path: str, trivy_path: str, output_path: Path,
           revision: str, timeout: float = 120, require_parity: bool = False,
           config_path: Path | None = None) -> tuple[dict[str, Any], int]:
    require(revision == "local-uncommitted" or re.fullmatch(r"[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?", revision) is not None,
            "Revision must be an exact Git object ID or local-uncommitted")
    require(0 < timeout <= 600, "Timeout must be between 0 and 600 seconds")
    config_path = config_path or REPO_ROOT / ".checkov.yml"
    manifest, snapshots, inputs = load_manifest(manifest_path, config_path)
    output = validate_output(output_path, manifest_path.parent)
    output.mkdir(parents=True, mode=0o700)
    (output / "raw").mkdir(mode=0o700)
    report: dict[str, Any] = {
        "schema_version": 1, "evidence_kind": "observed-scanner-run-on-synthetic-static-fixtures",
        "generated_at": datetime.now(timezone.utc).isoformat(), "source_revision": revision,
        "revision_binding": "uncommitted inputs" if revision == "local-uncommitted" else "caller-supplied Git revision; exact inputs independently hashed",
        "assessment_status": "invalid", "replacement_ready": False, "migration_approved": False,
        "required_case_count": len(manifest["cases"]), "inputs": inputs, "harness_sha256": file_digest(Path(__file__)),
        "scanners": {}, "runs": [], "cases": [], "controls": [], "errors": [],
        "trivy_checks_mode": "embedded checks from the pinned executable; fresh isolated cache; updates and deprecated checks disabled",
    }
    try:
        tools = {"checkov": executable(checkov_path, manifest_path.parent), "trivy": executable(trivy_path, manifest_path.parent)}
        with tempfile.TemporaryDirectory(prefix="scf-scanner-comparison-") as temporary:
            work = Path(temporary)
            scratch = work / "temporary"
            scratch.mkdir()
            environment = clean_environment(scratch)
            for name, tool in tools.items():
                record = run_process([str(tool), "--version"], work, environment, output, f"{name}-version", timeout)
                report["runs"].append(record)
                stdout = process_bytes(record, output, "stdout").decode("utf-8").strip()
                require(record["returncode"] == 0, f"{name}: version command failed")
                expected = manifest["scanners"][name]["version"]
                observed = stdout if name == "checkov" else (re.search(r"(?m)^Version:\s*(\S+)\s*$", stdout).group(1)
                                                            if re.search(r"(?m)^Version:\s*(\S+)\s*$", stdout) else None)
                require(observed == expected, f"{name}: version pin mismatch: expected {expected}, got {observed}")
                inspect_diagnostics(process_bytes(record, output, "stderr"), name)
                report["scanners"][name] = {"version": observed, "executable": str(tool), "executable_sha256": file_digest(tool)}
            checkov_config = work / "checkov.yml"
            checkov_config.write_text("framework:\n  - terraform\ndownload-external-modules: false\nskip-download: true\n", encoding="utf-8")
            report["generated_checkov_config_sha256"] = file_digest(checkov_config)
            empty_modules = work / "empty-trivy-modules"
            empty_modules.mkdir()
            controls = {control["id"]: control for control in manifest["controls"]}
            for case in manifest["cases"]:
                staged = work / case["id"]
                staged.mkdir()
                for filename, data in snapshots[case["id"]].items():
                    target = staged / filename
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data)
                commands = {
                    "checkov": [str(tools["checkov"]), "--config-file", str(checkov_config), "--directory", str(staged),
                                "--framework", "terraform", "--check", ",".join(sorted(BASELINE_IDS)), "--output", "json",
                                "--skip-download", "--download-external-modules", "false"],
                    "trivy": [str(tools["trivy"]), "--config", "", "--cache-dir", str(work / f"cache-{case['id']}"),
                              "config", "--format", "json", "--include-non-failures", "--exit-code", "1", "--skip-check-update",
                              "--disable-telemetry", "--skip-version-check", "--ignorefile", "", "--module-dir", str(empty_modules),
                              "--misconfig-scanners", "terraform", str(staged)],
                }
                parsed: dict[str, list[Finding]] = {}
                for name in ("checkov", "trivy"):
                    record = run_process(commands[name], staged, environment, output, f"{case['id']}-{name}", timeout)
                    record.update({"case_id": case["id"], "scanner": name})
                    report["runs"].append(record)
                    raw = process_bytes(record, output, "stdout")
                    inspect_diagnostics(process_bytes(record, output, "stderr"), name)
                    parser = parse_checkov if name == "checkov" else parse_trivy
                    parsed[name] = parser(raw, set(snapshots[case["id"]]), manifest["scanners"][name]["version"])
                    validate_returncode(record, parsed[name], name)
                report["cases"].append(compare_case(case, controls[case["control_id"]], parsed["checkov"], parsed["trivy"]))
                require(fixture_files(staged) == snapshots[case["id"]], "A scanner modified staged fixture inputs")
            for item in inputs:
                require(file_digest(Path(item["path"])) == item["sha256"], "Original inputs changed during assessment; rerun from stable inputs")
        report["assessment_status"] = "complete"
    except (AssessmentError, OSError, UnicodeError) as exc:
        report["errors"].append(str(exc))
    report["controls"] = summarize_controls(manifest["controls"], report["cases"])
    report["replacement_ready"] = report["assessment_status"] == "complete" and all(row["fixture_parity_demonstrated"] for row in report["controls"])
    code = 2 if report["assessment_status"] != "complete" else (1 if require_parity and not report["replacement_ready"] else 0)
    report["exit_code"] = code
    report["require_parity"] = require_parity
    (output / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (output / "report.md").write_text(render_markdown(report), encoding="utf-8")
    return report, code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--checkov", required=True, help="Absolute path to the pinned Checkov executable")
    parser.add_argument("--trivy", required=True, help="Absolute path to the pinned Trivy executable")
    parser.add_argument("--output", type=Path, required=True, help="A new output directory outside the fixture tree")
    parser.add_argument("--revision", required=True, help="Exact Git object ID, or local-uncommitted")
    parser.add_argument("--timeout", type=float, default=120, help="Per-command timeout in seconds (maximum 600)")
    parser.add_argument("--require-parity", action="store_true", help="Exit 1 when a valid assessment has coverage gaps")
    args = parser.parse_args(argv)
    try:
        report, code = assess(args.manifest, args.checkov, args.trivy, args.output,
                              args.revision, args.timeout, args.require_parity)
    except (AssessmentError, OSError, UnicodeError) as exc:
        print(f"Invalid scanner assessment: {exc}", file=sys.stderr)
        return 2
    print(f"Assessment {report['assessment_status']}; replacement_ready={str(report['replacement_ready']).lower()}; "
          f"cases={len(report['cases'])}/{report['required_case_count']}; report={args.output / 'report.json'}")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
