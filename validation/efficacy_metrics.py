"""Deterministic efficacy metrics for normalized CDAS corpus records.

Input records are evidence declarations, not inferred from free-form report text.
Unknown, unsupported, and incomplete states remain distinct. A missing actual
stage outcome is a non-pass for success-rate metrics when the repository is in
the denominator, so failures are not silently dropped.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any


INPUT_SCHEMA = "cdas.validation.metrics-input.v1"
OUTPUT_SCHEMA = "cdas.validation.efficacy-metrics.v1"
SUPPORTED = "supported"
UNSUPPORTED = "unsupported"
PASS = "PASS"
FAIL = "FAIL"


def _metric(numerator: int | None, denominator: int | None, method: str) -> dict[str, Any]:
    if denominator == 0:
        numerator = None
    rate = numerator / denominator if numerator is not None and denominator else None
    return {
        "numerator": numerator,
        "denominator": denominator,
        "rate": rate,
        "status": "computed" if rate is not None else "not_computable",
        "methodology": method,
    }


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def calculate(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Calculate requested rates from normalized per-repository run evidence."""
    ids: set[tuple[str, int]] = set()
    for row in records:
        repo = row.get("repository")
        attempt = row.get("attempt", 1)
        if not isinstance(repo, str) or not repo or type(attempt) is not int or attempt < 1:
            raise ValueError("every record requires repository and positive integer attempt")
        key = (repo, attempt)
        if key in ids:
            raise ValueError(f"duplicate repository attempt: {repo}#{attempt}")
        ids.add(key)
        if row.get("eligibility") not in (SUPPORTED, UNSUPPORTED, "unknown"):
            raise ValueError(f"invalid eligibility for {repo}#{attempt}")
        if not isinstance(row.get("ground_truth", {}), dict) or not isinstance(row.get("actual", {}), dict):
            raise ValueError(f"ground_truth and actual must be objects for {repo}#{attempt}")

    first = [row for row in records if row.get("attempt", 1) == 1]
    supported = [row for row in first if row.get("eligibility") == SUPPORTED]
    unsupported = [row for row in first if row.get("eligibility") == UNSUPPORTED]
    workflow_attempts = [r for r in supported if r.get("actual", {}).get("workflow_attempted") is True]

    def accuracy(field: str, status_field: str, label: str) -> dict[str, Any]:
        eligible = [
            r for r in supported
            if r.get("ground_truth", {}).get(field) is not None
            and (r.get("actual", {}).get(status_field) not in (None, "NOT_RUN") or r.get("actual", {}).get(field) is not None)
        ]
        correct = sum(
            r.get("actual", {}).get(field) is not None
            and _canonical(r["ground_truth"][field]) == _canonical(r["actual"][field])
            for r in eligible
        )
        return _metric(correct, len(eligible), f"Exact canonical JSON equality for ground_truth.{field} and actual.{field}; attempted discoveries with missing actual payload count as incorrect; {label}.")

    def stage_success(stage: str) -> dict[str, Any]:
        passed = sum(r.get("actual", {}).get(stage) == PASS for r in supported)
        return _metric(passed, len(supported), f"First attempt; PASS count over all {len(supported)} supported corpus repositories. Missing, blocked, incomplete, failed, or unrun stage outcomes count as non-pass.")

    build_population = [r for r in supported if r.get("ground_truth", {}).get("build_status") in (PASS, FAIL)]
    test_population = [r for r in supported if r.get("ground_truth", {}).get("test_status") in (PASS, FAIL)]
    build_reference = [r for r in build_population if r.get("ground_truth", {}).get("build_status") == PASS]
    test_reference = [r for r in test_population if r.get("ground_truth", {}).get("test_status") == PASS]
    dependency_rows = supported
    failure_rows = [r for r in supported if r.get("actual", {}).get("failure_classification") in ("BUILD_FAILURE", "TEST_FAILURE", "INFRASTRUCTURE_FAILURE", "UNSUPPORTED")]
    correctly_classified = sum(r.get("actual", {}).get("failure_classification") == r.get("ground_truth", {}).get("failure_classification") for r in failure_rows if r.get("ground_truth", {}).get("failure_classification"))

    false_success_population = [r for r in supported if r.get("actual", {}).get("final_status") == PASS and r.get("ground_truth", {}).get("build_status") in (PASS, FAIL) and r.get("ground_truth", {}).get("test_status") in (PASS, FAIL)]
    false_successes = sum(r["ground_truth"]["build_status"] == FAIL or r["ground_truth"]["test_status"] == FAIL for r in false_success_population)
    false_failure_population = [r for r in supported if r.get("actual", {}).get("final_status") == FAIL and r.get("ground_truth", {}).get("build_status") in (PASS, FAIL) and r.get("ground_truth", {}).get("test_status") in (PASS, FAIL)]
    false_failures = sum(r["ground_truth"]["build_status"] == PASS and r["ground_truth"]["test_status"] == PASS for r in false_failure_population)

    repeat_groups: dict[str, list[dict[str, Any]]] = {}
    for row in records:
        if (row.get("eligibility") == SUPPORTED
                and row.get("actual", {}).get("attempt_status") == "COMPLETED"
                and row.get("actual", {}).get("reproducibility_key") is not None):
            repeat_groups.setdefault(row["repository"], []).append(row)
    qualifying = [group for group in repeat_groups.values() if len(group) >= 5]
    repeatable = sum(len({_canonical(row.get("actual", {}).get("reproducibility_key")) for row in group}) == 1 for group in qualifying)

    metrics = {
        "environment_discovery_accuracy": accuracy("discovery", "discovery_status", "only attempted discoveries with independently declared ground truth are included"),
        "supported_repository_ingestion_success_rate": stage_success("ingestion_status"),
        "environment_preparation_success_rate": stage_success("environment_preparation_status"),
        "dependency_resolution_success_rate": _metric(sum(r.get("actual", {}).get("dependency_resolution_status") == PASS for r in dependency_rows), len(dependency_rows), "First attempt over all supported corpus repositories; missing or non-pass states count as non-pass."),
        "build_success_rate": _metric(sum(r.get("actual", {}).get("build_status") == PASS for r in build_population), len(build_population), "First-attempt CDAS build PASS over all supported repositories with an independently established native build outcome (PASS or FAIL); native build failures remain in the denominator and are attributed separately."),
        "test_discovery_accuracy": accuracy("test_discovery", "test_discovery_status", "exact canonical comparison of independently established native test discovery and CDAS test discovery"),
        "test_execution_success_rate": _metric(sum(r.get("actual", {}).get("test_status") == PASS for r in test_population), len(test_population), "First-attempt CDAS test PASS over all supported repositories with independently established native test outcomes (PASS or FAIL); native test failures remain in the denominator and are attributed separately."),
        "end_to_end_execution_success_rate": stage_success("final_status"),
        "correct_failure_classification_rate": _metric(correctly_classified, sum(bool(r.get("ground_truth", {}).get("failure_classification")) for r in failure_rows), "Matching CDAS and independently established failure class over supported CDAS failure reports with known native failure class."),
        "false_success_rate": _metric(false_successes, len(false_success_population), "CDAS final PASS with independently observed native build or test FAIL divided by CDAS final PASS results with both native outcomes known."),
        "false_failure_rate": _metric(false_failures, len(false_failure_population), "CDAS final FAIL while independently observed native build and tests both PASS divided by CDAS final FAIL results with both native outcomes known."),
        "repeatability_rate": _metric(repeatable, len(qualifying), "Repositories with at least five completed supported attempts, each with a non-null caller-supplied reproducibility_key, and identical keys across all attempts; incomplete or unkeyed attempts do not qualify."),
        "manual_intervention_rate": _metric(sum((r.get("actual", {}).get("manual_intervention_count") or 0) > 0 for r in workflow_attempts), len(workflow_attempts), "Supported first-attempt CDAS workflows with one or more recorded manual interventions over all supported workflows that were actually attempted; unattempted corpus entries are not presumed intervention-free."),
        "unsupported_repository_classification_accuracy": _metric(sum(r.get("actual", {}).get("classification") == "UNSUPPORTED" for r in unsupported), len(unsupported), "Correct UNSUPPORTED classifications over repositories independently established to be outside supported scope."),
    }
    supplemental = {
        "build_success_rate_when_native_build_passed": _metric(sum(r.get("actual", {}).get("build_status") == PASS for r in build_reference), len(build_reference), "Conditional first-attempt CDAS build PASS over repositories whose independent native build passed; attribution view supplemental to the aggregate build-success rate."),
        "test_execution_success_rate_when_native_tests_passed": _metric(sum(r.get("actual", {}).get("test_status") == PASS for r in test_reference), len(test_reference), "Conditional first-attempt CDAS test PASS over repositories whose independent native tests passed; attribution view supplemental to the aggregate test-success rate."),
    }
    return {
        "schema": OUTPUT_SCHEMA,
        "records": len(records),
        "first_attempt_repositories": len(first),
        "supported_first_attempts": len(supported),
        "unsupported_first_attempts": len(unsupported),
        "unknown_eligibility_first_attempts": sum(r.get("eligibility") == "unknown" for r in first),
        "completed_attempts": sum(r.get("actual", {}).get("attempt_status") == "COMPLETED" for r in records),
        "incomplete_attempts": sum(r.get("actual", {}).get("attempt_status") == "INCOMPLETE" for r in records),
        "metrics": metrics,
        "supplemental_metrics": supplemental,
        "limitations": [
            "This calculator does not validate the truth of supplied ground truth, source citations, or CDAS evidence; those must be independently audited.",
            "The first attempt is the corpus efficacy result; repeatability uses all completed attempts with at least five per repository.",
            "Unsupported and unknown eligibility records are excluded from supported-project rates and reported separately.",
        ],
    }


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: python validation/efficacy_metrics.py INPUT.json OUTPUT.json")
    source, destination = map(Path, sys.argv[1:])
    data = json.loads(source.read_text(encoding="utf-8-sig"))
    if data.get("schema") != INPUT_SCHEMA or not isinstance(data.get("records"), list):
        raise ValueError(f"input must use {INPUT_SCHEMA} with a records array")
    result = calculate(data["records"])
    destination.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {len(result['metrics'])} requested metrics and {len(result['supplemental_metrics'])} supplemental metrics from {result['records']} records")


if __name__ == "__main__":
    main()
