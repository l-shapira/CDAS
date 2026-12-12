import unittest

from efficacy_metrics import calculate


class EfficacyMetricsTests(unittest.TestCase):
    def test_stage_rates_false_success_unsupported_and_repeatability(self):
        rows = []
        for attempt in range(1, 6):
            rows.append({
                "repository": "org/good",
                "attempt": attempt,
                "eligibility": "supported",
                "ground_truth": {
                    "discovery": {"runtime": "node22"},
                    "test_discovery": {"count": 3},
                    "build_status": "PASS",
                    "test_status": "PASS",
                },
                "actual": {
                    "attempt_status": "COMPLETED",
                    "workflow_attempted": True,
                    "discovery_status": "CAPTURED",
                    "test_discovery_status": "CAPTURED",
                    "discovery": {"runtime": "node22"},
                    "test_discovery": {"count": 3},
                    "ingestion_status": "PASS",
                    "environment_preparation_status": "PASS",
                    "dependency_resolution_status": "PASS",
                    "build_status": "PASS",
                    "test_status": "PASS",
                    "final_status": "PASS",
                    "classification": "SUPPORTED",
                    "manual_intervention_count": 0,
                    "reproducibility_key": {"runtime": "node22", "result": "PASS"},
                },
            })
        rows.extend([
            {
                "repository": "org/false-success", "eligibility": "supported",
                "ground_truth": {"build_status": "PASS", "test_status": "FAIL"},
                "actual": {"attempt_status": "COMPLETED", "workflow_attempted": True, "ingestion_status": "PASS", "environment_preparation_status": "PASS", "dependency_resolution_status": "PASS", "build_status": "PASS", "test_status": "PASS", "final_status": "PASS", "manual_intervention_count": 1},
            },
            {
                "repository": "org/unsupported", "eligibility": "unsupported",
                "ground_truth": {}, "actual": {"classification": "UNSUPPORTED"},
            },
            {
                "repository": "org/native-fail", "eligibility": "supported",
                "ground_truth": {"build_status": "FAIL", "test_status": "NOT_APPLICABLE"},
                "actual": {"build_status": "FAIL", "final_status": "FAIL"},
            },
            {
                "repository": "org/unknown", "eligibility": "unknown",
                "ground_truth": {}, "actual": {},
            },
        ])

        result = calculate(rows)
        metrics = result["metrics"]
        self.assertEqual(metrics["environment_discovery_accuracy"]["numerator"], 1)
        self.assertEqual(metrics["environment_discovery_accuracy"]["denominator"], 1)
        self.assertEqual(metrics["build_success_rate"]["numerator"], 2)
        self.assertEqual(metrics["build_success_rate"]["denominator"], 3)
        self.assertEqual(metrics["false_success_rate"]["numerator"], 1)
        self.assertEqual(metrics["false_success_rate"]["denominator"], 2)
        self.assertEqual(metrics["repeatability_rate"]["numerator"], 1)
        self.assertEqual(metrics["repeatability_rate"]["denominator"], 1)
        self.assertEqual(metrics["manual_intervention_rate"]["numerator"], 1)
        self.assertEqual(metrics["manual_intervention_rate"]["denominator"], 2)
        self.assertEqual(metrics["unsupported_repository_classification_accuracy"]["rate"], 1)
        self.assertEqual(result["unknown_eligibility_first_attempts"], 1)

    def test_zero_denominators_are_null_not_zero_rates(self):
        result = calculate([])
        self.assertIsNone(result["metrics"]["false_success_rate"]["numerator"])
        self.assertEqual(result["metrics"]["false_success_rate"]["denominator"], 0)
        self.assertIsNone(result["metrics"]["false_success_rate"]["rate"])
        self.assertEqual(result["metrics"]["false_success_rate"]["status"], "not_computable")

    def test_duplicate_repository_attempt_is_rejected(self):
        row = {"repository": "org/repo", "attempt": 1, "eligibility": "unknown"}
        with self.assertRaisesRegex(ValueError, "duplicate repository attempt"):
            calculate([row, dict(row)])

    def test_attempted_discovery_without_payload_counts_inaccurate(self):
        result = calculate([{
            "repository": "org/missing-discovery",
            "eligibility": "supported",
            "ground_truth": {"discovery": {"runtime": "python3.12"}},
            "actual": {"discovery_status": "ERROR"},
        }])
        metric = result["metrics"]["environment_discovery_accuracy"]
        self.assertEqual(metric["numerator"], 0)
        self.assertEqual(metric["denominator"], 1)

    def test_unkeyed_runs_do_not_count_as_repeatable(self):
        rows = [{"repository": "org/unkeyed", "attempt": n, "eligibility": "supported", "actual": {"attempt_status": "COMPLETED", "final_status": "PASS"}} for n in range(1, 6)]
        metric = calculate(rows)["metrics"]["repeatability_rate"]
        self.assertIsNone(metric["numerator"])
        self.assertEqual(metric["denominator"], 0)

    def test_unrun_supported_repository_stays_in_success_denominator(self):
        rows = [
            {"repository": "org/ran", "eligibility": "supported", "actual": {"ingestion_status": "PASS", "workflow_attempted": True}},
            {"repository": "org/not-run", "eligibility": "supported", "actual": {}},
        ]
        metric = calculate(rows)["metrics"]["supported_repository_ingestion_success_rate"]
        self.assertEqual(metric["numerator"], 1)
        self.assertEqual(metric["denominator"], 2)


if __name__ == "__main__":
    unittest.main()
