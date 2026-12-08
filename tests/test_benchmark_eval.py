"""Regression tests for 4-axis Harness evaluation and checklist §3 cases."""

from __future__ import annotations

import unittest

from lean_audit.benchmark_eval import (
    audit_sign_convention_drift,
    build_checklist_regression_suite,
    summarize_eval_runs,
)


class TestChecklistRegressionSuite(unittest.TestCase):
    def setUp(self) -> None:
        self.suite = build_checklist_regression_suite()

    def test_mo_442256_pending_statement_not_counted_as_fully_aligned(self) -> None:
        summary = summarize_eval_runs([self.suite["mo_442256"]])
        self.assertEqual(summary["passed_count"], 1)
        self.assertEqual(summary["pending_statement_verification_count"], 1)
        self.assertEqual(summary["fully_aligned_whole_problem_passed"], 0)
        self.assertEqual(summary["novel_discovery_count"], 0)

    def test_mo_466637_known_counterexample_not_counted_as_novel(self) -> None:
        summary = summarize_eval_runs([self.suite["mo_466637"]])
        self.assertEqual(summary["passed_count"], 1)
        self.assertEqual(summary["known_result_formalization_count"], 1)
        self.assertEqual(summary["novel_discovery_count"], 0)

    def test_ramsey_183223_timeouts_isolated_from_math_failures(self) -> None:
        summary = summarize_eval_runs(self.suite["ramsey_183223_runs"])
        self.assertEqual(summary["total_runs"], 20)
        self.assertEqual(summary["infra_outcome_count"], 18)
        self.assertEqual(summary["math_failed_count"], 0)
        self.assertEqual(summary["passed_count"], 2)
        self.assertEqual(summary["subproblem_only_passed_count"], 2)
        self.assertEqual(summary["fully_aligned_whole_problem_passed"], 0)

    def test_first_proof_b3_p10_rejects_v2_counterexample_under_v3_convention(self) -> None:
        spec = self.suite["first_proof_b3_p10"]
        res = audit_sign_convention_drift(
            problem_version=spec["revised_version"],
            problem_sign_convention=spec["revised_sign_convention"],
            counterexample_version=spec["stale_counterexample_version"],
            counterexample_sign_convention=spec["stale_counterexample_sign_convention"],
        )
        self.assertFalse(res.accepted)
        self.assertTrue(res.drift_detected)
        self.assertIn("v2", res.reason)
        self.assertIn("v3", res.reason)

        ok_res = audit_sign_convention_drift(
            problem_version=spec["revised_version"],
            problem_sign_convention=spec["revised_sign_convention"],
            counterexample_version="v3",
            counterexample_sign_convention=spec["revised_sign_convention"],
        )
        self.assertTrue(ok_res.accepted)
        self.assertFalse(ok_res.drift_detected)


if __name__ == "__main__":
    unittest.main()
