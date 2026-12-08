"""Four-dimensional Harness evaluation, infrastructure-timeout separation, and regression fixtures.

Implements the audit and scoring discipline from the research-and-harness checklist:
  1. Statement alignment (including pending verification and sign-convention drift)
  2. Proof status (strictly separating infra timeouts / no-verdict from math failures)
  3. Prior-art status (separating known-result formalizations from novel discoveries)
  4. Time & cost tracking (scoped to an explicit public/runnable system version)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

StatementAlignment = Literal[
    "verified",
    "pending_verification",
    "convention_mismatch",
    "misaligned",
]
ProofOutcome = Literal[
    "passed",
    "math_failed",
    "infra_timeout",
    "infra_no_verdict",
]
PriorArtStatus = Literal[
    "none_found",
    "known_result_formalization",
    "concurrent_or_earlier_work",
]


@dataclass(frozen=True)
class HarnessEvalRecord:
    problem_id: str
    statement_alignment: StatementAlignment
    proof_outcome: ProofOutcome
    prior_art_status: PriorArtStatus
    time_seconds: float
    cost_usd: float
    system_version: str
    scope_note: str = ""
    citations: tuple[str, ...] = ()
    subproblem_only: bool = False


@dataclass(frozen=True)
class SignConventionAuditResult:
    accepted: bool
    drift_detected: bool
    reason: str
    target_version: str
    counterexample_version: str


def audit_sign_convention_drift(
    *,
    problem_version: str,
    problem_sign_convention: str,
    counterexample_version: str,
    counterexample_sign_convention: str,
) -> SignConventionAuditResult:
    """Reject counterexamples relying on a superseded sign convention (e.g., v2 -> v3 drift)."""
    norm_prob = problem_sign_convention.strip().lower()
    norm_ce = counterexample_sign_convention.strip().lower()
    drift = (problem_version != counterexample_version) or (norm_prob != norm_ce)
    if drift:
        return SignConventionAuditResult(
            accepted=False,
            drift_detected=True,
            reason=(
                f"Rejected counterexample from {counterexample_version} ({counterexample_sign_convention}): "
                f"sign-convention drift against revised {problem_version} ({problem_sign_convention})."
            ),
            target_version=problem_version,
            counterexample_version=counterexample_version,
        )
    return SignConventionAuditResult(
        accepted=True,
        drift_detected=False,
        reason=f"Sign conventions match ({problem_version}: {problem_sign_convention}).",
        target_version=problem_version,
        counterexample_version=counterexample_version,
    )


def summarize_eval_runs(records: list[HarnessEvalRecord]) -> dict[str, Any]:
    """Aggregate 4-axis Harness scores while isolating infra timeouts from math failures."""
    passed = [r for r in records if r.proof_outcome == "passed"]
    math_failed = [r for r in records if r.proof_outcome == "math_failed"]
    infra_outcomes = [r for r in records if r.proof_outcome in ("infra_timeout", "infra_no_verdict")]

    fully_aligned_passed = [
        r
        for r in passed
        if r.statement_alignment == "verified" and not r.subproblem_only
    ]
    novel_aligned_passed = [
        r for r in fully_aligned_passed if r.prior_art_status == "none_found"
    ]
    known_formalizations = [
        r for r in passed if r.prior_art_status == "known_result_formalization"
    ]
    pending_statement_passed = [
        r for r in passed if r.statement_alignment == "pending_verification"
    ]
    subproblem_passed = [r for r in passed if r.subproblem_only]

    return {
        "total_runs": len(records),
        "system_versions": sorted({r.system_version for r in records}),
        "passed_count": len(passed),
        "math_failed_count": len(math_failed),
        "infra_outcome_count": len(infra_outcomes),
        "fully_aligned_whole_problem_passed": len(fully_aligned_passed),
        "novel_discovery_count": len(novel_aligned_passed),
        "known_result_formalization_count": len(known_formalizations),
        "pending_statement_verification_count": len(pending_statement_passed),
        "subproblem_only_passed_count": len(subproblem_passed),
        "total_time_seconds": round(sum(r.time_seconds for r in records), 3),
        "total_cost_usd": round(sum(r.cost_usd for r in records), 4),
    }


def build_checklist_regression_suite() -> dict[str, Any]:
    """Canonical regression fixtures from docs/research-and-harness-checklist.zh-CN.md §3."""
    mo_442256 = HarnessEvalRecord(
        problem_id="mo-442256",
        statement_alignment="pending_verification",
        proof_outcome="passed",
        prior_art_status="none_found",
        time_seconds=420.0,
        cost_usd=0.0,
        system_version="litang-harness-regression-v1",
        scope_note="Lean-accepted formal proof of planar expansion and circle obstruction; do not claim broader high-dimensional resolution while platform statement verification is pending.",
        citations=("https://lefttosolve.com/c/mo-442256/h1neolzr7f", "https://lefttosolve.com/p/mo-442256"),
    )

    mo_466637 = HarnessEvalRecord(
        problem_id="mo-466637",
        statement_alignment="verified",
        proof_outcome="passed",
        prior_art_status="known_result_formalization",
        time_seconds=310.0,
        cost_usd=0.0,
        system_version="litang-harness-regression-v1",
        scope_note="Known counterexample formalized in Lean; cite Hollom & Randall Shaw (DOI 10.37236/14948), not a new discovery.",
        citations=("https://lefttosolve.com/c/mo-466637/h1neolzr7f", "https://doi.org/10.37236/14948"),
    )

    ramsey_runs = [
        HarnessEvalRecord(
            problem_id="ramsey-183223",
            statement_alignment="verified",
            proof_outcome="infra_timeout",
            prior_art_status="none_found",
            time_seconds=900.0,
            cost_usd=0.0,
            system_version="litang-harness-regression-v1",
            scope_note="Infrastructure timeout / no verdict; must not be counted as a mathematical failure.",
            citations=("https://github.com/lefttosolve2/open-math-agents/pull/183223#issuecomment-7483523390",),
            subproblem_only=True,
        )
        for _ in range(18)
    ] + [
        HarnessEvalRecord(
            problem_id=f"ramsey-183223-sub{k}",
            statement_alignment="verified",
            proof_outcome="passed",
            prior_art_status="none_found",
            time_seconds=360.0,
            cost_usd=0.0,
            system_version="litang-harness-regression-v1",
            scope_note="Subproblem passed and merged after infra timeouts; do not claim full problem resolution.",
            citations=("https://github.com/lefttosolve2/open-math-agents/pull/183223#issuecomment-7483523390",),
            subproblem_only=True,
        )
        for k in (1, 2)
    ]

    first_proof_b3_p10 = {
        "problem_id": "first-proof-b3-p10",
        "sources": [
            "https://hexagonmath.org/pdf/2610.00244v1#page=37",
            "https://arxiv.org/abs/2405.12009",
        ],
        "revised_version": "v3",
        "revised_sign_convention": "Giovenzana-Thompson v3 corrected sign convention",
        "stale_counterexample_version": "v2",
        "stale_counterexample_sign_convention": "Giovenzana-Thompson v2 superseded sign convention",
    }

    return {
        "mo_442256": mo_442256,
        "mo_466637": mo_466637,
        "ramsey_183223_runs": ramsey_runs,
        "first_proof_b3_p10": first_proof_b3_p10,
    }
