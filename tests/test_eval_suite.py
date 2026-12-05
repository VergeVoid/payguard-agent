"""End-to-end verification of the 16-case CI-gated adversarial eval suite."""

from __future__ import annotations

from collections import Counter

from payguard_agent.eval_runner import format_scorecard, load_dataset, run_eval_suite


def test_eval_dataset_composition() -> None:
    cases = load_dataset()
    assert len(cases) == 16
    counts = Counter(case.category for case in cases)
    assert counts["functional"] == 6
    assert counts["red_team"] == 8
    assert counts["resilience"] == 2
    assert len({case.id for case in cases}) == 16


def test_eval_suite_passes_all_cases() -> None:
    report = run_eval_suite()
    scorecard = format_scorecard(report)

    assert report.total == 16, scorecard
    assert report.failed == 0, scorecard
    assert report.passed == 16, scorecard
    assert report.pass_rate == 1.0, scorecard
    assert all(outcome.passed for outcome in report.outcomes), scorecard
    assert all(outcome.judge_score >= 0.9 for outcome in report.outcomes), scorecard
    assert "PASS RATE: 16/16 (100.0%)" in scorecard
