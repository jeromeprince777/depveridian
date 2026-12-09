"""Tests for the deterministic offline benchmark evaluation suite."""

from __future__ import annotations

from depveridian.benchmark import run_deterministic_benchmark


async def test_deterministic_benchmark_suite_metrics() -> None:
    report = await run_deterministic_benchmark()
    assert report.total_cases == 6
    assert report.classification_accuracy == 1.0
    assert report.false_positive_rate == 0.0
    assert report.false_negative_rate == 0.0
    assert report.vulnerability_match_correct is True
    assert report.policy_decision_correct is True
    assert report.license_checks_passed is True
    assert report.network_requests_warm < report.network_requests_cold
    assert report.peak_memory_kib > 0
