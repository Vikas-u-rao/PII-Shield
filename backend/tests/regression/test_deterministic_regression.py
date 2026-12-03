"""
Test Runner for PIIShield 12 Critical Mechanics Regression Suite (PIIShield_Spec_v2.md §13)
Ensures full regression suite passes under pytest.
"""

import pytest
from app.evaluation.regression import run_regression_suite, REGRESSION_CASES


def test_regression_suite_overall():
    """Executes the full suite and verifies all 12 test cases pass."""
    report = run_regression_suite()
    failed_cases = [r for r in report["results"] if not r["passed"]]
    assert report["success"] is True, f"Regression tests failed: {failed_cases}"
    assert report["passed_count"] == 12
    assert report["failed_count"] == 0


@pytest.mark.parametrize("case", REGRESSION_CASES, ids=lambda c: f"Case_{c.test_id}_{c.name}")
def test_individual_regression_case(case):
    """Executes each of the 12 regression test cases individually for fine-grained reporting."""
    case.func()
