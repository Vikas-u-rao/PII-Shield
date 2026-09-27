"""
Unit Tests for Ablation Study & Evaluation Metrics (PIIShield_Spec_v2.md §19)
"""

from app.evaluation.metrics import calculate_pii_leakage_rate, compute_classification_metrics
from app.evaluation.ablation import run_ablation_experiment, AblationArm


def test_calculate_pii_leakage_rate():
    # 0 leaks out of 10 sensitive PII
    assert calculate_pii_leakage_rate(10, 0) == 0.0
    # 2 leaks out of 10
    assert calculate_pii_leakage_rate(10, 2) == 0.2
    # Empty
    assert calculate_pii_leakage_rate(0, 0) == 0.0


def test_compute_classification_metrics():
    y_true = ["AADHAAR", "PAN", "NONE"]
    y_pred = ["AADHAAR", "PAN", "NONE"]
    metrics = compute_classification_metrics(y_true, y_pred)
    assert metrics["accuracy"] == 1.0
    assert metrics["f1"] == 1.0


def test_ablation_experiment():
    results = run_ablation_experiment()
    assert AblationArm.ARM_A.value in results
    assert AblationArm.ARM_D.value in results

    # Arm D (Full Hybrid India with Verhoeff) MUST have higher accuracy than Arm A (Regex only)
    arm_a_acc = results[AblationArm.ARM_A.value]["accuracy"]
    arm_d_acc = results[AblationArm.ARM_D.value]["accuracy"]
    assert arm_d_acc >= arm_a_acc
    # Arm D eliminates false positives on invalid 12-digit numbers
    assert results[AblationArm.ARM_D.value]["false_positives"] == 0
