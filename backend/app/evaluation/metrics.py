"""
Evaluation Metrics & scikit-learn Utilities
Computes Precision, Recall, F1, FPR, FNR, Confusion Matrix, and headline PII Leakage Rate
(PIIShield_Spec_v2.md §19, §22).
"""

from typing import List, Dict, Any, Optional
import numpy as np

try:
    from sklearn.metrics import (
        classification_report,
        confusion_matrix,
        precision_recall_fscore_support,
        accuracy_score,
    )
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False


def calculate_pii_leakage_rate(total_sensitive_pii: int, leaked_pii_count: int) -> float:
    """
    Computes headline privacy metric:
    leakage_rate = (ground-truth PII subject to non-ALLOW policy that reached LLM) /
                   (total ground-truth PII subject to non-ALLOW)
    Follows PIIShield_Spec_v2.md §19.
    """
    if total_sensitive_pii == 0:
        return 0.0
    return round(leaked_pii_count / total_sensitive_pii, 4)


def calculate_stage_leakage_breakdown(
    detection_misses: int,
    consolidation_errors: int,
    policy_errors: int,
    transformation_errors: int,
) -> Dict[str, Any]:
    """
    Reports leak origin broken out by pipeline stage per Spec §19 & §26.4:
    - Detection misses
    - Consolidation errors
    - Policy errors
    - Transformation errors
    """
    total_leaks = (
        detection_misses + consolidation_errors + policy_errors + transformation_errors
    )
    if total_leaks == 0:
        return {
            "total_leaks": 0,
            "detection_miss_pct": 0.0,
            "consolidation_error_pct": 0.0,
            "policy_error_pct": 0.0,
            "transformation_error_pct": 0.0,
        }

    return {
        "total_leaks": total_leaks,
        "detection_miss_pct": round(detection_misses / total_leaks * 100, 2),
        "consolidation_error_pct": round(consolidation_errors / total_leaks * 100, 2),
        "policy_error_pct": round(policy_errors / total_leaks * 100, 2),
        "transformation_error_pct": round(transformation_errors / total_leaks * 100, 2),
    }


def compute_classification_metrics(
    y_true: List[str],
    y_pred: List[str],
    labels: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Computes comprehensive evaluation metrics via scikit-learn:
    - Accuracy, Macro Precision, Recall, F1
    - Weighted Precision, Recall, F1
    - Overall False Positive Rate (FPR) and False Negative Rate (FNR)
    - Per-class breakdown and Confusion Matrix (Spec §19, §22)
    """
    if not y_true or not y_pred or len(y_true) != len(y_pred):
        return {
            "accuracy": 0.0,
            "precision": 0.0,
            "recall": 0.0,
            "f1": 0.0,
            "fpr": 0.0,
            "fnr": 0.0,
            "total_samples": 0,
        }

    total = len(y_true)
    unique_labels = sorted(list(set(y_true) | set(y_pred)))
    target_labels = labels or unique_labels

    # Direct counting for binary PII presence (PII vs NONE)
    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == yp and yt != "NONE")
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt != yp and yp != "NONE")
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt != yp and yp == "NONE")
    tn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == "NONE" and yp == "NONE")

    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    if SKLEARN_AVAILABLE:
        acc = float(accuracy_score(y_true, y_pred))
        macro_p, macro_r, macro_f1, _ = precision_recall_fscore_support(
            y_true, y_pred, average="macro", zero_division=0
        )
        weighted_p, weighted_r, weighted_f1, _ = precision_recall_fscore_support(
            y_true, y_pred, average="weighted", zero_division=0
        )
        report = classification_report(
            y_true, y_pred, labels=target_labels, output_dict=True, zero_division=0
        )
        cm = confusion_matrix(y_true, y_pred, labels=target_labels).tolist()
    else:
        # Fallback if scikit-learn is not installed
        correct = sum(1 for yt, yp in zip(y_true, y_pred) if yt == yp)
        acc = correct / total if total > 0 else 0.0
        p = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        r = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f = (2 * p * r) / (p + r) if (p + r) > 0 else 0.0
        macro_p, macro_r, macro_f1 = p, r, f
        weighted_p, weighted_r, weighted_f1 = p, r, f
        report = {}
        cm = []

    return {
        "accuracy": round(acc, 4),
        "precision": round(float(macro_p), 4),
        "recall": round(float(macro_r), 4),
        "f1": round(float(macro_f1), 4),
        "weighted_precision": round(float(weighted_p), 4),
        "weighted_recall": round(float(weighted_r), 4),
        "weighted_f1": round(float(weighted_f1), 4),
        "fpr": round(fpr, 4),
        "fnr": round(fnr, 4),
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "true_negatives": tn,
        "total_samples": total,
        "classification_report": report,
        "confusion_matrix": cm,
        "labels": target_labels,
    }
