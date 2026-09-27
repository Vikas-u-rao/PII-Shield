"""
Evaluation Metrics & scikit-learn Utilities
Computes Precision, Recall, F1, FPR, FNR, and the headline PII Leakage Rate (PIIShield_Spec_v2.md §19, §22).
"""

from typing import List, Dict, Any


def calculate_pii_leakage_rate(total_sensitive_pii: int, leaked_pii_count: int) -> float:
    """
    Computes headline privacy metric:
    leakage_rate = (ground-truth PII subject to non-ALLOW policy that reached LLM) / (total ground-truth PII subject to non-ALLOW)
    Follows PIIShield_Spec_v2.md §19.
    """
    if total_sensitive_pii == 0:
        return 0.0
    return round(leaked_pii_count / total_sensitive_pii, 4)


def compute_classification_metrics(y_true: List[str], y_pred: List[str]) -> Dict[str, Any]:
    """
    Computes Precision, Recall, F1-score, and Accuracy.
    Fallback calculation without requiring heavy external dependencies.
    """
    if not y_true or not y_pred or len(y_true) != len(y_pred):
        return {"precision": 0.0, "recall": 0.0, "f1": 0.0, "accuracy": 0.0}

    # Count true positives, false positives, false negatives
    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == yp and yt != "NONE")
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt != yp and yp != "NONE")
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt != yp and yp == "NONE")
    total = len(y_true)

    correct = sum(1 for yt, yp in zip(y_true, y_pred) if yt == yp)
    accuracy = correct / total if total > 0 else 0.0

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

    return {
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "total_samples": total,
    }
