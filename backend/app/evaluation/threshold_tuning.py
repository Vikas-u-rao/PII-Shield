"""
Confidence Threshold Tuning
Uses precision-recall curves from scikit-learn to empirically calibrate detector
confidence thresholds (PIIShield_Spec_v2.md §22).

Computes optimal F1-maximizing threshold per entity type using the labeled
evaluation corpus.
"""

import json
import os
from typing import List, Dict, Any, Optional, Tuple
import numpy as np

try:
    from sklearn.metrics import precision_recall_curve
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False


def _load_corpus(filepath: Optional[str] = None) -> List[Dict[str, Any]]:
    """Load labeled evaluation corpus."""
    paths_to_try = [
        filepath,
        os.path.join(os.path.dirname(__file__), "..", "..", "..", "data", "synthetic", "evaluation_corpus.json"),
        os.path.join("data", "synthetic", "evaluation_corpus.json"),
    ]
    for p in paths_to_try:
        if p and os.path.exists(p):
            try:
                with open(p, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
    return []


def compute_threshold_curve(
    y_true_binary: List[int],
    y_scores: List[float],
) -> Dict[str, Any]:
    """
    Computes precision-recall curve and finds the threshold that maximizes F1.

    Args:
        y_true_binary: Binary labels (1 = entity present, 0 = not present)
        y_scores: Confidence scores from detector

    Returns:
        Dictionary with precision/recall arrays, optimal threshold, and max F1.
    """
    if not SKLEARN_AVAILABLE:
        return {
            "error": "scikit-learn not installed — threshold tuning unavailable",
            "optimal_threshold": 0.5,
            "max_f1": 0.0,
        }

    if not y_true_binary or not y_scores or len(y_true_binary) != len(y_scores):
        return {
            "optimal_threshold": 0.5,
            "max_f1": 0.0,
            "precision_values": [],
            "recall_values": [],
            "thresholds": [],
        }

    y_true_arr = np.array(y_true_binary)
    y_score_arr = np.array(y_scores)

    precision_arr, recall_arr, threshold_arr = precision_recall_curve(y_true_arr, y_score_arr)

    # Compute F1 at each threshold (precision_recall_curve returns n+1 precision/recall
    # but n thresholds, so truncate precision/recall to align)
    f1_scores = []
    for p, r in zip(precision_arr[:-1], recall_arr[:-1]):
        if p + r > 0:
            f1_scores.append(2 * p * r / (p + r))
        else:
            f1_scores.append(0.0)

    if f1_scores:
        best_idx = int(np.argmax(f1_scores))
        optimal_threshold = float(threshold_arr[best_idx])
        max_f1 = float(f1_scores[best_idx])
    else:
        optimal_threshold = 0.5
        max_f1 = 0.0

    return {
        "optimal_threshold": round(optimal_threshold, 4),
        "max_f1": round(max_f1, 4),
        "precision_values": [round(float(v), 4) for v in precision_arr.tolist()],
        "recall_values": [round(float(v), 4) for v in recall_arr.tolist()],
        "thresholds": [round(float(v), 4) for v in threshold_arr.tolist()],
        "total_samples": len(y_true_binary),
        "positive_samples": int(sum(y_true_binary)),
    }


def tune_confidence_thresholds(
    predictions: List[Dict[str, Any]],
    ground_truth: List[Dict[str, Any]],
) -> Dict[str, float]:
    """
    Generates PR curve and computes optimal F1-maximizing threshold per entity type.

    Args:
        predictions: List of dicts with keys: text, detected_type, confidence
        ground_truth: List of dicts with keys: text, expected_type

    Returns:
        Dictionary mapping entity_type -> optimal confidence threshold.
    """
    if not predictions or not ground_truth:
        return {}

    # Collect all entity types from ground truth
    entity_types = set()
    for gt in ground_truth:
        et = gt.get("expected_type", "NONE")
        if et != "NONE":
            entity_types.add(et)

    results: Dict[str, Any] = {}

    for entity_type in sorted(entity_types):
        # Build binary arrays for this entity type
        y_true_binary = []
        y_scores = []

        for pred, gt in zip(predictions, ground_truth):
            is_positive = 1 if gt.get("expected_type") == entity_type else 0
            y_true_binary.append(is_positive)

            if pred.get("detected_type") == entity_type:
                y_scores.append(float(pred.get("confidence", 0.0)))
            else:
                y_scores.append(0.0)

        curve_result = compute_threshold_curve(y_true_binary, y_scores)
        results[entity_type] = curve_result

    # Extract optimal thresholds summary
    optimal_thresholds = {
        et: data["optimal_threshold"]
        for et, data in results.items()
    }

    return {
        "optimal_thresholds": optimal_thresholds,
        "per_entity_curves": results,
    }


def run_threshold_tuning_from_corpus(
    corpus_path: Optional[str] = None,
) -> Dict[str, Any]:
    """
    End-to-end threshold tuning using the evaluation corpus.
    Runs structured detection on each sample and computes per-type PR curves.
    """
    from app.detection.structured import detect_structured_entities
    from app.consolidation.precedence import consolidate_entities

    corpus = _load_corpus(corpus_path)
    if not corpus:
        return {"error": "No evaluation corpus found", "optimal_thresholds": {}}

    predictions = []
    ground_truth = []

    for sample in corpus:
        text = sample.get("text", "")
        expected_type = sample.get("expected_type", "NONE")

        detected = detect_structured_entities(text)
        consolidated = consolidate_entities(detected)

        if consolidated:
            best = consolidated[0]
            predictions.append({
                "text": text,
                "detected_type": best.entity_type,
                "confidence": best.confidence,
            })
        else:
            predictions.append({
                "text": text,
                "detected_type": "NONE",
                "confidence": 0.0,
            })

        ground_truth.append({"text": text, "expected_type": expected_type})

    return tune_confidence_thresholds(predictions, ground_truth)


if __name__ == "__main__":
    results = run_threshold_tuning_from_corpus()
    if "error" in results:
        print(f"Error: {results['error']}")
    else:
        print("\n" + "=" * 60)
        print("PIIShield Confidence Threshold Tuning Results (§22)")
        print("=" * 60)
        for entity_type, threshold in results.get("optimal_thresholds", {}).items():
            curve = results.get("per_entity_curves", {}).get(entity_type, {})
            max_f1 = curve.get("max_f1", 0.0)
            print(f"  {entity_type:<20} threshold={threshold:.4f}  max_F1={max_f1:.4f}")
        print("=" * 60)
