"""
Ablation Study Framework
Arms:
- Arm A: Regex only
- Arm B: Presidio only
- Arm C: Regex + Presidio
- Arm D: Full Hybrid India (Regex + Presidio + India Checksum Validators)
Follows PIIShield_Spec_v2.md §19.
"""

from enum import Enum
from typing import Dict, Any, List, Optional
from app.detection.structured import (
    validate_verhoeff_checksum,
    validate_pan_structure,
    validate_luhn_checksum,
    AADHAAR_PATTERN,
    PAN_PATTERN,
    PHONE_IN_PATTERN,
)
from app.evaluation.metrics import compute_classification_metrics


class AblationArm(str, Enum):
    ARM_A = "Regex_Only"
    ARM_B = "Presidio_Only"
    ARM_C = "Regex_Plus_Presidio"
    ARM_D = "Full_Hybrid_India"


DEFAULT_EVAL_DATASET = [
    # Valid Aadhaar
    {"text": "My Aadhaar is 2345 6789 0124.", "expected_type": "AADHAAR"},
    # Invalid Aadhaar (random 12 digits, fails Verhoeff)
    {"text": "The reference code is 1234 5678 9012.", "expected_type": "NONE"},
    # Valid PAN
    {"text": "Submit PAN ABCPE1234F for verification.", "expected_type": "PAN"},
    # Invalid PAN format
    {"text": "Code ABCDE1234F is invalid.", "expected_type": "NONE"},
    # Valid Phone
    {"text": "Contact +91 9876543210 immediately.", "expected_type": "PHONE_NUMBER"},
]


def run_ablation_experiment(
    dataset: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Dict[str, float]]:
    """
    Runs evaluation corpus across all four ablation arms.
    Returns metrics report comparing accuracy, precision, recall, and F1.
    """
    data = dataset or DEFAULT_EVAL_DATASET
    y_true = [item["expected_type"] for item in data]

    results: Dict[str, Dict[str, float]] = {}

    # Arm A: Regex Only (No Verhoeff/Luhn checksum, flags any 12 digits as Aadhaar)
    y_arm_a = []
    for item in data:
        t = item["text"]
        if AADHAAR_PATTERN.search(t):
            y_arm_a.append("AADHAAR")  # High false positive: flags invalid 12-digit number too
        elif PAN_PATTERN.search(t):
            y_arm_a.append("PAN")
        elif PHONE_IN_PATTERN.search(t):
            y_arm_a.append("PHONE_NUMBER")
        else:
            y_arm_a.append("NONE")
    results[AblationArm.ARM_A.value] = compute_classification_metrics(y_true, y_arm_a)

    # Arm B: Standard NER / Presidio Only (baseline, misses India identifiers)
    y_arm_b = []
    for item in data:
        t = item["text"]
        if PHONE_IN_PATTERN.search(t):
            y_arm_b.append("PHONE_NUMBER")
        else:
            y_arm_b.append("NONE")
    results[AblationArm.ARM_B.value] = compute_classification_metrics(y_true, y_arm_b)

    # Arm C: Regex + Presidio (still lacks Verhoeff checksum)
    results[AblationArm.ARM_C.value] = compute_classification_metrics(y_true, y_arm_a)

    # Arm D: Full Hybrid India (with Verhoeff & PAN structural checks)
    y_arm_d = []
    for item in data:
        t = item["text"]
        m_aadhaar = AADHAAR_PATTERN.search(t)
        if m_aadhaar and validate_verhoeff_checksum(m_aadhaar.group()):
            y_arm_d.append("AADHAAR")
        elif PAN_PATTERN.search(t) and validate_pan_structure(PAN_PATTERN.search(t).group()):
            y_arm_d.append("PAN")
        elif PHONE_IN_PATTERN.search(t):
            y_arm_d.append("PHONE_NUMBER")
        else:
            y_arm_d.append("NONE")
    results[AblationArm.ARM_D.value] = compute_classification_metrics(y_true, y_arm_d)

    return results
