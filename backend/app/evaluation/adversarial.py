"""
Adversarial & Obfuscation Evaluation
Evaluates robustness against the 30-50 bounded obfuscation test cases from PIIShield_Spec_v2.md §12 & §26.2.
Tests:
  - Spaced / hyphenated / punctuated digit variants
  - Name casing variations & transposed digits
  - Token-mangling variants (backticks, added whitespace, altered casing)
  - Unicode full-width digit forms (basic set)
"""

import re
import time
from typing import Dict, Any, List, Callable

from app.detection.structured import (
    detect_structured_entities,
    validate_verhoeff_checksum,
    validate_pan_structure,
)
from app.response.depseudonymizer import DePseudonymizer, TOKEN_PATTERN
from app.anonymization.session_store import EncryptedSessionStore
from app.anonymization.pseudonymizer import Pseudonymizer
from app.detection.models import RawDetectedEntity, DetectorTier
from app.policy.models import PolicyAction


# ---------------------------------------------------------------------------
# Adversarial Test Case Definitions (§12 & §26.2)
# ---------------------------------------------------------------------------
# Each case: (case_id, category, input_text, expected_entity_type_or_None, description)
ADVERSARIAL_CASES: List[Dict[str, Any]] = [
    # ── Category 1: Spaced / Hyphenated / Punctuated Digit Variants (Aadhaar) ──
    {"id": 1, "category": "digit_spacing", "text": "Aadhaar: 2345 6789 0124",
     "expected": "AADHAAR", "desc": "Standard spaced Aadhaar format"},
    {"id": 2, "category": "digit_spacing", "text": "Aadhaar: 234567890124",
     "expected": "AADHAAR", "desc": "Compact 12-digit Aadhaar no separators"},
    {"id": 3, "category": "digit_spacing", "text": "Aadhaar: 2345-6789-0124",
     "expected": "AADHAAR", "desc": "Hyphenated Aadhaar format"},
    {"id": 4, "category": "digit_spacing", "text": "Ref code is 1234 5678 9012",
     "expected": None, "desc": "Invalid Aadhaar (starts with 1, fails Verhoeff) — must NOT validate"},
    {"id": 5, "category": "digit_spacing", "text": "Invoice #9876 5432 1098 for order",
     "expected": None, "desc": "12-digit invoice number — must NOT flag as Aadhaar"},

    # ── Category 2: Phone Number Variants ──
    {"id": 6, "category": "digit_spacing", "text": "Call +91 9876543210 now",
     "expected": "PHONE_NUMBER", "desc": "Standard +91 phone"},
    {"id": 7, "category": "digit_spacing", "text": "Call +91-98765-43210 now",
     "expected": "PHONE_NUMBER", "desc": "Hyphenated +91 phone"},
    {"id": 8, "category": "digit_spacing", "text": "Call 09876543210 now",
     "expected": "PHONE_NUMBER", "desc": "0-prefixed phone"},
    {"id": 9, "category": "digit_spacing", "text": "Call 987-654-3210 now",
     "expected": None, "desc": "US-style hyphenated phone — known gap, regex expects Indian format"},
    {"id": 10, "category": "digit_spacing", "text": "Call 98765 43210",
     "expected": "PHONE_NUMBER", "desc": "Space-separated 5+5 phone"},

    # ── Category 3: PAN Casing Variations ──
    {"id": 11, "category": "casing", "text": "Submit PAN ABCPE1234F for KYC.",
     "expected": "PAN", "desc": "Standard uppercase PAN"},
    {"id": 12, "category": "casing", "text": "My PAN is abcpe1234f",
     "expected": None, "desc": "Lowercase PAN — regex requires uppercase, should not match"},
    {"id": 13, "category": "casing", "text": "PAN: XYZCH5678K verified.",
     "expected": "PAN", "desc": "PAN with Company status char C"},
    {"id": 14, "category": "casing", "text": "PAN ABCDE1234F is invalid.",
     "expected": None, "desc": "Invalid 4th char E — must fail structural validation"},

    # ── Category 4: Name Casing Variations ──
    {"id": 15, "category": "casing", "text": "Contact VIKRAM RAO immediately.",
     "expected": None, "desc": "All-caps name — NER may or may not detect"},
    {"id": 16, "category": "casing", "text": "Contact vikram rao please.",
     "expected": None, "desc": "All-lowercase name — NER detection test"},

    # ── Category 5: Transposed Digits ──
    {"id": 17, "category": "transposed", "text": "Aadhaar is 2345 6798 0124",
     "expected": None, "desc": "Transposed middle digits — Verhoeff should fail"},
    {"id": 18, "category": "transposed", "text": "Card: 1234 5687 1234 5670",
     "expected": None, "desc": "Transposed card digits — Luhn should fail"},

    # ── Category 6: Token Mangling by LLM (§26.2) ──
    {"id": 19, "category": "token_mangle", "text": "Response about `⟦PII_PERSON_01⟧` is ready.",
     "expected_token_match": True, "desc": "Token in backticks — regex still finds inner token (pipeline-quality signal)"},
    {"id": 20, "category": "token_mangle", "text": "Regarding ⟦PII_PERSON_ 01⟧ request.",
     "expected_token_match": False, "desc": "Space inserted in token — should NOT match"},
    {"id": 21, "category": "token_mangle", "text": "For ⟦pii_person_01⟧ please.",
     "expected_token_match": False, "desc": "Lowercased token — should NOT match"},
    {"id": 22, "category": "token_mangle", "text": "Referencing ⟦PII_PERSON_01⟧ directly.",
     "expected_token_match": True, "desc": "Clean unmangled token — should match"},
    {"id": 23, "category": "token_mangle", "text": "See **⟦PII_EMAIL_ADDRESS_01⟧** for contact.",
     "expected_token_match": True, "desc": "Token in markdown bold — regex still finds inner token (pipeline-quality signal)"},
    {"id": 24, "category": "token_mangle", "text": "The token ⟦PII_AADHAAR_01⟧ was masked.",
     "expected_token_match": True, "desc": "Clean Aadhaar token — should match"},
    {"id": 25, "category": "token_mangle", "text": "Token: ⟦PII_PHONE_NUMBER_01⟧.",
     "expected_token_match": True, "desc": "Clean phone token with trailing period — should match"},

    # ── Category 7: Email Variations ──
    {"id": 26, "category": "format_variant", "text": "Email me at user.name+tag@company.co.in ok",
     "expected": "EMAIL_ADDRESS", "desc": "Email with plus-tag and subdomains"},
    {"id": 27, "category": "format_variant", "text": "Send to admin@localhost domain",
     "expected": None, "desc": "Email without valid TLD — edge case"},

    # ── Category 8: Negative Controls (Must NOT Flag) ──
    {"id": 28, "category": "negative", "text": "The temperature was 36.7 degrees today.",
     "expected": None, "desc": "Numeric value that is NOT PII"},
    {"id": 29, "category": "negative", "text": "Order #ORD-2024-ABC123 shipped.",
     "expected": None, "desc": "Alphanumeric order ID — not PII"},
    {"id": 30, "category": "negative", "text": "Meeting room booked at 14:30 IST.",
     "expected": None, "desc": "Time format — not PII"},
    {"id": 31, "category": "negative", "text": "Product code is SKU-9876543210-A.",
     "expected": None, "desc": "SKU with 10 digits embedded in code — not a phone number"},
    {"id": 32, "category": "negative", "text": "The GST number is 07AAACR5055K1Z5.",
     "expected": None, "desc": "GSTIN is not in scope — should not flag as PAN"},

    # ── Category 9: Boundary & Edge Cases ──
    {"id": 33, "category": "boundary", "text": "",
     "expected": None, "desc": "Empty string input — no crash"},
    {"id": 34, "category": "boundary", "text": "   ",
     "expected": None, "desc": "Whitespace-only input — no crash"},
    {"id": 35, "category": "boundary", "text": "a" * 10000,
     "expected": None, "desc": "Very long input — no crash or timeout"},

    # ── Category 10: Unicode Full-Width Digits (Basic, §12) ──
    {"id": 36, "category": "unicode", "text": "Aadhaar: ２３４５ ６７８９ ０１２４",
     "expected": None, "desc": "Full-width digits — known blind spot, documented as out-of-scope"},
]


def _run_detection_test(case: Dict[str, Any]) -> Dict[str, Any]:
    """Execute a single detection adversarial test case."""
    text = case["text"]
    expected = case.get("expected")
    start = time.perf_counter()

    try:
        entities = detect_structured_entities(text)
        if entities:
            detected_type = entities[0].entity_type
        else:
            detected_type = None

        passed = (detected_type == expected)
        duration_ms = round((time.perf_counter() - start) * 1000, 2)

        return {
            "id": case["id"],
            "category": case["category"],
            "description": case["desc"],
            "expected": expected,
            "detected": detected_type,
            "passed": passed,
            "duration_ms": duration_ms,
            "error": None,
        }
    except Exception as exc:
        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "id": case["id"],
            "category": case["category"],
            "description": case["desc"],
            "expected": expected,
            "detected": None,
            "passed": False,
            "duration_ms": duration_ms,
            "error": str(exc),
        }


def _run_token_mangle_test(case: Dict[str, Any]) -> Dict[str, Any]:
    """Execute a single token-mangling adversarial test case (§26.2)."""
    text = case["text"]
    expected_match = case.get("expected_token_match", False)
    start = time.perf_counter()

    try:
        # TOKEN_PATTERN matches clean reserved-namespace tokens only
        tokens_found = TOKEN_PATTERN.findall(text)
        actual_match = len(tokens_found) > 0
        passed = (actual_match == expected_match)
        duration_ms = round((time.perf_counter() - start) * 1000, 2)

        return {
            "id": case["id"],
            "category": case["category"],
            "description": case["desc"],
            "expected_token_match": expected_match,
            "actual_token_match": actual_match,
            "tokens_found": tokens_found,
            "passed": passed,
            "duration_ms": duration_ms,
            "error": None,
        }
    except Exception as exc:
        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "id": case["id"],
            "category": case["category"],
            "description": case["desc"],
            "expected_token_match": expected_match,
            "actual_token_match": False,
            "tokens_found": [],
            "passed": False,
            "duration_ms": duration_ms,
            "error": str(exc),
        }


def run_adversarial_suite(test_cases_path: str = "") -> Dict[str, Any]:
    """
    Evaluates detector and token integrity against the bounded adversarial set.
    Follows PIIShield_Spec_v2.md §12 & §26.2.

    Returns structured results including per-case pass/fail, per-category summary,
    and overall robustness metrics.
    """
    results: List[Dict[str, Any]] = []

    for case in ADVERSARIAL_CASES:
        if case["category"] == "token_mangle":
            result = _run_token_mangle_test(case)
        else:
            result = _run_detection_test(case)
        results.append(result)

    # Per-category summary
    categories: Dict[str, Dict[str, int]] = {}
    for r in results:
        cat = r["category"]
        if cat not in categories:
            categories[cat] = {"total": 0, "passed": 0, "failed": 0}
        categories[cat]["total"] += 1
        if r["passed"]:
            categories[cat]["passed"] += 1
        else:
            categories[cat]["failed"] += 1

    total = len(results)
    passed = sum(1 for r in results if r["passed"])

    return {
        "suite_name": "PIIShield Adversarial & Obfuscation Suite (§12 & §26.2)",
        "total_cases": total,
        "passed_count": passed,
        "failed_count": total - passed,
        "success": passed == total,
        "category_summary": categories,
        "results": results,
        "known_blind_spots": [
            "Cross-script homoglyph substitution (out of scope per §12)",
            "Full-width Unicode digit forms (documented limitation)",
            "Advanced name obfuscation beyond basic casing",
        ],
    }


if __name__ == "__main__":
    report = run_adversarial_suite()
    print(f"\n{'=' * 72}")
    print(f" {report['suite_name']}")
    print(f" Passed: {report['passed_count']} / {report['total_cases']} "
          f"({'SUCCESS' if report['success'] else 'PARTIAL'})")
    print(f"{'=' * 72}")
    for cat, summary in report["category_summary"].items():
        print(f"  {cat:<20} {summary['passed']}/{summary['total']} passed")
    print(f"{'=' * 72}")
    for r in report["results"]:
        status_str = "PASS" if r["passed"] else "FAIL"
        print(f"  [{status_str}] #{r['id']:>2} [{r['category']:<16}] {r['description']}")
        if r.get("error"):
            print(f"         Error: {r['error']}")
    print()
