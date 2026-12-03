"""
Deterministic Evaluation Corpus Generator for PIIShield
Generates 350-400 synthetic India-context test samples with ground-truth entity labels
and hard negative controls for A/B/C/D ablation studies (PIIShield_Spec_v2.md §19 & Appendix D).
"""

import json
import random
import os
from typing import List, Dict, Any

from app.detection.structured import (
    generate_verhoeff_digit,
    validate_verhoeff_checksum,
    validate_pan_structure,
    validate_luhn_checksum,
)


def generate_luhn_digit(number_prefix: str) -> int:
    """Generates Luhn check digit for a 15-digit card prefix."""
    digits = [int(d) for d in number_prefix if d.isdigit()]
    s = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 0:
            v = d * 2
            s += (v - 9) if v > 9 else v
        else:
            s += d
    return (10 - (s % 10)) % 10


def build_evaluation_corpus(output_path: str, seed: int = 42) -> List[Dict[str, Any]]:
    """
    Builds a deterministic synthetic corpus of ~360 samples across Indian domains:
    - Banking / KYC
    - Healthcare / Diagnostics
    - E-commerce / Delivery
    - Telecom / Utilities
    - Non-PII Clean Prompts & Negative Controls
    """
    random.seed(seed)
    dataset: List[Dict[str, Any]] = []
    sample_id = 1

    # -------------------------------------------------------------------------
    # 1. Valid AADHAAR Numbers (Tier 1 Checksum) — ~35 samples
    # -------------------------------------------------------------------------
    aadhaar_templates = [
        "Please update my bank KYC with Aadhaar number {val} for verification.",
        "Kindly verify customer Aadhaar card {val} before sanctioning the personal loan.",
        "My UIDAI Aadhaar number is {val}. Please link it to my savings account.",
        "Patient presented Aadhaar {val} at hospital admission desk.",
        "Submit proof of identity using Aadhaar {val} for new SIM connection.",
        "Employee onboarding form submitted with Aadhaar {val} by candidate.",
        "Tax deduction records reference citizen Aadhaar {val} for subsidy transfer.",
    ]
    for _ in range(35):
        # Generate 11 random digits (first digit 2-9 per UIDAI spec)
        first_digit = str(random.randint(2, 9))
        remaining_10 = "".join([str(random.randint(0, 9)) for _ in range(10)])
        prefix = first_digit + remaining_10
        check_digit = generate_verhoeff_digit(prefix)
        full_aadhaar = prefix + str(check_digit)
        # Format as 1234 5678 9012
        formatted = f"{full_aadhaar[:4]} {full_aadhaar[4:8]} {full_aadhaar[8:]}"
        assert validate_verhoeff_checksum(formatted), "Must be valid Verhoeff"

        template = random.choice(aadhaar_templates)
        text = template.format(val=formatted)
        start = text.index(formatted)
        end = start + len(formatted)

        dataset.append({
            "id": f"eval_{sample_id:04d}",
            "domain": "banking" if "bank" in text or "loan" in text else "identity",
            "text": text,
            "expected_type": "AADHAAR",
            "ground_truth_entities": [{
                "entity_type": "AADHAAR",
                "text": formatted,
                "start": start,
                "end": end,
                "sensitive": True,
            }],
        })
        sample_id += 1

    # -------------------------------------------------------------------------
    # 2. Hard Negative Controls: Invalid 12-digit Numbers (NONE) — ~35 samples
    # Crucial for viva: Proves Arm A false positives vs Arm D Verhoeff precision!
    # -------------------------------------------------------------------------
    invalid_12_templates = [
        "Your order shipment tracking number is {val}. Track on courier portal.",
        "Transaction reference code {val} was generated for payment gateway.",
        "B2B GST invoice document reference number: {val}.",
        "Warehouse container asset tag {val} dispatched from Bangalore depot.",
        "Bank internal audit batch ID {val} scheduled for reconciliation.",
        "Database migration sequence ID: {val}.",
        "Diagnostic blood test tube barcode ID {val} processed in laboratory.",
    ]
    for _ in range(35):
        first_digit = str(random.randint(1, 9))
        prefix = first_digit + "".join([str(random.randint(0, 9)) for _ in range(10)])
        true_check = generate_verhoeff_digit(prefix)
        # Choose a deliberate wrong check digit
        wrong_check = (true_check + random.randint(1, 8)) % 10
        full_invalid = prefix + str(wrong_check)
        formatted = f"{full_invalid[:4]} {full_invalid[4:8]} {full_invalid[8:]}"
        assert not validate_verhoeff_checksum(formatted), "Must fail Verhoeff"

        template = random.choice(invalid_12_templates)
        text = template.format(val=formatted)

        dataset.append({
            "id": f"eval_{sample_id:04d}",
            "domain": "logistics_and_ops",
            "text": text,
            "expected_type": "NONE",
            "ground_truth_entities": [],
        })
        sample_id += 1

    # -------------------------------------------------------------------------
    # 3. Valid PAN Numbers (Tier 2 Structural) — ~35 samples
    # -------------------------------------------------------------------------
    pan_templates = [
        "For high value transaction, submit PAN card {val} as required by Income Tax.",
        "Client permanent account number {val} recorded for mutual fund KYC.",
        "Vendor invoice submitted under company PAN {val}.",
        "Income tax refund of Rs. 14,500 processed for PAN {val}.",
        "Demat account opening request received with PAN card {val}.",
    ]
    status_letters = ["P", "C", "H", "F", "A", "T", "B", "L", "J", "G"]
    for _ in range(35):
        p1 = "".join(random.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZ", k=3))
        p2 = random.choice(status_letters)
        p3 = random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        p4 = f"{random.randint(1000, 9999)}"
        p5 = random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        valid_pan = f"{p1}{p2}{p3}{p4}{p5}"
        assert validate_pan_structure(valid_pan), "Must be valid PAN"

        template = random.choice(pan_templates)
        text = template.format(val=valid_pan)
        start = text.index(valid_pan)
        end = start + len(valid_pan)

        dataset.append({
            "id": f"eval_{sample_id:04d}",
            "domain": "finance_tax",
            "text": text,
            "expected_type": "PAN",
            "ground_truth_entities": [{
                "entity_type": "PAN",
                "text": valid_pan,
                "start": start,
                "end": end,
                "sensitive": True,
            }],
        })
        sample_id += 1

    # -------------------------------------------------------------------------
    # 4. Hard Negative Controls: Invalid PAN strings (NONE) — ~30 samples
    # (Strings that match standard 10-char alphanumeric regex but fail 4th-char status)
    # -------------------------------------------------------------------------
    invalid_pan_templates = [
        "Product catalog SKU code {val} added to electronics inventory.",
        "Error debug code {val} returned by API gateway server.",
        "Software license key activation segment: {val}.",
        "Cargo container tracking code {val} arrived at Mumbai port.",
    ]
    invalid_status = ["D", "E", "I", "K", "M", "N", "O", "Q", "R", "S", "U", "V", "W", "X", "Y", "Z"]
    for _ in range(30):
        p1 = "".join(random.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZ", k=3))
        p2 = random.choice(invalid_status)  # Invalid 4th character
        p3 = random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        p4 = f"{random.randint(1000, 9999)}"
        p5 = random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        inv_pan = f"{p1}{p2}{p3}{p4}{p5}"
        assert not validate_pan_structure(inv_pan), "Must fail PAN structural"

        template = random.choice(invalid_pan_templates)
        text = template.format(val=inv_pan)

        dataset.append({
            "id": f"eval_{sample_id:04d}",
            "domain": "ecommerce_inventory",
            "text": text,
            "expected_type": "NONE",
            "ground_truth_entities": [],
        })
        sample_id += 1

    # -------------------------------------------------------------------------
    # 5. Valid Credit Card Numbers (Tier 1 Luhn) — ~35 samples
    # -------------------------------------------------------------------------
    card_templates = [
        "Auto-debit setup requested on credit card {val} for monthly insurance.",
        "Payment authorized using corporate Visa card {val}.",
        "Customer dispute filed for unauthorized transaction on card {val}.",
        "Refund credited back to original payment card {val}.",
    ]
    for _ in range(35):
        # 4xxx (Visa) or 5xxx (Mastercard)
        bin_lead = random.choice(["4532", "5424", "4111", "5105"])
        mid = "".join([str(random.randint(0, 9)) for _ in range(11)])
        prefix = bin_lead + mid
        check = generate_luhn_digit(prefix)
        full_card = prefix + str(check)
        formatted_card = f"{full_card[:4]} {full_card[4:8]} {full_card[8:12]} {full_card[12:]}"
        assert validate_luhn_checksum(formatted_card), "Must be valid Luhn"

        template = random.choice(card_templates)
        text = template.format(val=formatted_card)
        start = text.index(formatted_card)
        end = start + len(formatted_card)

        dataset.append({
            "id": f"eval_{sample_id:04d}",
            "domain": "banking_payments",
            "text": text,
            "expected_type": "CREDIT_CARD",
            "ground_truth_entities": [{
                "entity_type": "CREDIT_CARD",
                "text": formatted_card,
                "start": start,
                "end": end,
                "sensitive": True,
            }],
        })
        sample_id += 1

    # -------------------------------------------------------------------------
    # 6. Hard Negative Controls: Invalid 16-digit Numbers (NONE) — ~30 samples
    # -------------------------------------------------------------------------
    invalid_card_templates = [
        "International shipping container tracking barcode: {val}.",
        "Telecommunications optic fiber serial unit ID: {val}.",
        "Factory manufactured electronic board sequence: {val}.",
    ]
    for _ in range(30):
        prefix = "8901" + "".join([str(random.randint(0, 9)) for _ in range(11)])
        true_check = generate_luhn_digit(prefix)
        wrong_check = (true_check + random.randint(1, 9)) % 10
        full_inv = prefix + str(wrong_check)
        formatted = f"{full_inv[:4]} {full_inv[4:8]} {full_inv[8:12]} {full_inv[12:]}"
        assert not validate_luhn_checksum(formatted), "Must fail Luhn"

        template = random.choice(invalid_card_templates)
        text = template.format(val=formatted)

        dataset.append({
            "id": f"eval_{sample_id:04d}",
            "domain": "manufacturing_serials",
            "text": text,
            "expected_type": "NONE",
            "ground_truth_entities": [],
        })
        sample_id += 1

    # -------------------------------------------------------------------------
    # 7. Valid Indian Phone Numbers (Tier 2) — ~35 samples
    # -------------------------------------------------------------------------
    phone_templates = [
        "Please send the OTP to my mobile number {val}.",
        "Doctor's clinic contacted patient at emergency phone {val}.",
        "Customer support executive can reach me on {val}.",
        "Delivery driver contacted customer via phone {val} at gate.",
    ]
    for _ in range(35):
        lead = str(random.choice([6, 7, 8, 9]))
        rest = "".join([str(random.randint(0, 9)) for _ in range(9)])
        raw_phone = lead + rest
        fmt = random.choice([
            f"+91 {raw_phone}",
            f"+91-{raw_phone[:5]}-{raw_phone[5:]}",
            f"0{raw_phone}",
            raw_phone,
        ])
        template = random.choice(phone_templates)
        text = template.format(val=fmt)
        start = text.index(fmt)
        end = start + len(fmt)

        dataset.append({
            "id": f"eval_{sample_id:04d}",
            "domain": "telecom_contact",
            "text": text,
            "expected_type": "PHONE_NUMBER",
            "ground_truth_entities": [{
                "entity_type": "PHONE_NUMBER",
                "text": fmt,
                "start": start,
                "end": end,
                "sensitive": True,
            }],
        })
        sample_id += 1

    # -------------------------------------------------------------------------
    # 8. Valid Email Addresses (Tier 3) — ~35 samples
    # -------------------------------------------------------------------------
    email_templates = [
        "Send the loan approval sanction letter to {val}.",
        "Password reset link has been dispatched to {val}.",
        "Diagnostic lab reports will be emailed to {val} within 24 hours.",
        "HR sent the employment offer letter to candidate at {val}.",
    ]
    email_domains = ["gmail.com", "tcs.com", "infosys.com", "wipro.com", "outlook.com", "gov.in"]
    names = ["rajesh.kumar", "priya.sharma", "vikram.rao", "amit.patel", "sunita.verma", "neha.reddy"]
    for _ in range(35):
        n = random.choice(names)
        d = random.choice(email_domains)
        email_str = f"{n}{random.randint(10, 99)}@{d}"

        template = random.choice(email_templates)
        text = template.format(val=email_str)
        start = text.index(email_str)
        end = start + len(email_str)

        dataset.append({
            "id": f"eval_{sample_id:04d}",
            "domain": "communication",
            "text": text,
            "expected_type": "EMAIL_ADDRESS",
            "ground_truth_entities": [{
                "entity_type": "EMAIL_ADDRESS",
                "text": email_str,
                "start": start,
                "end": end,
                "sensitive": True,
            }],
        })
        sample_id += 1

    # -------------------------------------------------------------------------
    # 9. Valid Indian Passport (Tier 2) — ~25 samples
    # -------------------------------------------------------------------------
    passport_templates = [
        "Visa processing application submitted with Indian Passport {val}.",
        "Immigration desk verified passenger passport {val} at Mumbai Airport.",
        "Foreign remittance form requires passport identification {val}.",
    ]
    for _ in range(25):
        letter = random.choice("ABCDEFGHJKLMNPRSTUVWYZ")  # Valid Indian passport first letter
        digit1 = str(random.randint(1, 9))
        digits6 = "".join([str(random.randint(0, 9)) for _ in range(6)])
        passport_num = f"{letter}{digit1}{digits6}"

        template = random.choice(passport_templates)
        text = template.format(val=passport_num)
        start = text.index(passport_num)
        end = start + len(passport_num)

        dataset.append({
            "id": f"eval_{sample_id:04d}",
            "domain": "travel_identity",
            "text": text,
            "expected_type": "PASSPORT_IN",
            "ground_truth_entities": [{
                "entity_type": "PASSPORT_IN",
                "text": passport_num,
                "start": start,
                "end": end,
                "sensitive": True,
            }],
        })
        sample_id += 1

    # -------------------------------------------------------------------------
    # 10. Clean Non-PII Academic / Code / Conversational Prompts (NONE) — ~50 samples
    # -------------------------------------------------------------------------
    clean_prompts = [
        "Explain the difference between synchronous and asynchronous execution in Node.js.",
        "Write a Python function to compute the shortest path using Dijkstra's algorithm.",
        "Summarize the main principles of the Digital Personal Data Protection Act 2023.",
        "What are the primary differences between SQL and NoSQL database architectures?",
        "How does transformer self-attention scale with context length?",
        "Provide a recipe for authentic South Indian filter coffee with chicory ratio.",
        "Explain how the Verhoeff checksum algorithm uses dihedral group D5 permutation tables.",
        "What is the mathematical definition of Luhn mod 10 formula used in payment cards?",
        "How do convolutional neural networks detect edges and textures in images?",
        "What are the ACID guarantees in transactional relational database management systems?",
        "Describe the TCP three-way handshake process including SYN, SYN-ACK, and ACK flags.",
        "How does gradient boosting differ from random forest ensemble methods?",
        "Write an SQL query to find employees earning more than the department average salary.",
        "Explain the role of Docker containers in modern continuous integration pipelines.",
        "What is the time complexity of quicksort in the worst case versus average case?",
    ]
    for i in range(50):
        base_prompt = clean_prompts[i % len(clean_prompts)]
        suffix = f" (Query variation {i + 1})" if i >= len(clean_prompts) else ""
        full_text = base_prompt + suffix
        dataset.append({
            "id": f"eval_{sample_id:04d}",
            "domain": "general_technical",
            "text": full_text,
            "expected_type": "NONE",
            "ground_truth_entities": [],
        })
        sample_id += 1

    # Shuffle deterministically
    random.shuffle(dataset)

    # Write output to JSON
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(dataset, f, indent=2, ensure_ascii=False)

    return dataset


if __name__ == "__main__":
    import sys
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join("..", "..", "data", "synthetic", "evaluation_corpus.json")
    created = build_evaluation_corpus(out)
    print(f"Successfully generated {len(created)} evaluation samples saved to {out}")
