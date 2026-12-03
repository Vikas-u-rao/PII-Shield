"""
Offline ChromaDB Synthetic Exemplar Index Builder
Generates and embeds synthetic disambiguation exemplars into ChromaDB.
INVARIANT: Only offline synthetic exemplars are embedded; live traffic is NEVER ingested
(PIIShield_Spec_v2.md §8, §20, §24).

The exemplar set is used exclusively for resolving genuine same-tier type conflicts
during consolidation (§3). The collection is built once, offline, and queried inline
during live requests — but no live data ever enters the collection.
"""

import json
import os
from typing import List, Dict, Any, Optional

try:
    import chromadb
    CHROMADB_AVAILABLE = True
except ImportError:
    CHROMADB_AVAILABLE = False


# Fixed synthetic exemplar dataset for same-tier disambiguation
# These are hand-crafted ambiguous cases where NER says one type and regex says another
SYNTHETIC_EXEMPLARS: List[Dict[str, Any]] = [
    # Person name vs Organization name ambiguity
    {"text": "Tata Motors reported quarterly earnings today.", "entity": "Tata Motors",
     "correct_type": "ORGANIZATION", "confused_type": "PERSON"},
    {"text": "Adani Group announced new solar investment.", "entity": "Adani Group",
     "correct_type": "ORGANIZATION", "confused_type": "PERSON"},
    {"text": "Vikram Sarabhai pioneered space research in India.", "entity": "Vikram Sarabhai",
     "correct_type": "PERSON", "confused_type": "ORGANIZATION"},
    {"text": "Ratan Tata donated to charity foundation.", "entity": "Ratan Tata",
     "correct_type": "PERSON", "confused_type": "ORGANIZATION"},
    {"text": "Infosys Technologies released annual report.", "entity": "Infosys Technologies",
     "correct_type": "ORGANIZATION", "confused_type": "PERSON"},
    {"text": "Dr. Amartya Sen received the Nobel Prize.", "entity": "Amartya Sen",
     "correct_type": "PERSON", "confused_type": "ORGANIZATION"},
    {"text": "Birla Group expanded into cement sector.", "entity": "Birla Group",
     "correct_type": "ORGANIZATION", "confused_type": "PERSON"},
    {"text": "Sundar Pichai addressed shareholders meeting.", "entity": "Sundar Pichai",
     "correct_type": "PERSON", "confused_type": "ORGANIZATION"},

    # Location vs Organization ambiguity (place names that are also company names)
    {"text": "The office is located in Bangalore Electronic City.", "entity": "Bangalore",
     "correct_type": "LOCATION", "confused_type": "ORGANIZATION"},
    {"text": "Amazon operates large warehouses in Hyderabad.", "entity": "Hyderabad",
     "correct_type": "LOCATION", "confused_type": "ORGANIZATION"},
    {"text": "TCS campus is in Siruseri, Chennai.", "entity": "Chennai",
     "correct_type": "LOCATION", "confused_type": "ORGANIZATION"},
    {"text": "Wipro headquarters in Sarjapur Road, Bengaluru.", "entity": "Bengaluru",
     "correct_type": "LOCATION", "confused_type": "ORGANIZATION"},
    {"text": "Meeting scheduled at India Gate, New Delhi.", "entity": "New Delhi",
     "correct_type": "LOCATION", "confused_type": "ORGANIZATION"},

    # Person name vs Location ambiguity
    {"text": "Indira Gandhi International Airport handles flights.", "entity": "Indira Gandhi",
     "correct_type": "LOCATION", "confused_type": "PERSON"},
    {"text": "Nehru Place market is popular for electronics.", "entity": "Nehru Place",
     "correct_type": "LOCATION", "confused_type": "PERSON"},
    {"text": "Rajiv Gandhi visited the memorial.", "entity": "Rajiv Gandhi",
     "correct_type": "PERSON", "confused_type": "LOCATION"},

    # Numeric pattern ambiguity (not entity-type conflict, but shape-based confusion)
    {"text": "Policy number 234567890124 for insurance claim.", "entity": "234567890124",
     "correct_type": "NONE", "confused_type": "AADHAAR"},
    {"text": "Student ID ABCPK1234F for registration.", "entity": "ABCPK1234F",
     "correct_type": "PAN", "confused_type": "NONE"},
    {"text": "Reference code XYZAB1234C on the receipt.", "entity": "XYZAB1234C",
     "correct_type": "NONE", "confused_type": "PAN"},

    # Additional examples for balanced training
    {"text": "Mahindra and Mahindra launched new SUV.", "entity": "Mahindra and Mahindra",
     "correct_type": "ORGANIZATION", "confused_type": "PERSON"},
    {"text": "Reliance Industries market cap crossed $200B.", "entity": "Reliance Industries",
     "correct_type": "ORGANIZATION", "confused_type": "PERSON"},
    {"text": "Narayan Murthy founded Infosys.", "entity": "Narayan Murthy",
     "correct_type": "PERSON", "confused_type": "ORGANIZATION"},
    {"text": "Azim Premji pledged shares for education.", "entity": "Azim Premji",
     "correct_type": "PERSON", "confused_type": "ORGANIZATION"},
    {"text": "Delivery to Sector 62, Noida, Uttar Pradesh.", "entity": "Noida",
     "correct_type": "LOCATION", "confused_type": "ORGANIZATION"},
    {"text": "HCL Technologies office in Lucknow.", "entity": "HCL Technologies",
     "correct_type": "ORGANIZATION", "confused_type": "LOCATION"},
]


COLLECTION_NAME = "piishield_disambiguation_exemplars"


def build_synthetic_exemplar_index(
    exemplar_dataset_path: str = "",
    persist_directory: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Populates ChromaDB collection with fixed synthetic context exemplars for
    ambiguous entity types.

    SECURITY INVARIANT: This function uses ONLY the hardcoded SYNTHETIC_EXEMPLARS
    or a pre-approved offline dataset file. It NEVER processes live request/response
    text (PIIShield_Spec_v2.md §8, §20).

    Args:
        exemplar_dataset_path: Optional path to a JSON file with additional exemplars.
        persist_directory: Optional ChromaDB persist directory.

    Returns:
        Summary of the build operation.
    """
    if not CHROMADB_AVAILABLE:
        return {
            "status": "skipped",
            "message": "ChromaDB is not installed. Consolidation will use safe fallback (§3).",
            "exemplar_count": 0,
        }

    # Load base exemplars
    exemplars = list(SYNTHETIC_EXEMPLARS)

    # Optionally load additional exemplars from file
    if exemplar_dataset_path and os.path.exists(exemplar_dataset_path):
        try:
            with open(exemplar_dataset_path, "r", encoding="utf-8") as f:
                additional = json.load(f)
                if isinstance(additional, list):
                    exemplars.extend(additional)
        except Exception:
            pass  # Silently ignore bad file — use base exemplars only

    # Initialize ChromaDB client
    if persist_directory:
        client = chromadb.PersistentClient(path=persist_directory)
    else:
        client = chromadb.Client()  # Ephemeral in-memory

    # Delete existing collection if present (rebuild from scratch)
    try:
        client.delete_collection(name=COLLECTION_NAME)
    except Exception:
        pass

    collection = client.create_collection(
        name=COLLECTION_NAME,
        metadata={"description": "PIIShield offline disambiguation exemplars (§3, §20)"},
    )

    # Build documents, metadata, and IDs
    documents = []
    metadatas = []
    ids = []

    for i, ex in enumerate(exemplars):
        doc_text = f"{ex['text']} [Entity: {ex['entity']}]"
        documents.append(doc_text)
        metadatas.append({
            "correct_type": ex["correct_type"],
            "confused_type": ex["confused_type"],
            "entity_value": ex["entity"],
        })
        ids.append(f"exemplar_{i:04d}")

    # Add all exemplars to collection
    collection.add(
        documents=documents,
        metadatas=metadatas,
        ids=ids,
    )

    return {
        "status": "success",
        "message": f"Built ChromaDB collection '{COLLECTION_NAME}' with {len(exemplars)} exemplars.",
        "exemplar_count": len(exemplars),
        "collection_name": COLLECTION_NAME,
        "categories": {
            "person_vs_org": sum(1 for e in exemplars if
                                "PERSON" in (e["correct_type"], e["confused_type"]) and
                                "ORGANIZATION" in (e["correct_type"], e["confused_type"])),
            "location_vs_org": sum(1 for e in exemplars if
                                  "LOCATION" in (e["correct_type"], e["confused_type"]) and
                                  "ORGANIZATION" in (e["correct_type"], e["confused_type"])),
            "person_vs_location": sum(1 for e in exemplars if
                                     "PERSON" in (e["correct_type"], e["confused_type"]) and
                                     "LOCATION" in (e["correct_type"], e["confused_type"])),
            "numeric_ambiguity": sum(1 for e in exemplars if
                                    "NONE" in (e["correct_type"], e["confused_type"])),
        },
    }


if __name__ == "__main__":
    result = build_synthetic_exemplar_index()
    print(f"\n{'=' * 60}")
    print(f"ChromaDB Exemplar Index Builder (§20)")
    print(f"{'=' * 60}")
    print(f"  Status:    {result['status']}")
    print(f"  Message:   {result['message']}")
    print(f"  Exemplars: {result['exemplar_count']}")
    if "categories" in result:
        for cat, count in result["categories"].items():
            print(f"  {cat}: {count}")
    print(f"{'=' * 60}")
