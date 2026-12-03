"""
Analytics & Audit Browser Routes
Provides aggregated statistics, leak events, and audit logs for the dashboard.
Follows PIIShield_Spec_v2.md §2 (Observability fails open), §8, §9, §15.
"""

import logging
from typing import Optional, Dict, Any, List
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.db.database import get_db
from app.db.models import Request, DetectedEntity, SecurityEvent

logger = logging.getLogger(__name__)

router = APIRouter()


@router.get("/metrics/summary")
def get_metrics_summary(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Retrieve aggregate gateway overhead, detection counts, and request stats.
    Fails open per §2: if DB query encounters an issue, return safe zero-defaults.
    Metrics/dashboards decide nothing about traffic routing — never blocks live pipeline.
    """
    try:
        # 1. Request counters
        total_requests = db.query(Request).count()
        blocked_requests = db.query(Request).filter(Request.outcome == "BLOCKED").count()
        forwarded_requests = db.query(Request).filter(Request.outcome == "FORWARDED").count()

        # 2. Entity type breakdown: SELECT entity_type, COUNT(*) GROUP BY entity_type
        entity_counts_raw = (
            db.query(DetectedEntity.entity_type, func.count(DetectedEntity.id))
            .group_by(DetectedEntity.entity_type)
            .all()
        )
        entity_breakdown = {entity_type: count for entity_type, count in entity_counts_raw}
        total_entities = sum(entity_breakdown.values())

        # 3. Inbound vs outbound direction split
        inbound_count = db.query(Request).filter(Request.direction == "inbound").count()
        outbound_count = db.query(Request).filter(Request.direction == "outbound").count()

        # 4. Latency calculations (avg, p50, p95 — gateway overhead only)
        latency_rows = (
            db.query(Request.latency_ms)
            .filter(Request.latency_ms.isnot(None))
            .all()
        )
        latencies = sorted([r[0] for r in latency_rows if r[0] is not None])

        if latencies:
            n = len(latencies)
            avg_ms = round(sum(latencies) / n, 2)
            p50_ms = round(latencies[int(0.50 * (n - 1))], 2)
            p95_ms = round(latencies[min(int(0.95 * (n - 1)), n - 1)], 2)
            latency_stats = {"avg_ms": avg_ms, "p50_ms": p50_ms, "p95_ms": p95_ms}
        else:
            latency_stats = {"avg_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0}

        # 5. Security events count (unexpected reflections, leak attempts)
        security_events_count = db.query(SecurityEvent).count()

        # 6. Detector source breakdown
        detector_counts_raw = (
            db.query(DetectedEntity.detector_source, func.count(DetectedEntity.id))
            .group_by(DetectedEntity.detector_source)
            .all()
        )
        detector_breakdown = {source: count for source, count in detector_counts_raw}

        return {
            "total_requests": total_requests,
            "blocked_requests": blocked_requests,
            "forwarded_requests": forwarded_requests,
            "inbound_requests": inbound_count,
            "outbound_requests": outbound_count,
            "total_entities_detected": total_entities,
            "entity_breakdown": entity_breakdown,
            "detector_breakdown": detector_breakdown,
            "latency": latency_stats,
            "security_events_count": security_events_count,
        }

    except Exception as exc:
        # §2: Observability fails open — return safe empty metrics, never crash
        logger.warning("Metrics summary failed open: %s", str(exc))
        return {
            "error": "Metrics temporarily unavailable",
            "total_requests": 0,
            "blocked_requests": 0,
            "forwarded_requests": 0,
            "inbound_requests": 0,
            "outbound_requests": 0,
            "total_entities_detected": 0,
            "entity_breakdown": {},
            "detector_breakdown": {},
            "latency": {"avg_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0},
            "security_events_count": 0,
        }


@router.get("/audit/logs")
def get_audit_logs(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    session_id: Optional[str] = None,
    direction: Optional[str] = None,
    entity_type: Optional[str] = None,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Retrieve audit records without exposing raw PII.
    Guarantees Zero Raw PII per PIIShield_Spec_v2.md §8 & §9.
    Returns only: request_id, session_id, timestamp, entity_type, detector_source,
    confidence, validation_status, value_hash (HMAC-SHA256), and outcome.
    """
    query = (
        db.query(DetectedEntity, Request)
        .join(Request, DetectedEntity.request_id == Request.id)
        .order_by(Request.timestamp.desc())
    )

    # Apply optional filters
    if session_id:
        query = query.filter(Request.session_id == session_id)
    if direction:
        query = query.filter(Request.direction == direction)
    if entity_type:
        query = query.filter(DetectedEntity.entity_type == entity_type)

    total_records = query.count()
    results = query.offset(offset).limit(limit).all()

    items: List[Dict[str, Any]] = []
    for entity, req in results:
        items.append({
            "request_id": req.id,
            "session_id": req.session_id,
            "client_id": req.client_id,
            "direction": req.direction,
            "timestamp": req.timestamp.isoformat() if req.timestamp else None,
            "outcome": req.outcome,
            "latency_ms": req.latency_ms,
            # Entity-level fields (zero raw PII — only hashes, types, and actions)
            "entity_type": entity.entity_type,
            "detector_source": entity.detector_source,
            "confidence": entity.confidence,
            "validation_status": entity.validation_status,
            "value_hash": entity.value_hash,  # Cryptographic HMAC-SHA256 hash only
            "offset_range": [entity.start_offset, entity.end_offset],
        })

    return {
        "total": total_records,
        "limit": limit,
        "offset": offset,
        "items": items,
    }


@router.get("/security-events")
def get_security_events(
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    severity: Optional[str] = None,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Retrieve security events (unexpected reflections, leak attempts, unrestorable tokens).
    Zero raw PII — details_json must already be redacted at write time per §8.
    """
    query = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc())

    if severity:
        query = query.filter(SecurityEvent.severity == severity.upper())

    total = query.count()
    events = query.offset(offset).limit(limit).all()

    items = []
    for evt in events:
        items.append({
            "id": evt.id,
            "request_id": evt.request_id,
            "session_id": evt.session_id,
            "event_type": evt.event_type,
            "severity": evt.severity,
            "details_json": evt.details_json,
            "timestamp": evt.timestamp.isoformat() if evt.timestamp else None,
        })

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": items,
    }
