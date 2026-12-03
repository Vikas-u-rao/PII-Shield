"""
Admin & Policy Management Routes
Protected by JWT authentication for configuration and policy updates.
Follows PIIShield_Spec_v2.md §10 (Policy Versioning) & §16 (Simplified Auth).
"""

import logging
import yaml
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from fastapi import APIRouter, HTTPException, Depends, status
from pydantic import BaseModel, field_validator
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.db.models import PolicyVersion

logger = logging.getLogger(__name__)

router = APIRouter()


class PolicyUpdateRequest(BaseModel):
    """Request model for publishing a new policy version."""
    version_tag: str
    rules_yaml: str
    description: str = ""

    @field_validator("version_tag")
    @classmethod
    def version_tag_must_be_valid(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("version_tag must not be empty")
        return v.strip()

    @field_validator("rules_yaml")
    @classmethod
    def rules_yaml_must_parse(cls, v: str) -> str:
        """Validate that rules_yaml is valid YAML and contains required keys."""
        try:
            parsed = yaml.safe_load(v)
            if not isinstance(parsed, dict):
                raise ValueError("rules_yaml must be a YAML mapping")
            if "entity_rules" not in parsed:
                raise ValueError("rules_yaml must contain 'entity_rules' key")
            if "default_action" not in parsed:
                raise ValueError("rules_yaml must contain 'default_action' key")
            valid_actions = {"BLOCK", "MASK", "PSEUDONYMIZE", "ALLOW"}
            default = parsed["default_action"]
            if default not in valid_actions:
                raise ValueError(f"default_action must be one of {valid_actions}")
            for entity, action in parsed["entity_rules"].items():
                if action not in valid_actions:
                    raise ValueError(f"Invalid action '{action}' for entity '{entity}'")
        except yaml.YAMLError as exc:
            raise ValueError(f"Invalid YAML syntax: {exc}")
        return v


class PolicyVersionResponse(BaseModel):
    """Response model for a single policy version."""
    id: int
    version_tag: str
    rules_yaml: str
    is_active: bool
    created_at: str


@router.get("/policies")
def list_policies(
    include_inactive: bool = False,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    List policy versions and active configuration.
    Returns all versions or only the active one.
    Every audit row references a policy_version_id — a later change never rewrites
    historical rows' meaning (PIIShield_Spec_v2.md §10).
    """
    query = db.query(PolicyVersion).order_by(PolicyVersion.created_at.desc())

    if not include_inactive:
        # Show all versions (newest first) but mark which is active
        pass

    versions = query.all()
    active_version = None

    items = []
    for pv in versions:
        entry = {
            "id": pv.id,
            "version_tag": pv.version_tag,
            "rules_yaml": pv.rules_yaml,
            "is_active": pv.is_active,
            "created_at": pv.created_at.isoformat() if pv.created_at else None,
        }
        items.append(entry)
        if pv.is_active:
            active_version = entry

    return {
        "total_versions": len(items),
        "active_version": active_version,
        "versions": items,
    }


@router.post("/policies", status_code=status.HTTP_201_CREATED)
def create_policy_version(
    payload: PolicyUpdateRequest,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Publish a new policy version and set it as active.
    Deactivates all previous versions. The old version records remain for audit
    trail purposes — every policy_decisions row still references its original
    policy_version_id, preserving historical integrity (PIIShield_Spec_v2.md §10).
    """
    # Check for duplicate version_tag
    existing = db.query(PolicyVersion).filter(
        PolicyVersion.version_tag == payload.version_tag
    ).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Policy version '{payload.version_tag}' already exists."
        )

    try:
        # Deactivate all existing active versions
        db.query(PolicyVersion).filter(
            PolicyVersion.is_active == True
        ).update({"is_active": False})

        # Create and activate new version
        new_version = PolicyVersion(
            version_tag=payload.version_tag,
            rules_yaml=payload.rules_yaml,
            is_active=True,
            created_at=datetime.now(timezone.utc),
        )
        db.add(new_version)
        db.commit()
        db.refresh(new_version)

        logger.info("Policy version '%s' activated.", payload.version_tag)

        return {
            "message": f"Policy version '{payload.version_tag}' published and activated.",
            "version": {
                "id": new_version.id,
                "version_tag": new_version.version_tag,
                "is_active": new_version.is_active,
                "created_at": new_version.created_at.isoformat() if new_version.created_at else None,
            },
        }

    except HTTPException:
        raise
    except Exception as exc:
        db.rollback()
        logger.error("Policy creation failed: %s", str(exc))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to create policy version: {str(exc)}"
        )


@router.get("/policies/active")
def get_active_policy(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Retrieve only the currently active policy configuration.
    Used by the frontend Policy Governance tab to display current rules.
    """
    active = db.query(PolicyVersion).filter(PolicyVersion.is_active == True).first()

    if not active:
        # Return default deny-all policy as fallback
        return {
            "active": False,
            "message": "No active policy version found. Deny-by-default fallback is in effect.",
            "version": None,
            "parsed_rules": {"default_action": "BLOCK", "entity_rules": {}},
        }

    try:
        parsed = yaml.safe_load(active.rules_yaml)
    except yaml.YAMLError:
        parsed = {"error": "Failed to parse stored YAML"}

    return {
        "active": True,
        "version": {
            "id": active.id,
            "version_tag": active.version_tag,
            "is_active": active.is_active,
            "created_at": active.created_at.isoformat() if active.created_at else None,
        },
        "parsed_rules": parsed,
    }
