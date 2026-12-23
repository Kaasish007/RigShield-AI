
"""
RigShield AI - Incident Case Schema
Version: 1.0.0

Defines the standard structure and validation rules
for incident case records.
"""

from copy import deepcopy
from datetime import datetime, timezone
from uuid import uuid4


SCHEMA_VERSION = "1.0.0"


def utc_timestamp() -> str:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc).isoformat()


def create_case_record(
    incident: dict,
    evidence: dict | None,
    pipeline_result: dict,
) -> dict:
    """
    Build a new case record from the original incident
    and the complete aggregated pipeline result.
    """

    if not isinstance(incident, dict):
        raise TypeError("incident must be a dictionary")

    incident_id = incident.get("incident_id")

    if not isinstance(incident_id, str) or not incident_id.strip():
        raise ValueError("A valid incident_id is required")

    if not isinstance(pipeline_result, dict):
        raise TypeError("pipeline_result must be a dictionary")

    if evidence is not None and not isinstance(evidence, dict):
        raise TypeError("evidence must be a dictionary or None")

    created_at = utc_timestamp()

    case = {
        "schema_version": SCHEMA_VERSION,

        "case_id": f"CASE-{uuid4().hex.upper()}",
        "incident_id": incident_id,

        "metadata": {
            "created_at": created_at,
            "updated_at": created_at,
            "closed_at": None,
            "status": "OPEN",
            "source": "RIGSHIELD_AI",
        },

        "incident": deepcopy(incident),

        "evidence": deepcopy(evidence),

        "pipeline": deepcopy(pipeline_result),

        "audit_history": [
            {
                "event_id": str(uuid4()),
                "event": "CASE_CREATED",
                "timestamp": created_at,
                "description": "Incident case created.",
            }
        ],
    }

    validate_case_record(case)

    return case


def validate_case_record(case: dict) -> bool:
    """Validate the minimum required case structure."""

    if not isinstance(case, dict):
        raise TypeError("Case must be a dictionary")

    required_fields = [
        "schema_version",
        "case_id",
        "incident_id",
        "metadata",
        "incident",
        "evidence",
        "pipeline",
        "audit_history",
    ]

    for field in required_fields:
        if field not in case:
            raise ValueError(f"Missing required case field: {field}")

    if not isinstance(case["case_id"], str) or not case["case_id"]:
        raise ValueError("Invalid case_id")

    if not isinstance(case["incident_id"], str) or not case["incident_id"].strip():
        raise ValueError("Invalid incident_id")

    if not isinstance(case["metadata"], dict):
        raise ValueError("metadata must be a dictionary")

    if case["metadata"].get("status") not in {"OPEN", "CLOSED"}:
        raise ValueError("Case status must be OPEN or CLOSED")

    if not isinstance(case["incident"], dict):
        raise ValueError("incident must be a dictionary")

    if not isinstance(case["pipeline"], dict):
        raise ValueError("pipeline must be a dictionary")

    if not isinstance(case["audit_history"], list):
        raise ValueError("audit_history must be a list")

    return True


def add_audit_event(
    case: dict,
    event: str,
    description: str,
) -> dict:
    """Append an audit event and update the case timestamp."""

    validate_case_record(case)

    if not isinstance(event, str) or not event.strip():
        raise ValueError("event must be a non-empty string")

    if not isinstance(description, str) or not description.strip():
        raise ValueError("description must be a non-empty string")

    timestamp = utc_timestamp()

    case["audit_history"].append({
        "event_id": str(uuid4()),
        "event": event,
        "timestamp": timestamp,
        "description": description,
    })

    case["metadata"]["updated_at"] = timestamp

    return case
