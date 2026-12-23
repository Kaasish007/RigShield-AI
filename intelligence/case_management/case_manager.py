
"""
RigShield AI - Incident Case Manager
Version: 1.0.0

Provides controlled case creation, retrieval, updates,
audit events, closure and reopening.
"""

from copy import deepcopy

from intelligence.case_management.case_schema import (
    create_case_record,
    validate_case_record,
    add_audit_event,
    utc_timestamp,
)

from intelligence.case_management import case_storage


class CaseManager:
    """Central manager for RigShield AI incident cases."""

    def create_case(
        self,
        incident: dict,
        evidence: dict | None,
        pipeline_result: dict,
    ) -> dict:
        """Create and persist a new incident case."""

        case = create_case_record(
            incident=incident,
            evidence=evidence,
            pipeline_result=pipeline_result,
        )

        case_storage.save_case(case)

        return deepcopy(case)

    def get_case(self, case_id: str) -> dict:
        """Retrieve a case using its unique Case ID."""

        return case_storage.load_case(case_id)

    def list_cases(self, status: str = "ALL") -> list[dict]:
        """List case summaries."""

        return case_storage.list_cases(status)

    def update_case(
        self,
        case_id: str,
        updates: dict,
        description: str,
    ) -> dict:
        """
        Update permitted case sections.

        Only incident, evidence and pipeline sections can be
        updated through this method.

        Case identity, metadata and audit history are protected.
        """

        if not isinstance(updates, dict) or not updates:
            raise ValueError("updates must be a non-empty dictionary")

        if not isinstance(description, str) or not description.strip():
            raise ValueError("A description is required")

        allowed_sections = {
            "incident",
            "evidence",
            "pipeline",
        }

        invalid_sections = set(updates) - allowed_sections

        if invalid_sections:
            raise ValueError(
                f"Protected or invalid sections: "
                f"{sorted(invalid_sections)}"
            )

        case = self.get_case(case_id)

        if case["metadata"]["status"] != "OPEN":
            raise ValueError("Only open cases can be updated")

        for section, value in updates.items():

            if section == "evidence":
                if value is not None and not isinstance(value, dict):
                    raise ValueError(
                        "evidence must be a dictionary or None"
                    )
            elif not isinstance(value, dict):
                raise ValueError(
                    f"{section} must be a dictionary"
                )

            if section == "incident":
                if value.get("incident_id") != case["incident_id"]:
                    raise ValueError(
                        "Cannot change the incident_id"
                    )

            case[section] = deepcopy(value)

        add_audit_event(
            case,
            "CASE_UPDATED",
            description,
        )

        case_storage.update_case(case)

        return deepcopy(case)

    def add_event(
        self,
        case_id: str,
        event: str,
        description: str,
    ) -> dict:
        """Add an analyst or system event to the audit history."""

        case = self.get_case(case_id)

        if case["metadata"]["status"] != "OPEN":
            raise ValueError("Cannot add events to a closed case")

        add_audit_event(
            case,
            event,
            description,
        )

        case_storage.update_case(case)

        return deepcopy(case)

    def close_case(
        self,
        case_id: str,
        reason: str,
    ) -> dict:
        """Close an active case and move it to closed storage."""

        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("A closure reason is required")

        case = self.get_case(case_id)

        if case["metadata"]["status"] != "OPEN":
            raise ValueError("Only open cases can be closed")

        timestamp = utc_timestamp()

        case["metadata"]["status"] = "CLOSED"
        case["metadata"]["closed_at"] = timestamp

        add_audit_event(
            case,
            "CASE_CLOSED",
            reason,
        )

        case_storage.move_case(case)

        return deepcopy(case)

    def reopen_case(
        self,
        case_id: str,
        reason: str,
    ) -> dict:
        """Reopen a closed case and move it to active storage."""

        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("A reopening reason is required")

        case = self.get_case(case_id)

        if case["metadata"]["status"] != "CLOSED":
            raise ValueError("Only closed cases can be reopened")

        case["metadata"]["status"] = "OPEN"
        case["metadata"]["closed_at"] = None

        add_audit_event(
            case,
            "CASE_REOPENED",
            reason,
        )

        case_storage.move_case(case)

        return deepcopy(case)
