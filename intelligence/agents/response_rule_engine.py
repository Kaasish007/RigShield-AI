
"""
RigShield AI - Deterministic Response Rule Engine
Version: 1.0.0

Purpose:
Selects response recommendations by matching incident conditions
against the predefined Response Action Catalogue.

Safety:
- Recommendations only.
- No direct interaction with PLC/SCADA equipment.
- No autonomous operational actions.
- Human approval is required for consequential actions.
"""

from typing import Any

from intelligence.agents.response_action_catalogue import (
    get_all_actions,
)


AGENT_NAME = "rigshield-response-rule-engine"
AGENT_VERSION = "1.0.0"


PRIORITY_RANK = {
    "CRITICAL": 1,
    "HIGH": 2,
    "MEDIUM": 3,
    "LOW": 4,
}


def normalize(value: Any) -> str:
    """Normalize a value for consistent comparisons."""
    if not isinstance(value, str):
        return ""

    return value.strip().casefold().replace("-", "_").replace(" ", "_")


def get_severity(risk_result: dict) -> str | None:
    """
    Extract severity from common Risk Engine output structures.

    Supported examples:
        {"severity": "CRITICAL"}
        {"risk_level": "HIGH"}
        {"assessment": {"severity": "HIGH"}}
    """

    severity_keys = {
        "severity",
        "risk_level",
        "risk_severity",
    }

    def search(data):
        if isinstance(data, dict):
            for key, value in data.items():
                if normalize(key) in severity_keys:
                    if isinstance(value, str):
                        candidate = value.strip().upper()

                        if candidate in PRIORITY_RANK:
                            return candidate

                    elif isinstance(value, dict):
                        category = value.get("category")

                        if isinstance(category, str):
                            candidate = category.strip().upper()

                            if candidate in PRIORITY_RANK:
                                return candidate

                if isinstance(value, (dict, list)):
                    result = search(value)

                    if result:
                        return result

        elif isinstance(data, list):
            for item in data:
                result = search(item)

                if result:
                    return result

        return None

    return search(risk_result)


def extract_gap_ids(investigation_result: dict) -> set[str]:
    """Extract canonical evidence gap IDs from investigation output."""

    gaps = investigation_result.get("evidence_gaps", [])

    if not isinstance(gaps, list):
        return set()

    gap_ids = set()

    for gap in gaps:
        if not isinstance(gap, dict):
            continue

        gap_id = (
            gap.get("gap_id")
            or gap.get("id")
            or gap.get("category")
        )

        normalized_id = normalize(gap_id)

        if normalized_id:
            gap_ids.add(normalized_id)

    return gap_ids


def build_conditions(
    incident: dict,
    risk_result: dict,
    investigation_result: dict,
) -> set[str]:
    """
    Convert structured input into predefined rule conditions.

    Only explicit input values are used.
    Missing or uncertain information is not treated as confirmed
    malicious activity.
    """

    conditions = set()

    # An accepted incident record exists.
    conditions.add("incident_detected")

    # ---------------------------------------------------------
    # 1. Risk severity
    # ---------------------------------------------------------

    severity = get_severity(risk_result)

    if severity == "CRITICAL":
        conditions.add("severity_critical")
        conditions.add("severity_high")

    elif severity == "HIGH":
        conditions.add("severity_high")

    # ---------------------------------------------------------
    # 2. Investigation evidence gaps
    # ---------------------------------------------------------

    gap_ids = extract_gap_ids(investigation_result)

    if "authorization_status" in gap_ids:
        conditions.add("authorization_status_unknown")

    if "integrity_impact" in gap_ids:
        conditions.add("integrity_impact_unknown")

    if "availability_impact" in gap_ids:
        conditions.add("availability_impact_unknown")

    if "process_impact" in gap_ids:
        conditions.add("process_impact_unknown")

    # ---------------------------------------------------------
    # 3. Explicit incident indicators
    # ---------------------------------------------------------

    if incident.get("unauthorized_activity_confirmed") is True:
        conditions.add("unauthorized_activity_confirmed")

    if incident.get("unauthorized_activity_suspected") is True:
        conditions.add("unauthorized_activity_suspected")

    if incident.get("process_impact_suspected") is True:
        conditions.add("process_impact_suspected")

    if incident.get("availability_impact_suspected") is True:
        conditions.add("availability_impact_suspected")

    if incident.get("safety_concern_identified") is True:
        conditions.add("safety_concern_identified")

    # Security logs are considered available only when explicitly
    # stated in the incident input.
    if incident.get("security_logs_available") is True:
        conditions.add("security_logs_available")

    return conditions


def select_actions(conditions: set[str]) -> list[dict]:
    """
    Match conditions against the action catalogue.

    An action is selected when at least one of its trigger
    conditions matches.
    """

    catalogue = get_all_actions()
    selected = []

    for action_id, action in catalogue.items():

        triggers = {
            normalize(trigger)
            for trigger in action.get("trigger_conditions", [])
        }

        if not triggers.intersection(conditions):
            continue

        selected_action = dict(action)

        selected_action["action_id"] = action_id

        selected_action["matched_conditions"] = sorted(
            triggers.intersection(conditions)
        )

        selected.append(selected_action)

    # Sort by priority, then action ID for deterministic ordering.
    selected.sort(
        key=lambda action: (
            PRIORITY_RANK.get(
                action.get("priority", "LOW").upper(),
                99
            ),
            action["action_id"],
        )
    )

    return selected


def generate_recommendations(
    incident: dict,
    risk_result: dict,
    investigation_result: dict,
) -> dict:
    """
    Main public function for the Response Recommendation Engine.
    """

    # ---------------------------------------------------------
    # 1. Validate inputs
    # ---------------------------------------------------------

    if not isinstance(incident, dict) or not incident:
        return {
            "status": "failed",
            "error": "A valid incident dictionary is required.",
            "recommendations": [],
            "autonomous_action_permitted": False,
        }

    if not isinstance(risk_result, dict):
        return {
            "status": "failed",
            "error": "Risk Engine output must be a dictionary.",
            "recommendations": [],
            "autonomous_action_permitted": False,
        }

    if not isinstance(investigation_result, dict):
        return {
            "status": "failed",
            "error": "Investigation Agent output must be a dictionary.",
            "recommendations": [],
            "autonomous_action_permitted": False,
        }

    # ---------------------------------------------------------
    # 2. Build conditions
    # ---------------------------------------------------------

    conditions = build_conditions(
        incident,
        risk_result,
        investigation_result,
    )

    # ---------------------------------------------------------
    # 3. Select matching actions
    # ---------------------------------------------------------

    recommendations = select_actions(conditions)

    # ---------------------------------------------------------
    # 4. Return structured output
    # ---------------------------------------------------------

    return {
        "agent": AGENT_NAME,
        "version": AGENT_VERSION,
        "status": "success",
        "incident_id": incident.get("incident_id"),
        "triggered_conditions": sorted(conditions),
        "recommendation_count": len(recommendations),
        "recommendations": recommendations,
        "human_review_required": True,
        "autonomous_action_permitted": False,
    }


if __name__ == "__main__":

    # Example synthetic incident for testing.
    sample_incident = {
        "incident_id": "SYN-001",
        "unauthorized_activity_suspected": True,
    }

    sample_risk_result = {
        "severity": "CRITICAL",
    }

    sample_investigation_result = {
        "evidence_gaps": [
            {"gap_id": "authorization_status"},
            {"gap_id": "integrity_impact"},
        ],
    }

    result = generate_recommendations(
        sample_incident,
        sample_risk_result,
        sample_investigation_result,
    )

    print("=" * 65)
    print("RIGSHIELD AI - RESPONSE RULE ENGINE")
    print("=" * 65)

    print(f"Status: {result['status']}")
    print(f"Incident: {result['incident_id']}")
    print(f"Recommendations: {result['recommendation_count']}")

    print("\nTriggered Conditions:")

    for condition in result["triggered_conditions"]:
        print(f"- {condition}")

    print("\nSelected Actions:")

    for action in result["recommendations"]:
        print(
            f"- {action['action_id']} | "
            f"{action['priority']} | "
            f"{action['name']}"
        )

    print("\nHuman Review Required:", result["human_review_required"])
    print(
        "Autonomous Action Permitted:",
        result["autonomous_action_permitted"],
    )

    print("=" * 65)
