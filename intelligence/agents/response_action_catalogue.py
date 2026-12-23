
"""
RigShield AI - Response Action Catalogue
Version: 1.0.0

Purpose:
Stores predefined response actions that the Response Recommendation
Engine can select based on incident evidence and risk assessment.

Safety:
This catalogue recommends actions only. It does not execute actions
on PLCs, SCADA systems, or other industrial equipment.
"""

from copy import deepcopy


AGENT_NAME = "rigshield-response-action-catalogue"
CATALOGUE_VERSION = "1.0.0"


ACTION_CATALOGUE = {
    # ---------------------------------------------------------
    # 1. EVIDENCE PRESERVATION
    # ---------------------------------------------------------

    "ACT-001": {
        "name": "Preserve incident evidence",
        "category": "evidence_preservation",
        "description": (
            "Preserve the original incident alert, timestamps, "
            "logs, and supporting records."
        ),
        "trigger_conditions": [
            "incident_detected"
        ],
        "priority": "HIGH",
        "operational_impact": "LOW",
        "safety_considerations": [
            "Do not modify original source records.",
            "Follow approved evidence-handling procedures."
        ],
        "approval_required": False,
        "autonomous_execution_permitted": False
    },

    "ACT-002": {
        "name": "Collect relevant security logs",
        "category": "evidence_preservation",
        "description": (
            "Identify and preserve relevant authentication, "
            "network, and system logs."
        ),
        "trigger_conditions": [
            "security_logs_available"
        ],
        "priority": "HIGH",
        "operational_impact": "LOW",
        "safety_considerations": [
            "Use authorized read-only access.",
            "Avoid disrupting industrial services."
        ],
        "approval_required": True,
        "autonomous_execution_permitted": False
    },

    # ---------------------------------------------------------
    # 2. INVESTIGATION
    # ---------------------------------------------------------

    "ACT-003": {
        "name": "Verify command authorization",
        "category": "investigation",
        "description": (
            "Check approved access records, operator activity, "
            "and change or maintenance tickets."
        ),
        "trigger_conditions": [
            "authorization_status_unknown",
            "unauthorized_activity_suspected"
        ],
        "priority": "HIGH",
        "operational_impact": "LOW",
        "safety_considerations": [
            "Use approved identity and access records.",
            "Do not assume suspicious activity is unauthorized."
        ],
        "approval_required": False,
        "autonomous_execution_permitted": False
    },

    "ACT-004": {
        "name": "Review PLC configuration integrity",
        "category": "investigation",
        "description": (
            "Compare available PLC configuration records, "
            "integrity monitoring results, and approved changes."
        ),
        "trigger_conditions": [
            "integrity_impact_unknown",
            "unauthorized_modification_suspected"
        ],
        "priority": "HIGH",
        "operational_impact": "MEDIUM",
        "safety_considerations": [
            "Prefer approved read-only verification.",
            "Do not modify PLC logic or configuration."
        ],
        "approval_required": True,
        "autonomous_execution_permitted": False
    },

    "ACT-005": {
        "name": "Assess process and availability impact",
        "category": "investigation",
        "description": (
            "Review approved process telemetry, service-health "
            "records, and operator observations."
        ),
        "trigger_conditions": [
            "process_impact_unknown",
            "availability_impact_unknown"
        ],
        "priority": "HIGH",
        "operational_impact": "MEDIUM",
        "safety_considerations": [
            "Coordinate with authorized OT personnel.",
            "Do not change process operating conditions."
        ],
        "approval_required": True,
        "autonomous_execution_permitted": False
    },

    # ---------------------------------------------------------
    # 3. ESCALATION
    # ---------------------------------------------------------

    "ACT-006": {
        "name": "Notify OT security team",
        "category": "escalation",
        "description": (
            "Escalate the incident to the designated OT "
            "security or incident-response team."
        ),
        "trigger_conditions": [
            "severity_high",
            "severity_critical"
        ],
        "priority": "HIGH",
        "operational_impact": "LOW",
        "safety_considerations": [
            "Use the organization's approved escalation procedure."
        ],
        "approval_required": False,
        "autonomous_execution_permitted": False
    },

    "ACT-007": {
        "name": "Notify authorized OT operator",
        "category": "escalation",
        "description": (
            "Inform the authorized OT operator when the incident "
            "may affect industrial operations or safety."
        ),
        "trigger_conditions": [
            "process_impact_suspected",
            "availability_impact_suspected",
            "safety_concern_identified"
        ],
        "priority": "CRITICAL",
        "operational_impact": "LOW",
        "safety_considerations": [
            "Follow the approved operational communication process."
        ],
        "approval_required": False,
        "autonomous_execution_permitted": False
    },

    # ---------------------------------------------------------
    # 4. CONTAINMENT - HUMAN DECISION ONLY
    # ---------------------------------------------------------

    "ACT-008": {
        "name": "Evaluate containment options",
        "category": "containment",
        "description": (
            "Ask the authorized OT incident-response team to "
            "evaluate suitable containment options under "
            "approved operational and safety procedures."
        ),
        "trigger_conditions": [
            "severity_critical",
            "unauthorized_activity_confirmed"]        ,
        "priority": "CRITICAL",
        "operational_impact": "HIGH",
        "safety_considerations": [
            "Assess worker safety and physical process impact.",
            "Consider availability and equipment consequences.",
            "Obtain authorized OT operator approval.",
            "Never automatically isolate or shut down a PLC."
        ],
        "approval_required": True,
        "autonomous_execution_permitted": False
    }
}


def get_action(action_id):
    """
    Return a copy of an action using its ID.
    """
    action = ACTION_CATALOGUE.get(action_id)

    if action is None:
        return None

    return deepcopy(action)


def get_all_actions():
    """
    Return a copy of the complete action catalogue.
    """
    return deepcopy(ACTION_CATALOGUE)


def get_actions_by_category(category):
    """
    Return actions belonging to a specified category.
    """
    return {
        action_id: deepcopy(action)
        for action_id, action in ACTION_CATALOGUE.items()
        if action["category"] == category
    }


if __name__ == "__main__":
    print("=" * 60)
    print("RIGSHIELD AI - RESPONSE ACTION CATALOGUE")
    print("=" * 60)

    print(f"Version: {CATALOGUE_VERSION}")
    print(f"Total actions: {len(ACTION_CATALOGUE)}")

    for action_id, action in ACTION_CATALOGUE.items():
        print(
            f"{action_id} | {action['category']} | "
            f"{action['name']} | {action['priority']}"
        )

    print("=" * 60)
