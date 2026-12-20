from uuid import uuid4
from datetime import datetime, timezone

from backend.services.alert_service import get_alert_by_id
from intelligence.agents.graph import build_graph


investigations = {}


def create_investigation(alert_id):
    # Step 1: Retrieve the alert
    alert = get_alert_by_id(alert_id)

    if alert is None:
        raise ValueError("Alert not found")

    # Step 2: Convert alert into graph-compatible incident input
    incident = {
        "incident_id": alert.get("alert_id", str(uuid4())),

        "observed_evidence": [
            f"Detection source: {alert.get('detection_source', 'Unknown')}",
            f"Event type: {alert.get('event_type', 'Unknown')}",
            f"Description: {alert.get('description', 'No description')}",
            f"Severity: {alert.get('severity', 'Unknown')}",
            f"Confidence: {alert.get('confidence', 'Unknown')}",
        ],

        "initial_hypotheses": [
            "The observed activity may indicate a cybersecurity threat "
            "and requires further investigation."
        ],

        "unknowns": [
            "Whether the activity represents a confirmed attack",
            "Whether the industrial process was affected",
            "Whether additional evidence is required"
        ]
    }

    # Step 3: Build and invoke the existing LangGraph
    graph = build_graph()

    result = graph.invoke({
        "incident": incident,
        "evidence": alert
    })

    # Step 4: Store investigation result
    investigation = {
        "investigation_id": str(uuid4()),
        "alert_id": alert_id,
        "status": "COMPLETED",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "result": result.get("final_result", result)
    }

    investigations[investigation["investigation_id"]] = investigation

    return investigation


def get_investigation(investigation_id):
    return investigations.get(investigation_id)