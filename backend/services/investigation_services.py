from uuid import uuid4
from datetime import datetime, timezone

from backend.services.alert_service import get_alert_by_id
from intelligence.case_management.case_manager import CaseManager
from intelligence.orchestration.graph import build_graph


investigations = {}
case_manager = CaseManager()

TELEMETRY_CAVEAT = "The cause has not yet been established."


def build_incident_from_alert(alert: dict) -> dict:
    """Convert a SECURITY, TELEMETRY, or legacy alert into LangGraph incident input."""

    detection_source = alert.get("detection_source")
    event_type = alert.get("event_type")
    source_ip = alert.get("source_ip")
    device_id = alert.get("device_id")
    severity = alert.get("severity")
    confidence = alert.get("confidence")
    reconstruction_error = alert.get("reconstruction_error")
    threshold = alert.get("threshold")
    timestamp = alert.get("timestamp")
    event_id = alert.get("event_id")
    description = alert.get("description")

    observed_evidence = []
    unknowns = []

    if detection_source:
        observed_evidence.append(f"Detection source: {detection_source}")
    else:
        unknowns.append(
            "Detection source was not recorded on this alert record."
        )

    if event_type:
        readable_event = str(event_type).replace("_", " ")
        observed_evidence.append(f"Event type: {readable_event}")

    if isinstance(description, str) and description.strip():
        clean_description = description.strip()
        if TELEMETRY_CAVEAT in clean_description:
            factual_part = clean_description.replace(
                TELEMETRY_CAVEAT, ""
            ).strip()
            if factual_part:
                observed_evidence.append(factual_part)
            unknowns.append(
                "The cause of the process telemetry anomaly has not yet "
                "been established."
            )
        else:
            observed_evidence.append(clean_description)

    if severity:
        observed_evidence.append(f"Detector alert severity: {severity}")

    if confidence is not None:
        observed_evidence.append(f"Detector confidence: {confidence}%")

    if reconstruction_error is not None:
        if threshold is not None:
            observed_evidence.append(
                f"Autoencoder reconstruction error: {reconstruction_error} "
                f"(threshold: {threshold})"
            )
        else:
            observed_evidence.append(
                f"Autoencoder reconstruction error: {reconstruction_error}"
            )

    if device_id:
        observed_evidence.append(f"Reported device ID: {device_id}")
    else:
        unknowns.append("Affected asset/device ID was not reported in the alert.")

    if source_ip:
        observed_evidence.append(f"Reported source IP: {source_ip}")

    if event_id:
        observed_evidence.append(f"Source event ID: {event_id}")

    if timestamp:
        observed_evidence.append(f"Alert event timestamp: {timestamp}")

    if detection_source == "TELEMETRY":
        initial_hypotheses = [
            "The unusual industrial process telemetry may indicate a "
            "process disturbance, equipment fault, sensor issue, or "
            "unauthorized control activity."
        ]
    else:
        initial_hypotheses = [
            "The observed security event may indicate unauthorized or "
            "anomalous activity and requires human verification."
        ]

    unknowns.extend([
        "Authorization status has not been verified.",
        "PLC configuration and logic integrity have not been verified.",
        "Asset availability and operational service impact have not been verified.",
        "Actual physical process impact has not been verified.",
        "Asset criticality classification was not included in the alert.",
    ])

    return {
        "incident_id": alert.get("alert_id") or str(uuid4()),
        "observed_evidence": observed_evidence,
        "initial_hypotheses": initial_hypotheses,
        "unknowns": unknowns,
    }


def _determine_overall_status(final_result: dict) -> str:
    """Derive overall investigation status from LangGraph stage statuses."""

    if final_result.get("validation") != "valid":
        return "FAILED"

    stage_statuses = [
        final_result.get("risk_status"),
        final_result.get("rag_status"),
        final_result.get("investigation_status"),
        final_result.get("response_status"),
    ]

    if all(status in {"error", "failed"} for status in stage_statuses):
        return "FAILED"

    if any(status != "success" for status in stage_statuses):
        return "PARTIAL"

    if final_result.get("case_status") == "error":
        return "PARTIAL"

    return "COMPLETED"


def create_investigation(alert_id):
    # Prevent duplicate alert processing if already investigated in memory
    for existing in investigations.values():
        if existing.get("alert_id") == alert_id:
            return existing

    # Step 1: Retrieve the alert
    alert = get_alert_by_id(alert_id)

    if alert is None:
        raise ValueError("Alert not found")

    # Step 2: Convert alert into graph-compatible incident input
    incident = build_incident_from_alert(alert)

    # Step 3: Build and invoke the LangGraph orchestration workflow
    # Phase 1 integration passes evidence=None until typed evidence
    # bundles are constructed from telemetry/inventory records.
    graph = build_graph()

    result = graph.invoke({
        "incident": incident,
        "evidence": None
    })

    final_result = result.get("final_result", result)

    # Step 4: Store investigation result (preserving existing API fields)
    investigation = {
        "investigation_id": str(uuid4()),
        "alert_id": alert_id,
        "case_id": final_result.get("case_id"),
        "case_status": final_result.get("case_status"),
        "status": _determine_overall_status(final_result),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "result": final_result
    }

    investigations[investigation["investigation_id"]] = investigation

    return investigation


def get_investigation(investigation_id):
    return investigations.get(investigation_id)


def list_cases(status: str = "ALL"):
    normalized = status.strip().upper()
    return case_manager.list_cases(status=normalized)


def get_case(case_id: str):
    return case_manager.get_case(case_id)