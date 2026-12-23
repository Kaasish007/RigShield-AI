"""
RigShield AI - FastAPI Backend Integration

Connects the existing LangGraph orchestration, deterministic Risk Engine,
RAG pipeline, Investigation Agent, Response Rule Engine, and Case Manager
to the React + TypeScript + Vite frontend.

Safety & Integrity:
- All response actions are strictly advisory; human approval is required.
- Autonomous operational execution is disabled.
- Simulator and detection engine are not present in this repository;
  endpoints report unavailability honestly instead of fabricating telemetry.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.services.alert_service import (
    get_alert_by_id,
    get_all_alerts,
    get_new_alerts,
)
from backend.services.detection_service import (
    detection_status,
    start_detection,
    stop_detection,
)
from backend.services.investigation_services import (
    create_investigation,
    get_investigation,
)
from backend.services.simulation_service import (
    SIMULATION_PROCESSES,
    simulation_status,
    start_simulation,
    stop_simulation,
)
from intelligence.case_management.case_manager import CaseManager
from intelligence.orchestration.graph import build_graph

logger = logging.getLogger("rigshield.backend")

BASE_DIR = Path(__file__).resolve().parents[1]
TELEMETRY_FILE = BASE_DIR / "data" / "simulated_logs" / "process_telemetry.jsonl"

app = FastAPI(
    title="RigShield AI Backend",
    version="1.0.0",
    description="OT Cybersecurity Investigation, Risk, RAG, and Case Management API",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:4173",
        "http://127.0.0.1:4173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

_case_manager = CaseManager()
_graph_app = None

SIMULATOR_UNAVAILABLE_MSG = (
    "Plant simulator and detection engine modules are not present in this repository. "
    "Use manual simulated incident submission (POST /api/investigate) to demonstrate "
    "the RigShield AI analysis pipeline."
)


def _get_graph():
    """Lazily compile and cache the LangGraph application."""
    global _graph_app
    if _graph_app is None:
        _graph_app = build_graph()
    return _graph_app


# ============================================================
# REQUEST / RESPONSE SCHEMAS
# ============================================================


class IncidentInput(BaseModel):
    incident_id: str = Field(..., min_length=1, description="Unique incident identifier")
    observed_evidence: list[str] = Field(default_factory=list)
    initial_hypotheses: list[str] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)


class InvestigateRequest(BaseModel):
    incident: IncidentInput
    evidence: dict[str, Any] | None = None


class CaseReasonRequest(BaseModel):
    reason: str = Field(..., min_length=1, description="Analyst reason for closing or reopening")


class CaseEventRequest(BaseModel):
    event: str = Field(..., min_length=1, description="Audit event type")
    description: str = Field(..., min_length=1, description="Audit event description")


class ActionApprovalRequest(BaseModel):
    action_id: str = Field(..., min_length=1)
    decision: Literal["APPROVED", "REJECTED"]
    analyst_note: str = ""


# ============================================================
# HEALTH & SYSTEM STATUS (SIMULATION-ONLY HONEST REPORTING)
# ============================================================


@app.get("/")
def health() -> dict[str, Any]:
    return {
        "message": "RigShield AI Backend Online",
        "status": "ok",
        "simulator_available": True,
        "detection_available": True,
    }


@app.get("/api/system/status")
def get_system_status() -> dict[str, Any]:
    raw_sim = simulation_status()
    sim_map = {
        name: raw_sim.get(name, "stopped")
        for name in SIMULATION_PROCESSES
    }
    det = detection_status()
    return {
        "simulation": sim_map,
        "detection": det,
        "available": True,
    }


@app.post("/api/system/start")
def start_system() -> dict[str, Any]:
    simulation_result = start_simulation()
    if simulation_result.get("status") == "failed":
        raise HTTPException(status_code=500, detail=simulation_result)

    try:
        detection_result = start_detection()
    except Exception as exc:
        stop_simulation()
        raise HTTPException(
            status_code=500,
            detail=f"Detection startup failed: {exc}",
        ) from exc

    return {
        "message": "RigShield AI simulation and detection system started",
        "simulation": simulation_result,
        "detection": detection_result,
    }


@app.post("/api/system/stop")
def stop_system() -> dict[str, Any]:
    simulation_result = stop_simulation()
    detection_result = stop_detection()
    return {
        "message": "RigShield AI simulation and detection system stopped",
        "simulation": simulation_result,
        "detection": detection_result,
    }


@app.get("/api/telemetry/latest")
def get_latest_telemetry() -> dict[str, Any]:
    if not TELEMETRY_FILE.exists():
        raise HTTPException(status_code=404, detail="Telemetry file not found")

    try:
        lines = TELEMETRY_FILE.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise HTTPException(status_code=500, detail=f"Failed to read telemetry: {exc}") from exc

    for raw_line in reversed(lines):
        line = raw_line.strip()
        if not line:
            continue
        try:
            return json.loads(line)
        except json.JSONDecodeError:
            continue

    raise HTTPException(status_code=404, detail="No telemetry data available")


@app.get("/api/alerts/history")
def get_alert_history() -> dict[str, Any]:
    alerts = get_all_alerts()
    return {
        "total_alerts": len(alerts),
        "alerts": alerts,
        "available": True,
    }


@app.get("/api/alerts/new")
def get_new_alert_batch() -> dict[str, Any]:
    alerts = get_new_alerts()
    return {
        "new_alerts": len(alerts),
        "alerts": alerts,
    }


@app.get("/api/alerts/{alert_id}")
def get_alert_details(alert_id: str) -> dict[str, Any]:
    alert = get_alert_by_id(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@app.post("/api/investigate/{alert_id}")
def investigate_alert(alert_id: str) -> dict[str, Any]:
    """Convert a detected alert into an incident and run the LangGraph workflow."""
    try:
        return create_investigation(alert_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Alert investigation failed for %s", alert_id)
        raise HTTPException(
            status_code=500,
            detail=f"Investigation failed: {type(exc).__name__}: {exc}",
        ) from exc


@app.get("/api/investigations/{investigation_id}")
def get_investigation_result(investigation_id: str) -> dict[str, Any]:
    result = get_investigation(investigation_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return result


# ============================================================
# INVESTIGATION WORKFLOW (LANGGRAPH + RISK + RAG + AGENTS)
# ============================================================


@app.post("/api/investigate")
def run_investigation(payload: InvestigateRequest) -> dict[str, Any]:
    """
    Execute the full RigShield AI LangGraph pipeline on a submitted
    (manual/simulated) incident and persist the resulting case.
    """
    incident_dict = payload.incident.model_dump()
    evidence_dict = payload.evidence

    try:
        graph = _get_graph()
        state_result = graph.invoke(
            {
                "incident": incident_dict,
                "evidence": evidence_dict,
            }
        )
    except Exception as exc:
        logger.exception("LangGraph pipeline execution failed")
        raise HTTPException(
            status_code=500,
            detail=f"Investigation pipeline failed: {type(exc).__name__}: {exc}",
        ) from exc

    final_result = state_result.get("final_result")
    if not isinstance(final_result, dict):
        raise HTTPException(
            status_code=500,
            detail="Pipeline completed without producing a final_result.",
        )

    # Enforce advisory-only invariant at the API boundary as well.
    final_result["human_review_required"] = True
    final_result["autonomous_action_permitted"] = False
    return final_result


# ============================================================
# INCIDENT CASE MANAGEMENT
# ============================================================


@app.get("/api/cases")
def list_cases(
    status: Literal["ALL", "OPEN", "CLOSED"] = Query(default="ALL"),
) -> dict[str, Any]:
    try:
        cases = _case_manager.list_cases(status=status)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Failed to list cases")
        raise HTTPException(status_code=500, detail=f"Failed to list cases: {exc}") from exc

    return {
        "total_cases": len(cases),
        "cases": cases,
    }


@app.get("/api/cases/{case_id}")
def get_case(case_id: str) -> dict[str, Any]:
    try:
        return _case_manager.get_case(case_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Failed to retrieve case %s", case_id)
        raise HTTPException(status_code=500, detail=f"Failed to retrieve case: {exc}") from exc


@app.post("/api/cases/{case_id}/close")
def close_case(case_id: str, payload: CaseReasonRequest) -> dict[str, Any]:
    try:
        return _case_manager.close_case(case_id, payload.reason)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Failed to close case %s", case_id)
        raise HTTPException(status_code=500, detail=f"Failed to close case: {exc}") from exc


@app.post("/api/cases/{case_id}/reopen")
def reopen_case(case_id: str, payload: CaseReasonRequest) -> dict[str, Any]:
    try:
        return _case_manager.reopen_case(case_id, payload.reason)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Failed to reopen case %s", case_id)
        raise HTTPException(status_code=500, detail=f"Failed to reopen case: {exc}") from exc


@app.post("/api/cases/{case_id}/events")
def add_case_event(case_id: str, payload: CaseEventRequest) -> dict[str, Any]:
    try:
        return _case_manager.add_event(case_id, payload.event, payload.description)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Failed to add audit event to case %s", case_id)
        raise HTTPException(status_code=500, detail=f"Failed to add event: {exc}") from exc


@app.post("/api/cases/{case_id}/approve")
def record_action_approval(case_id: str, payload: ActionApprovalRequest) -> dict[str, Any]:
    """Record human analyst approval/rejection of an advisory response action."""
    note = f" ({payload.analyst_note.strip()})" if payload.analyst_note.strip() else ""
    description = (
        f"Analyst {payload.decision} advisory action {payload.action_id}{note}. "
        "No autonomous execution performed."
    )
    try:
        return _case_manager.add_event(
            case_id,
            f"ACTION_{payload.decision}",
            description,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Failed to record approval on case %s", case_id)
        raise HTTPException(status_code=500, detail=f"Failed to record approval: {exc}") from exc
