import json
from pathlib import Path
from fastapi import HTTPException
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from backend.services.simulation_service import (
    start_simulation,
    stop_simulation,
    simulation_status
)

from backend.services.detection_service import (
    start_detection,
    stop_detection,
    detection_status
)

from backend.services.alert_service import (
    get_all_alerts,
    get_new_alerts,
    get_alert_by_id
)

from backend.services.investigation_services import (
    create_investigation,
    get_investigation,
    list_cases,
    get_case
)
app = FastAPI(
    title="RigShield AI",
    description="Industrial Cybersecurity Monitoring API",
    version="1.0"
)


# Allow React frontend to communicate with FastAPI
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)


@app.get("/")
def home():
    return {
        "message": "RigShield AI Backend is running"
    }


# Start simulation and detection
@app.post("/api/system/start")
def start_system():

    simulation_result = start_simulation()

    if simulation_result.get("status") == "failed":
        raise HTTPException(
            status_code=500,
            detail=simulation_result
        )

    try:
        detection_result = start_detection()

    except Exception as error:
        stop_simulation()

        raise HTTPException(
            status_code=500,
            detail=f"Detection startup failed: {error}"
        )

    return {
        "message": "RigShield AI system started",
        "simulation": simulation_result,
        "detection": detection_result
    }


# Stop simulation and detection
@app.post("/api/system/stop")
def stop_system():

    simulation_result = stop_simulation()
    detection_result = stop_detection()

    return {
        "message": "RigShield AI system stopped",
        "simulation": simulation_result,
        "detection": detection_result
    }


# Check system status
@app.get("/api/system/status")
def system_status():

    return {
        "simulation": simulation_status(),
        "detection": detection_status()
    }


# Get complete alert history
@app.get("/api/alerts/history")
def alert_history():

    return {
        "total_alerts": len(get_all_alerts()),
        "alerts": get_all_alerts()
    }


# Get only new alerts
@app.get("/api/alerts/new")
def new_alerts():

    alerts = get_new_alerts()

    return {
        "new_alerts": len(alerts),
        "alerts": alerts
    }


# Get a particular alert
@app.get("/api/alerts/{alert_id}")
def alert_details(alert_id: str):

    alert = get_alert_by_id(alert_id)

    if alert is None:
        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    return alert

# Start investigation for an alert
@app.post("/api/investigate/{alert_id}")
def investigate_alert(alert_id: str):

    try:
        result = create_investigation(alert_id)
        return result

    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# Get investigation result
@app.get("/api/investigations/{investigation_id}")
def get_investigation_result(investigation_id: str):

    result = get_investigation(investigation_id)

    if result is None:
        raise HTTPException(
            status_code=404,
            detail="Investigation not found"
        )

    return result


# List persisted investigation cases
@app.get("/api/cases")
def get_all_cases(status: str = "ALL"):

    try:
        cases = list_cases(status=status)
        return {
            "total_cases": len(cases),
            "cases": cases
        }

    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# Get a persisted investigation case by Case ID
@app.get("/api/cases/{case_id}")
def get_case_details(case_id: str):

    try:
        return get_case(case_id)

    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))

    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
@app.get("/api/telemetry/latest")
def get_latest_telemetry():

    file_path = Path(
        "data/simulated_logs/process_telemetry.jsonl"
    )

    if not file_path.exists():
        raise HTTPException(
            status_code=404,
            detail="Telemetry file not found"
        )

    with file_path.open("r", encoding="utf-8") as file:
        lines = file.readlines()

    if not lines:
        raise HTTPException(
            status_code=404,
            detail="No telemetry data available"
        )

    try:
        latest_data = json.loads(lines[-1])
        return latest_data

    except json.JSONDecodeError:
        raise HTTPException(
            status_code=500,
            detail="Invalid telemetry JSON"
        )

