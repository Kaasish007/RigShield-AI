"""Integration tests for RigShield AI FastAPI backend, simulator, and detection pipeline."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import joblib
import numpy as np
from fastapi.testclient import TestClient

from backend.main import app
from backend.services.investigation_services import (
    build_incident_from_alert,
    create_investigation,
    investigations,
)
from detection.alert_manager import create_alert
from detection.predict import predict_event
from intelligence.case_management import case_storage


class BackendApiIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_health_endpoint(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["status"], "ok")
        self.assertTrue(body["simulator_available"])
        self.assertTrue(body["detection_available"])

    def test_system_status_reports_all_simulation_processes(self):
        res = self.client.get("/api/system/status")
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertTrue(body["available"])
        self.assertIn("status", body["detection"])
        for key in ("plc_server", "sensor_publisher", "scada_client", "attack_simulator"):
            self.assertIn(key, body["simulation"])

    def test_telemetry_latest_returns_valid_reading(self):
        res = self.client.get("/api/telemetry/latest")
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["event_type"], "process_telemetry")
        self.assertIn("temperature", body)
        self.assertIn("pressure", body)
        self.assertIn("voltage", body)

    def test_alerts_history_endpoint(self):
        res = self.client.get("/api/alerts/history")
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertTrue(body["available"])
        self.assertIn("total_alerts", body)
        self.assertIsInstance(body["alerts"], list)

    def test_normal_and_abnormal_detection_and_alert_generation(self):
        # 1. Random Forest normal vs. suspicious Modbus event
        normal_rf = predict_event({
            "source_ip": "192.0.2.20",
            "request_count": 10,
            "operation": "READ",
            "register_address": 0,
        })
        self.assertEqual(normal_rf["prediction"], "Normal")

        suspicious_rf = predict_event({
            "source_ip": "192.0.2.50",
            "request_count": 150,
            "operation": "WRITE",
            "register_address": 0,
        })
        self.assertEqual(suspicious_rf["prediction"], "Suspicious")

        # 2. Autoencoder normal vs. abnormal telemetry
        ae = joblib.load("detection/models/process_autoencoder.pkl")
        X = ae["scaler"].transform(np.array([[75.0, 110.0, 415.0], [135.0, 165.0, 450.0]]))
        rec = ae["model"].predict(X)
        errors = np.mean(np.square(X - rec), axis=1)
        self.assertLess(errors[0], errors[1])

        # 3. Alert generation from predictions
        sec_alert = create_alert({
            "event_id": "EVT-SEC-1",
            "timestamp": "2026-12-23T09:00:00+00:00",
            "event_type": "suspicious_modbus_write",
            "source_ip": "192.0.2.50",
            "prediction": "Suspicious",
            "confidence": suspicious_rf["confidence"],
        }, "SECURITY")
        self.assertIsNotNone(sec_alert)
        self.assertEqual(sec_alert["severity"], "HIGH")

        normal_alert = create_alert({
            "event_id": "EVT-NORM-1",
            "prediction": "Normal",
        }, "SECURITY")
        self.assertIsNone(normal_alert)

        tel_alert = create_alert({
            "event_id": "EVT-TEL-1",
            "timestamp": "2026-12-23T09:00:05+00:00",
            "event_type": "process_anomaly",
            "device_id": "PLC_01",
            "prediction": "POTENTIAL_ANOMALY",
            "reconstruction_error": float(errors[1]),
            "threshold": 1.0,
        }, "TELEMETRY")
        self.assertIsNotNone(tel_alert)
        self.assertEqual(tel_alert["detection_source"], "TELEMETRY")

        # 4. Alert-to-incident conversion preserves unknowns & caveats
        incident = build_incident_from_alert(tel_alert)
        self.assertEqual(incident["incident_id"], tel_alert["alert_id"])
        self.assertTrue(any("not yet been established" in u for u in incident["unknowns"]))

    def test_abnormal_process_reading_remains_in_telemetry_pipeline_only(self):
        from detection.run_detection import SUPPORTED_EVENTS

        self.assertNotIn("abnormal_process_reading", SUPPORTED_EVENTS)
        self.assertEqual(
            SUPPORTED_EVENTS,
            {
                "normal_modbus_read",
                "unauthorized_device_connection",
                "suspicious_modbus_write",
                "unusual_communication_frequency",
            },
        )

    def test_duplicate_alert_investigation_is_prevented(self):
        fake_alert = {
            "alert_id": "ALERT-DUP-TEST-001",
            "event_id": "EVT-DUP-1",
            "timestamp": "2026-12-23T09:00:00+00:00",
            "event_type": "suspicious_modbus_write",
            "detection_source": "SECURITY",
            "source_ip": "192.0.2.50",
            "severity": "HIGH",
            "confidence": 100.0,
            "description": "The Random Forest model classified this security event as suspicious.",
        }
        investigations.clear()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            with (
                patch.object(case_storage, "CASE_ROOT", tmp_root),
                patch.object(case_storage, "ACTIVE_DIR", tmp_root / "active"),
                patch.object(case_storage, "CLOSED_DIR", tmp_root / "closed"),
                patch("backend.services.investigation_services.get_alert_by_id", return_value=fake_alert),
                patch("intelligence.rag.rag_pipeline.run_rag_pipeline", return_value={"status": "skipped", "error": None}),
            ):
                first = create_investigation("ALERT-DUP-TEST-001")
                second = create_investigation("ALERT-DUP-TEST-001")
                self.assertEqual(first["investigation_id"], second["investigation_id"])
                self.assertEqual(first["case_id"], second["case_id"])

    def test_list_cases_and_invalid_case_id(self):
        res = self.client.get("/api/cases?status=ALL")
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertIn("total_cases", body)
        self.assertIsInstance(body["cases"], list)

        bad_res = self.client.get("/api/cases/INVALID-ID")
        self.assertEqual(bad_res.status_code, 400)

        missing_res = self.client.get("/api/cases/CASE-00000000000000000000000000000000")
        self.assertEqual(missing_res.status_code, 404)

    def test_investigate_and_case_lifecycle_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            active_dir = tmp_root / "active"
            closed_dir = tmp_root / "closed"

            def fake_rag(incident):
                return {
                    "status": "success",
                    "llm_status": "skipped",
                    "error": None,
                    "retrieved_sources": ["MITRE ICS: T0855"],
                    "technique_candidates": [
                        {
                            "technique_id": "T0855",
                            "name": "Unauthorized Command Message",
                            "url": "https://attack.mitre.org/techniques/T0855/",
                        }
                    ],
                    "nist_passages": [{"page": 42, "excerpt": "Verify command authorization."}],
                    "nist_context": {"summary": "Verify command authorization.", "summary_status": "ok"},
                }

            with (
                patch.object(case_storage, "CASE_ROOT", tmp_root),
                patch.object(case_storage, "ACTIVE_DIR", active_dir),
                patch.object(case_storage, "CLOSED_DIR", closed_dir),
                patch("intelligence.rag.rag_pipeline.run_rag_pipeline", side_effect=fake_rag),
            ):
                payload = {
                    "incident": {
                        "incident_id": "API-E2E-001",
                        "observed_evidence": [
                            "Unusual Modbus write commands were sent to PLC-01."
                        ],
                        "initial_hypotheses": [
                            "Commands may be unauthorized."
                        ],
                        "unknowns": [
                            "Authorization status is not yet verified."
                        ],
                    },
                    "evidence": None,
                }
                inv_res = self.client.post("/api/investigate", json=payload)
                self.assertEqual(inv_res.status_code, 200)
                body = inv_res.json()
                self.assertEqual(body["incident_id"], "API-E2E-001")
                self.assertTrue(body["human_review_required"])
                self.assertFalse(body["autonomous_action_permitted"])
                case_id = body["case_id"]
                self.assertIsNotNone(case_id)

                get_res = self.client.get(f"/api/cases/{case_id}")
                self.assertEqual(get_res.status_code, 200)
                case_data = get_res.json()
                self.assertEqual(case_data["case_id"], case_id)
                self.assertEqual(case_data["metadata"]["status"], "OPEN")

                app_res = self.client.post(
                    f"/api/cases/{case_id}/approve",
                    json={"action_id": "ACT-001", "decision": "APPROVED", "analyst_note": "Verified ticket"},
                )
                self.assertEqual(app_res.status_code, 200)
                self.assertTrue(
                    any(e["event"] == "ACTION_APPROVED" for e in app_res.json()["audit_history"])
                )

                close_res = self.client.post(
                    f"/api/cases/{case_id}/close",
                    json={"reason": "Investigation complete"},
                )
                self.assertEqual(close_res.status_code, 200)
                self.assertEqual(close_res.json()["metadata"]["status"], "CLOSED")

                reopen_res = self.client.post(
                    f"/api/cases/{case_id}/reopen",
                    json={"reason": "Follow-up audit"},
                )
                self.assertEqual(reopen_res.status_code, 200)
                self.assertEqual(reopen_res.json()["metadata"]["status"], "OPEN")


if __name__ == "__main__":
    unittest.main()
