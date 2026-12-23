"""Integration tests for RigShield AI FastAPI backend (backend/main.py)."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.main import app
from intelligence.case_management import case_storage


class BackendApiIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_health_endpoint(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["status"], "ok")
        self.assertFalse(body["simulator_available"])
        self.assertFalse(body["detection_available"])

    def test_system_status_reports_unavailable_honestly(self):
        res = self.client.get("/api/system/status")
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertFalse(body["available"])
        self.assertEqual(body["detection"]["status"], "unavailable")
        for state in body["simulation"].values():
            self.assertEqual(state, "unavailable")

    def test_start_stop_and_telemetry_return_503_when_simulator_absent(self):
        self.assertEqual(self.client.post("/api/system/start").status_code, 503)
        self.assertEqual(self.client.post("/api/system/stop").status_code, 503)
        self.assertEqual(self.client.get("/api/telemetry/latest").status_code, 503)

    def test_alerts_history_reports_unavailable_honestly(self):
        res = self.client.get("/api/alerts/history")
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["total_alerts"], 0)
        self.assertEqual(body["alerts"], [])
        self.assertFalse(body["available"])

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

                # Retrieve created case
                get_res = self.client.get(f"/api/cases/{case_id}")
                self.assertEqual(get_res.status_code, 200)
                case_data = get_res.json()
                self.assertEqual(case_data["case_id"], case_id)
                self.assertEqual(case_data["metadata"]["status"], "OPEN")

                # Record human approval event
                app_res = self.client.post(
                    f"/api/cases/{case_id}/approve",
                    json={"action_id": "ACT-001", "decision": "APPROVED", "analyst_note": "Verified ticket"},
                )
                self.assertEqual(app_res.status_code, 200)
                self.assertTrue(
                    any(e["event"] == "ACTION_APPROVED" for e in app_res.json()["audit_history"])
                )

                # Close and reopen case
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
