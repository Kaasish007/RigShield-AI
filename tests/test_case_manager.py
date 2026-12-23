
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from intelligence.case_management.case_manager import CaseManager
from intelligence.case_management import case_storage


class CaseManagerTests(unittest.TestCase):

    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_directory.name)

        self.patches = [
            patch.object(case_storage, "CASE_ROOT", self.root),
            patch.object(case_storage, "ACTIVE_DIR", self.root / "active"),
            patch.object(case_storage, "CLOSED_DIR", self.root / "closed"),
        ]

        for item in self.patches:
            item.start()

        self.manager = CaseManager()

        self.incident = {
            "incident_id": "MANAGER-001",
            "observed_evidence": [
                "Unusual commands were sent to a PLC."
            ],
            "initial_hypotheses": [
                "Possible unauthorized activity."
            ],
            "unknowns": [
                "Authorization status is unknown."
            ],
        }

        self.evidence = {
            "incident_id": "MANAGER-001",
            "records": [],
        }

        self.pipeline = {
            "incident_id": "MANAGER-001",
            "risk_status": "success",
            "rag_status": "success",
            "investigation_status": "success",
            "response_status": "success",
            "human_review_required": True,
            "autonomous_action_permitted": False,
        }

        self.case = self.manager.create_case(
            self.incident,
            self.evidence,
            self.pipeline,
        )

        self.case_id = self.case["case_id"]

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()

        self.temp_directory.cleanup()

    def test_create_case(self):
        self.assertEqual(
            self.case["metadata"]["status"],
            "OPEN",
        )

        self.assertEqual(
            self.case["incident_id"],
            "MANAGER-001",
        )

    def test_retrieve_case(self):
        retrieved = self.manager.get_case(self.case_id)

        self.assertEqual(
            retrieved["case_id"],
            self.case_id,
        )

    def test_update_pipeline(self):
        updated = self.manager.update_case(
            self.case_id,
            {
                "pipeline": {
                    **self.pipeline,
                    "risk_status": "updated",
                }
            },
            "Updated risk assessment.",
        )

        self.assertEqual(
            updated["pipeline"]["risk_status"],
            "updated",
        )

        self.assertEqual(
            updated["audit_history"][-1]["event"],
            "CASE_UPDATED",
        )

    def test_update_cannot_change_identity(self):
        with self.assertRaises(ValueError):
            self.manager.update_case(
                self.case_id,
                {
                    "incident": {
                        **self.incident,
                        "incident_id": "CHANGED-ID",
                    }
                },
                "Invalid identity change.",
            )

    def test_protected_metadata_cannot_be_updated(self):
        with self.assertRaises(ValueError):
            self.manager.update_case(
                self.case_id,
                {
                    "metadata": {
                        "status": "CLOSED",
                    }
                },
                "Attempted metadata change.",
            )

    def test_add_audit_event(self):
        updated = self.manager.add_event(
            self.case_id,
            "ANALYST_REVIEWED",
            "Analyst reviewed the incident.",
        )

        self.assertEqual(
            updated["audit_history"][-1]["event"],
            "ANALYST_REVIEWED",
        )

    def test_close_case(self):
        closed = self.manager.close_case(
            self.case_id,
            "Investigation completed and case administratively closed.",
        )

        self.assertEqual(
            closed["metadata"]["status"],
            "CLOSED",
        )

        self.assertIsNotNone(
            closed["metadata"]["closed_at"],
        )

        self.assertTrue(
            (self.root / "closed" / f"{self.case_id}.json").exists()
        )

        self.assertFalse(
            (self.root / "active" / f"{self.case_id}.json").exists()
        )

    def test_reopen_case(self):
        self.manager.close_case(
            self.case_id,
            "Case closed for testing.",
        )

        reopened = self.manager.reopen_case(
            self.case_id,
            "New evidence requires further investigation.",
        )

        self.assertEqual(
            reopened["metadata"]["status"],
            "OPEN",
        )

        self.assertIsNone(
            reopened["metadata"]["closed_at"],
        )

        self.assertTrue(
            (self.root / "active" / f"{self.case_id}.json").exists()
        )

        self.assertFalse(
            (self.root / "closed" / f"{self.case_id}.json").exists()
        )

        self.assertEqual(
            reopened["audit_history"][-1]["event"],
            "CASE_REOPENED",
        )

    def test_closed_case_cannot_be_updated(self):
        self.manager.close_case(
            self.case_id,
            "Testing closure.",
        )

        with self.assertRaises(ValueError):
            self.manager.update_case(
                self.case_id,
                {"pipeline": self.pipeline},
                "Attempted update.",
            )

    def test_closed_case_cannot_be_closed_again(self):
        self.manager.close_case(
            self.case_id,
            "Testing closure.",
        )

        with self.assertRaises(ValueError):
            self.manager.close_case(
                self.case_id,
                "Attempted second closure.",
            )

    def test_list_active_and_closed_cases(self):
        active_cases = self.manager.list_cases("OPEN")

        self.assertEqual(len(active_cases), 1)

        self.manager.close_case(
            self.case_id,
            "Testing case listing.",
        )

        self.assertEqual(
            len(self.manager.list_cases("OPEN")),
            0,
        )

        self.assertEqual(
            len(self.manager.list_cases("CLOSED")),
            1,
        )

        self.assertEqual(
            len(self.manager.list_cases("ALL")),
            1,
        )

    def test_empty_closure_reason_rejected(self):
        with self.assertRaises(ValueError):
            self.manager.close_case(self.case_id, " ")

    def test_empty_reopening_reason_rejected(self):
        self.manager.close_case(
            self.case_id,
            "Testing closure.",
        )

        with self.assertRaises(ValueError):
            self.manager.reopen_case(self.case_id, " ")


if __name__ == "__main__":
    unittest.main()
