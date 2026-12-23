
import unittest

from intelligence.agents.response_rule_engine import (
    generate_recommendations,
    build_conditions,
    select_actions,
)


class TestResponseRuleEngine(unittest.TestCase):

    def setUp(self):
        self.incident = {
            "incident_id": "SYN-001",
        }

        self.risk_result = {
            "severity": "CRITICAL",
        }

        self.investigation_result = {
            "evidence_gaps": [
                {"gap_id": "authorization_status"},
                {"gap_id": "integrity_impact"},
            ],
        }

    def run_engine(self, incident=None, risk=None, investigation=None):
        return generate_recommendations(
            incident if incident is not None else self.incident,
            risk if risk is not None else self.risk_result,
            investigation if investigation is not None
            else self.investigation_result,
        )

    def get_action_ids(self, result):
        return {
            action["action_id"]
            for action in result["recommendations"]
        }

    def test_critical_severity_selects_critical_actions(self):
        result = self.run_engine()

        self.assertEqual(result["status"], "success")
        self.assertIn("ACT-008", self.get_action_ids(result))
        self.assertIn("ACT-006", self.get_action_ids(result))

    def test_high_severity_selects_high_actions(self):
        result = self.run_engine(
            risk={"severity": "HIGH"},
            investigation={"evidence_gaps": []},
        )

        action_ids = self.get_action_ids(result)

        self.assertIn("ACT-006", action_ids)
        self.assertNotIn("ACT-008", action_ids)

    def test_unknown_authorization_selects_verification(self):
        result = self.run_engine(
            risk={"severity": "LOW"},
            investigation={
                "evidence_gaps": [
                    {"gap_id": "authorization_status"}
                ]
            },
        )

        self.assertIn("ACT-003", self.get_action_ids(result))

    def test_unknown_integrity_selects_plc_review(self):
        result = self.run_engine(
            risk={"severity": "LOW"},
            investigation={
                "evidence_gaps": [
                    {"gap_id": "integrity_impact"}
                ]
            },
        )

        self.assertIn("ACT-004", self.get_action_ids(result))

    def test_incident_detection_selects_evidence_preservation(self):
        result = self.run_engine(
            risk={"severity": "LOW"},
            investigation={"evidence_gaps": []},
        )

        self.assertIn("ACT-001", self.get_action_ids(result))

    def test_duplicate_conditions_do_not_duplicate_actions(self):
        conditions = {
            "incident_detected",
            "incident_detected",
            "severity_critical",
        }

        actions = select_actions(conditions)
        action_ids = [action["action_id"] for action in actions]

        self.assertEqual(len(action_ids), len(set(action_ids)))

    def test_invalid_incident_is_rejected(self):
        result = self.run_engine(incident={})

        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["recommendations"], [])

    def test_invalid_risk_input_is_rejected(self):
        result = self.run_engine(risk=None)

        # None uses the default in this test helper, so test directly.
        result = generate_recommendations(
            self.incident,
            None,
            self.investigation_result,
        )

        self.assertEqual(result["status"], "failed")

    def test_invalid_investigation_input_is_rejected(self):
        result = generate_recommendations(
            self.incident,
            self.risk_result,
            None,
        )

        self.assertEqual(result["status"], "failed")

    def test_unknown_evidence_does_not_confirm_attack(self):
        result = self.run_engine()

        conditions = result["triggered_conditions"]

        self.assertIn("authorization_status_unknown", conditions)
        self.assertNotIn("unauthorized_activity_confirmed", conditions)

    def test_recommendations_are_sorted_by_priority(self):
        result = self.run_engine()

        priorities = [
            action["priority"]
            for action in result["recommendations"]
        ]

        priority_rank = {
            "CRITICAL": 1,
            "HIGH": 2,
            "MEDIUM": 3,
            "LOW": 4,
        }

        ranks = [priority_rank[p] for p in priorities]

        self.assertEqual(ranks, sorted(ranks))

    def test_human_review_is_always_required(self):
        result = self.run_engine()

        self.assertTrue(result["human_review_required"])

    def test_autonomous_execution_is_disabled(self):
        result = self.run_engine()

        self.assertFalse(result["autonomous_action_permitted"])

        for action in result["recommendations"]:
            self.assertFalse(
                action["autonomous_execution_permitted"]
            )


if __name__ == "__main__":
    unittest.main()
