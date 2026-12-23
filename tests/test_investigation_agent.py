
import unittest
from copy import deepcopy

from intelligence.agents.investigation_agent import (
    investigate_incident,
    identify_evidence_gaps,
)


INCIDENT = {
    "incident_id": "SYN-INV-001",
    "observed_evidence": [
        "Unusual commands were sent to a PLC."
    ],
    "initial_hypotheses": [
        "The commands may represent unauthorized control activity."
    ],
    "unknowns": [
        "Authorization status is not yet verified.",
        "No PLC integrity assessment is available."
    ]
}

RISK_RESULT = {
    "status": "success",
    "risk_score": None,
    "coverage_percent": 20,
    "severity": {
        "category": "UNDETERMINED"
    },
    "missing_information": [
        "asset_criticality",
        "authorization_status",
        "integrity_impact",
        "availability_impact",
        "process_impact"
    ]
}

RAG_RESULT = {
    "status": "failed",
    "incident_id": "SYN-INV-001",
    "unknowns": [
        "Authorization status is not yet verified.",
        "No PLC integrity assessment is available."
    ],
    "confirmed_techniques": [],
    "technique_candidates": [],
    "investigation_recommendations": [
        {
            "recommendation": (
                "Preserve the original alert and available logs."
            ),
            "reason": "Observed evidence was supplied.",
            "human_approval_required": True,
            "autonomous_action": False
        }
    ],
    "retrieval_errors": {
        "embedding": "NameError: embedding_model is not defined",
        "mitre": None,
        "nist": None
    }
}


class TestInvestigationAgent(unittest.TestCase):

    def test_investigation_with_rag_failure(self):
        result = investigate_incident(
            INCIDENT,
            RISK_RESULT,
            RAG_RESULT
        )

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["incident_id"], "SYN-INV-001")
        self.assertGreater(len(result["evidence_gaps"]), 0)
        self.assertGreater(len(result["investigation_steps"]), 0)

        self.assertTrue(
            any(
                "RAG analysis status is 'failed'" in item
                for item in result["limitations"]
            )
        )

    def test_all_five_risk_gaps_are_identified(self):
        result = investigate_incident(
            INCIDENT,
            RISK_RESULT,
            RAG_RESULT
        )

        identified = {
            gap["gap_id"]
            for gap in result["evidence_gaps"]
        }

        expected = {
            "asset_criticality",
            "authorization_status",
            "integrity_impact",
            "availability_impact",
            "process_impact"
        }

        self.assertTrue(expected.issubset(identified))

    def test_rag_failure_does_not_confirm_techniques(self):
        result = investigate_incident(
            INCIDENT,
            RISK_RESULT,
            RAG_RESULT
        )

        self.assertEqual(
            result["rag_context"]["confirmed_techniques"],
            []
        )

    def test_hypotheses_remain_unconfirmed(self):
        result = investigate_incident(
            INCIDENT,
            RISK_RESULT,
            RAG_RESULT
        )

        self.assertEqual(
            result["hypotheses_not_confirmed"],
            INCIDENT["initial_hypotheses"]
        )

    def test_human_approval_is_required(self):
        result = investigate_incident(
            INCIDENT,
            RISK_RESULT,
            RAG_RESULT
        )

        self.assertTrue(result["human_review_required"])
        self.assertFalse(result["autonomous_action_permitted"])

        for step in result["investigation_steps"]:
            self.assertTrue(step["human_approval_required"])
            self.assertFalse(step["autonomous_action"])

    def test_original_inputs_are_not_modified(self):
        incident = deepcopy(INCIDENT)
        risk = deepcopy(RISK_RESULT)
        rag = deepcopy(RAG_RESULT)

        investigate_incident(incident, risk, rag)

        self.assertEqual(incident, INCIDENT)
        self.assertEqual(risk, RISK_RESULT)
        self.assertEqual(rag, RAG_RESULT)

    def test_risk_score_none_is_preserved(self):
        result = investigate_incident(
            INCIDENT,
            RISK_RESULT,
            RAG_RESULT
        )

        self.assertIsNone(result["risk_context"]["risk_score"])

    def test_missing_engine_outputs(self):
        result = investigate_incident(
            INCIDENT,
            None,
            None
        )

        self.assertEqual(result["status"], "partial")
        self.assertTrue(result["limitations"])
        self.assertTrue(result["human_review_required"])

    def test_invalid_incident_rejected(self):
        with self.assertRaises(ValueError):
            investigate_incident(
                {"incident_id": ""},
                RISK_RESULT,
                RAG_RESULT
            )

    def test_invalid_risk_input_rejected(self):
        with self.assertRaises(TypeError):
            investigate_incident(
                INCIDENT,
                [],
                RAG_RESULT
            )


if __name__ == "__main__":
    unittest.main()
