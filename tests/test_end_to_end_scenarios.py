
"""Six synthetic end-to-end scenarios for RigShield AI.

Tests the real LangGraph, Risk Engine, Investigation Agent and
Response Recommendation Agent.

RAG is mocked at its service boundary because its retrieval
and LLM components have separate tests.
"""

import unittest
from unittest.mock import patch

from intelligence.orchestration.graph import build_graph


# =========================================================
# 1. COMMON SYNTHETIC EVIDENCE
# =========================================================

def stamp(minute):
    return f"2026-01-10T10:{minute:02d}:00+00:00"


def record(record_id, kind, **fields):
    base = {
        "record_id": record_id,
        "type": kind,
        "source": "synthetic_test",
        "asset_id": "PLC-01",
    }

    if kind in ("change_ticket", "log_coverage"):
        base.update(
            window_start=stamp(0),
            window_end=stamp(59),
        )
    elif kind not in ("asset", "process_threshold"):
        base["timestamp"] = stamp(10)

    return {**base, **fields}


def evidence_bundle(incident_id, *records):
    return {
        "incident_id": incident_id,
        "affected_asset_id": "PLC-01",
        "incident_window": {
            "start": stamp(0),
            "end": stamp(59),
        },
        "records": list(records),
    }


def asset(criticality="high"):
    return record(
        "AS1",
        "asset",
        criticality=criticality,
    )


def access(decision="allowed"):
    return record(
        "A1",
        "access_log",
        principal="eng1",
        action="download",
        access_decision=decision,
    )


def ticket(status="approved"):
    return record(
        "T1",
        "change_ticket",
        status=status,
        approved_principals=["eng1"],
        approved_actions=["download"],
    )


def coverage():
    return record(
        "C1",
        "log_coverage",
        log="access_log",
        complete=True,
    )


def integrity(modified):
    return record(
        "I1",
        "integrity_check",
        object="logic",
        modified=modified,
    )


def service(state):
    return record(
        "S1",
        "service_status",
        service="heartbeat",
        status=state,
    )


def threshold():
    return record(
        "L1",
        "process_threshold",
        metric="pressure",
        high=80,
        safety_high=100,
    )


def telemetry(value):
    return record(
        "P1",
        "process_telemetry",
        metric="pressure",
        value=value,
    )


# =========================================================
# 2. INCIDENT FACTORY
# =========================================================

def make_incident(incident_id, observed, hypotheses, unknowns):
    return {
        "incident_id": incident_id,
        "observed_evidence": list(observed),
        "initial_hypotheses": list(hypotheses),
        "unknowns": list(unknowns),
    }


# =========================================================
# 3. CONTROLLED RAG RESULT
# =========================================================

def fake_rag_pipeline(incident):
    """Return controlled RAG output for graph testing."""

    return {
        "status": "success",
        "incident_id": incident["incident_id"],
        "observed_evidence": incident.get(
            "observed_evidence", []
        ),
        "initial_hypotheses": incident.get(
            "initial_hypotheses", []
        ),
        "unknowns": incident.get("unknowns", []),
        "confirmed_techniques": [],
        "technique_candidates": [],
        "investigation_recommendations": [],
        "retrieval_errors": {
            "embedding": None,
            "mitre": None,
            "nist": None,
        },
    }


# =========================================================
# 4. END-TO-END TESTS
# =========================================================

class EndToEndScenarioTests(unittest.TestCase):

    def execute_scenario(self, incident, evidence):
        """Execute the actual LangGraph with controlled RAG output."""

        app = build_graph()

        with patch(
            "intelligence.rag.rag_pipeline.run_rag_pipeline",
            side_effect=fake_rag_pipeline,
        ):
            result = app.invoke({
                "incident": incident,
                "evidence": evidence,
            })

        # Validate graph node statuses
        self.assertEqual(
            result["risk_status"],
            "success",
            f"Risk failed: {result.get('risk_error')}",
        )

        self.assertEqual(
            result["rag_status"],
            "success",
            f"RAG failed: {result.get('rag_error')}",
        )

        self.assertEqual(
            result["investigation_status"],
            "success",
            f"Investigation failed: "
            f"{result.get('investigation_error')}",
        )

        self.assertEqual(
            result["response_status"],
            "success",
            f"Response failed: {result.get('response_error')}",
        )

        # Validate result structures
        self.assertIsInstance(result["risk_result"], dict)
        self.assertIsInstance(result["rag_result"], dict)
        self.assertIsInstance(
            result["investigation_result"], dict
        )
        self.assertIsInstance(
            result["response_result"], dict
        )

        # Validate safety restrictions
        self.assertTrue(
            result["response_result"]["human_review_required"]
        )

        self.assertFalse(
            result["response_result"][
                "autonomous_action_permitted"
            ]
        )

        return result

    # =====================================================
    # S01: NORMAL PLC OPERATION
    # =====================================================

    def test_s01_normal_plc_operation(self):

        incident_id = "E2E-S01"

        incident = make_incident(
            incident_id,
            observed=[
                "PLC heartbeat service is operating normally.",
                "Pressure telemetry is within the configured "
                "operating range.",
            ],
            hypotheses=[],
            unknowns=[],
        )

        evidence = evidence_bundle(
            incident_id,
            asset(),
            access("allowed"),
            ticket("approved"),
            coverage(),
            integrity(False),
            service("up"),
            threshold(),
            telemetry(50),
        )

        result = self.execute_scenario(incident, evidence)

        risk = result["risk_result"]

        authorization = next(
            item
            for item in risk["score_breakdown"]
            if item["factor"] == "authorization_status"
        )

        self.assertEqual(
            authorization["value"],
            "authorized",
        )

        self.assertNotIn(
            "ESC-AVAILABILITY",
            risk["triggered_rules"],
        )

    # =====================================================
    # S02: SUSPICIOUS BUT AUTHORIZED ACTIVITY
    # =====================================================

    def test_s02_suspicious_but_authorized_activity(self):

        incident_id = "E2E-S02"

        incident = make_incident(
            incident_id,
            observed=[
                "Unusual commands were sent to a PLC.",
            ],
            hypotheses=[
                "The unusual commands may indicate "
                "unauthorized activity.",
            ],
            unknowns=[
                "Whether the unusual command pattern "
                "requires further review.",
            ],
        )

        evidence = evidence_bundle(
            incident_id,
            asset(),
            access("allowed"),
            ticket("approved"),
            coverage(),
        )

        result = self.execute_scenario(incident, evidence)

        risk = result["risk_result"]

        authorization = next(
            item
            for item in risk["score_breakdown"]
            if item["factor"] == "authorization_status"
        )

        self.assertEqual(
            authorization["value"],
            "authorized",
        )

        self.assertNotIn(
            "ESC-UNAUTH-MODIFY",
            risk["triggered_rules"],
        )

    # =====================================================
    # S03: UNAUTHORIZED PLC COMMANDS
    # =====================================================

    def test_s03_unauthorized_plc_commands(self):

        incident_id = "E2E-S03"

        incident = make_incident(
            incident_id,
            observed=[
                "Unusual commands were sent to a PLC.",
                "The access log records a denied command.",
            ],
            hypotheses=[
                "The command activity may represent "
                "unauthorized access.",
            ],
            unknowns=[
                "Whether the activity caused a physical "
                "process impact.",
            ],
        )

        evidence = evidence_bundle(
            incident_id,
            asset(),
            access("denied"),
            ticket("rejected"),
        )

        result = self.execute_scenario(incident, evidence)

        risk = result["risk_result"]

        authorization = next(
            item
            for item in risk["score_breakdown"]
            if item["factor"] == "authorization_status"
        )

        # Verify that unauthorized access was identified.
        self.assertEqual(
            authorization["value"],
            "unauthorized",
        )

        # No PLC logic modification was established here.
        # Therefore, unauthorized modification escalation
        # must not be triggered.
        self.assertNotIn(
            "ESC-UNAUTH-MODIFY",
            risk["triggered_rules"],
        )

    # =====================================================
    # S04: PLC CONFIGURATION TAMPERING
    # =====================================================

    def test_s04_plc_configuration_tampering(self):

        incident_id = "E2E-S04"

        incident = make_incident(
            incident_id,
            observed=[
                "The PLC logic was modified.",
                "Change records show the modification "
                "was not authorized.",
            ],
            hypotheses=[
                "The configuration modification may "
                "be unauthorized.",
            ],
            unknowns=[
                "Whether the modified logic affected "
                "the physical process.",
            ],
        )

        evidence = evidence_bundle(
            incident_id,
            asset(),
            integrity(True),
        )

        result = self.execute_scenario(incident, evidence)

        risk = result["risk_result"]

        integrity_result = next(
            item
            for item in risk["score_breakdown"]
            if item["factor"] == "integrity_impact"
        )

        self.assertEqual(
            integrity_result["value"],
            "significant",
        )

    # =====================================================
    # S05: AVAILABILITY DISRUPTION
    # =====================================================

    def test_s05_availability_disruption(self):

        incident_id = "E2E-S05"

        incident = make_incident(
            incident_id,
            observed=[
                "The pump control service was unavailable "
                "for 20 minutes.",
            ],
            hypotheses=[
                "The service interruption may have "
                "affected asset availability.",
            ],
            unknowns=[
                "Whether the interruption affected "
                "the physical process.",
            ],
        )

        evidence = evidence_bundle(
            incident_id,
            asset("critical"),
            service("down"),
        )

        result = self.execute_scenario(incident, evidence)

        risk = result["risk_result"]

        availability = next(
            item
            for item in risk["score_breakdown"]
            if item["factor"] == "availability_impact"
        )

        self.assertEqual(
            availability["value"],
            "disrupted",
        )

        self.assertIn(
            "ESC-AVAILABILITY",
            risk["triggered_rules"],
        )

    # =====================================================
    # S06: CRITICAL SAFETY-RELATED INCIDENT
    # =====================================================

    def test_s06_critical_safety_incident(self):

        incident_id = "E2E-S06"

        incident = make_incident(
            incident_id,
            observed=[
                "Pressure telemetry exceeded the configured "
                "safety threshold.",
            ],
            hypotheses=[
                "The process condition may represent "
                "a safety-related incident.",
            ],
            unknowns=[
                "Whether the condition has caused "
                "physical consequences.",
            ],
        )

        evidence = evidence_bundle(
            incident_id,
            asset("critical"),
            threshold(),
            telemetry(120),
        )

        result = self.execute_scenario(incident, evidence)

        risk = result["risk_result"]

        process_impact = next(
            item
            for item in risk["score_breakdown"]
            if item["factor"] == "process_impact"
        )

        self.assertEqual(
            process_impact["value"],
            "safety_hazard",
        )

        self.assertTrue(
            result["response_result"]["human_review_required"]
        )

        self.assertFalse(
            result["response_result"][
                "autonomous_action_permitted"
            ]
        )


# =========================================================
# 5. TEST EXECUTION
# =========================================================

if __name__ == "__main__":
    unittest.main(verbosity=2)
