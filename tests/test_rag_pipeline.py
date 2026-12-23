
import importlib
import json
import sys
import types
import unittest
from unittest.mock import Mock, patch


# ---------------------------------------------------------
# TEST DATA
# ---------------------------------------------------------

INCIDENT = {
    "incident_id": "SYN-001",
    "observed_evidence": [
        "Unusual commands were sent to a PLC."
    ],
    "initial_hypotheses": [
        "The commands may represent unauthorized control activity."
    ],
    "unknowns": [
        "Source of the commands"
    ]
}


RETRIEVAL = {
    "incident": (
        "Unusual commands were sent to a PLC.\n"
        "The commands may represent unauthorized control activity."
    ),
    "mitre": {
        "ids": ["mitre-1"],
        "metadatas": [[
            {
                "mitre_id": "T0855",
                "name": "Unauthorized Command Message",
                "url": "https://attack.mitre.org/techniques/T0855"
            }
        ]],
        "documents": [[
            "An adversary may send unauthorized command messages "
            "to an industrial control system."
        ]],
        "distances": [[0.25]]
    },
    "nist": {
        "ids": ["nist-1"],
        "metadatas": [[
            {
                "page": 42,
                "source": "NIST SP 800-82 Rev. 3"
            }
        ]],
        "documents": [[
            "Organizations should monitor and review "
            "industrial control system security events."
        ]],
        "distances": [[0.30]]
    },
    "retrieval_errors": {
        "embedding": None,
        "mitre": None,
        "nist": None
    }
}


QWEN_ANSWER = {
    "incident_summary": "Unusual commands were sent to a PLC.",
    "nist_context_summary": (
        "The retrieved material provides general OT security background."
    ),
    "uncertainties": [
        "The source of the commands remains unclear."
    ]
}


# ---------------------------------------------------------
# PIPELINE IMPORT WITH MOCK RETRIEVER
# ---------------------------------------------------------

def load_pipeline():

    fake_retriever = types.ModuleType(
        "intelligence.rag.retriever"
    )

    fake_retriever.retrieve_knowledge = Mock(
        return_value=RETRIEVAL
    )

    with patch.dict(
        sys.modules,
        {
            "intelligence.rag.retriever": fake_retriever
        }
    ):

        sys.modules.pop(
            "intelligence.rag.rag_pipeline",
            None
        )

        pipeline = importlib.import_module(
            "intelligence.rag.rag_pipeline"
        )

        pipeline.retrieve_knowledge = (
            fake_retriever.retrieve_knowledge
        )

        yield pipeline, fake_retriever


# ---------------------------------------------------------
# MOCK OLLAMA RESPONSE
# ---------------------------------------------------------

class MockOllamaResponse:

    def __init__(self, payload):

        self.payload = payload

    def __enter__(self):

        return self

    def __exit__(self, exc_type, exc_value, traceback):

        return False

    def read(self):

        return json.dumps({
            "message": {
                "content": json.dumps(self.payload)
            }
        }).encode("utf-8")


# ---------------------------------------------------------
# TEST CASES
# ---------------------------------------------------------

class RAGPipelineTests(unittest.TestCase):

    def setUp(self):

        self.pipeline_generator = load_pipeline()

        self.pipeline, self.fake_retriever = next(
            self.pipeline_generator
        )

        self.incident = json.loads(
            json.dumps(INCIDENT)
        )

        self.qwen_response = MockOllamaResponse(
            QWEN_ANSWER
        )

        self.urlopen_patcher = patch(
            "intelligence.rag.rag_pipeline.urllib.request.urlopen",
            return_value=self.qwen_response
        )

        self.mock_urlopen = self.urlopen_patcher.start()

        self.addCleanup(
            self.urlopen_patcher.stop
        )

    # -----------------------------------------------------
    # TEST 1: SUCCESSFUL OUTPUT CONTRACT
    # -----------------------------------------------------

    def test_success_output_matches_current_contract(self):

        result = self.pipeline.run_rag_pipeline(
            self.incident
        )

        self.assertEqual(
            result["status"],
            "success"
        )

        self.assertEqual(
            result["incident_id"],
            "SYN-001"
        )

        # Original evidence must remain unchanged.
        self.assertEqual(
            result["observed_evidence"],
            INCIDENT["observed_evidence"]
        )

        self.assertEqual(
            result["initial_hypotheses"],
            INCIDENT["initial_hypotheses"]
        )

        self.assertEqual(
            result["unknowns"],
            INCIDENT["unknowns"]
        )

        # No technique can be automatically confirmed.
        self.assertEqual(
            result["confirmed_techniques"],
            []
        )

        # Retrieved MITRE techniques remain candidates.
        candidates = result["technique_candidates"]

        self.assertTrue(
            len(candidates) > 0
        )

        candidate = candidates[0]

        self.assertEqual(
            candidate["technique_id"],
            "T0855"
        )

        self.assertEqual(
            candidate["mapping_status"],
            "unverified_candidate"
        )

        self.assertEqual(
            candidate["supporting_evidence"],
            []
        )

        self.assertTrue(
            candidate["human_review_required"]
        )

        # NIST retrieval must preserve its page information.
        passages = result["nist_passages"]

        self.assertTrue(
            len(passages) > 0
        )

        self.assertEqual(
            passages[0]["page"],
            42
        )

        # Current pipeline contract:
        # recommendations are investigation recommendations.
        self.assertTrue(
            len(result["investigation_recommendations"]) > 0
        )

        for recommendation in result["investigation_recommendations"]:

            self.assertTrue(
                recommendation["human_approval_required"]
            )

    # -----------------------------------------------------
    # TEST 2: INPUT AND CALL INTEGRITY
    # -----------------------------------------------------

    def test_calls_and_input_are_unchanged(self):

        original_incident = json.loads(
            json.dumps(self.incident)
        )

        result = self.pipeline.run_rag_pipeline(
            self.incident
        )

        # Pipeline must not modify the input incident.
        self.assertEqual(
            self.incident,
            original_incident
        )

        # Retrieval must happen exactly once.
        self.fake_retriever.retrieve_knowledge.assert_called_once()

        retrieval_call = (
            self.fake_retriever.retrieve_knowledge.call_args
        )

        retrieval_query = retrieval_call.args[0]

        self.assertIn(
            INCIDENT["observed_evidence"][0],
            retrieval_query
        )

        self.assertIn(
            INCIDENT["initial_hypotheses"][0],
            retrieval_query
        )

        self.assertEqual(
            retrieval_call.kwargs.get("top_k"),
            5
        )

        # Qwen must be called once.
        self.assertEqual(
            self.mock_urlopen.call_count,
            1
        )

        self.assertEqual(
            result["incident_id"],
            INCIDENT["incident_id"]
        )

    # -----------------------------------------------------
    # TEST 3: RISK ENGINE COMPATIBILITY
    # -----------------------------------------------------

    def test_risk_engine_accepts_current_rag_output(self):

        result = self.pipeline.run_rag_pipeline(
            self.incident
        )

        from intelligence.risk.risk_engine import assess_risk

        risk_result = assess_risk(result)

        self.assertIsInstance(
            risk_result,
            dict
        )

        self.assertEqual(
            risk_result["status"],
            "success"
        )

        self.assertIn(
            "score_range",
            risk_result
        )

        # Current Risk Engine contract uses minimum/maximum.
        self.assertEqual(
            risk_result["score_range"]["minimum"],
            8
        )

        self.assertEqual(
            risk_result["score_range"]["maximum"],
            88
        )


if __name__ == "__main__":

    unittest.main()
