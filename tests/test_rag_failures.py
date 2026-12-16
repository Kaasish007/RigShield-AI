
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from intelligence.rag import rag_pipeline


INCIDENT = {
    "incident_id": "SYN-FAIL-001",
    "observed_evidence": [
        "Unusual commands were sent to a PLC."
    ],
    "initial_hypotheses": [
        "The commands may represent unauthorized control activity."
    ],
    "unknowns": [
        "Whether the commands were authorized."
    ],
}

MITRE_RESULT = {
    "ids": [["mitre--001"]],
    "metadatas": [[{
        "mitre_id": "T0855",
        "name": "Unauthorized Command Message",
        "url": "https://attack.mitre.org/techniques/T0855/",
    }]],
    "documents": [["A technique description for testing."]],
    "distances": [[0.25]],
}

NIST_RESULT = {
    "ids": [["nist--001"]],
    "metadatas": [[{"page": 42}]],
    "documents": [["A NIST passage for testing."]],
    "distances": [[0.30]],
}

EMPTY_RESULT = {
    "ids": [[]],
    "metadatas": [[]],
    "documents": [[]],
    "distances": [[]],
}

VALID_QWEN_OUTPUT = json.dumps({
    "incident_summary": "Unusual commands were sent to a PLC.",
    "nist_context_summary": (
        "The retrieved NIST passage provides OT security context."
    ),
    "uncertainties": [
        "Whether the commands were authorized."
    ],
})


def make_retrieval(mitre=None, nist=None, errors=None):
    return {
        "incident": "Unusual commands were sent to a PLC.",
        "mitre": MITRE_RESULT if mitre is None else mitre,
        "nist": NIST_RESULT if nist is None else nist,
        "retrieval_errors": errors or {
            "embedding": None,
            "mitre": None,
            "nist": None,
        },
    }


class TestRAGFailureContainment(unittest.TestCase):

    def test_mitre_failure_does_not_stop_nist(self):
        retrieval = make_retrieval(
            mitre=EMPTY_RESULT,
            nist=NIST_RESULT,
            errors={
                "embedding": None,
                "mitre": "Simulated MITRE failure",
                "nist": None,
            },
        )

        with (
            patch.object(
                rag_pipeline,
                "retrieve_knowledge",
                return_value=retrieval,
            ),
            patch.object(
                rag_pipeline,
                "analyze_with_qwen",
                return_value=VALID_QWEN_OUTPUT,
            ),
        ):
            result = rag_pipeline.run_rag_pipeline(INCIDENT)

        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["incident_id"], INCIDENT["incident_id"])
        self.assertTrue(result.get("nist_passages"))

    def test_nist_failure_does_not_stop_mitre(self):
        retrieval = make_retrieval(
            mitre=MITRE_RESULT,
            nist=EMPTY_RESULT,
            errors={
                "embedding": None,
                "mitre": None,
                "nist": "Simulated NIST failure",
            },
        )

        with (
            patch.object(
                rag_pipeline,
                "retrieve_knowledge",
                return_value=retrieval,
            ),
            patch.object(
                rag_pipeline,
                "analyze_with_qwen",
                return_value=VALID_QWEN_OUTPUT,
            ),
        ):
            result = rag_pipeline.run_rag_pipeline(INCIDENT)

        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["incident_id"], INCIDENT["incident_id"])
        self.assertTrue(result.get("technique_candidates"))

    def test_embedding_failure_returns_failed_status(self):
        retrieval = {
            "incident": "PLC command anomaly",
            "mitre": None,
            "nist": None,
            "retrieval_errors": {
                "embedding": "Simulated embedding failure",
                "mitre": "Not attempted",
                "nist": "Not attempted",
            },
        }

        with (
            patch.object(
                rag_pipeline,
                "retrieve_knowledge",
                return_value=retrieval,
            ),
            patch.object(rag_pipeline, "analyze_with_qwen") as qwen,
        ):
            result = rag_pipeline.run_rag_pipeline(INCIDENT)

        self.assertEqual(result["status"], "failed")
        qwen.assert_not_called()

    def test_both_sources_empty_returns_failed_status(self):
        retrieval = make_retrieval(
            mitre=EMPTY_RESULT,
            nist=EMPTY_RESULT,
        )

        with (
            patch.object(
                rag_pipeline,
                "retrieve_knowledge",
                return_value=retrieval,
            ),
            patch.object(rag_pipeline, "analyze_with_qwen") as qwen,
        ):
            result = rag_pipeline.run_rag_pipeline(INCIDENT)

        self.assertEqual(result["status"], "failed")
        qwen.assert_not_called()

    def test_unexpected_retriever_exception_is_contained(self):
        with (
            patch.object(
                rag_pipeline,
                "retrieve_knowledge",
                side_effect=RuntimeError("Simulated retrieval crash"),
            ),
            patch.object(rag_pipeline, "analyze_with_qwen") as qwen,
        ):
            result = rag_pipeline.run_rag_pipeline(INCIDENT)

        self.assertEqual(result["status"], "failed")
        qwen.assert_not_called()

    def test_qwen_timeout_preserves_retrieved_data(self):
        retrieval = make_retrieval()

        with (
            patch.object(
                rag_pipeline,
                "retrieve_knowledge",
                return_value=retrieval,
            ),
            patch.object(
                rag_pipeline,
                "analyze_with_qwen",
                side_effect=TimeoutError("Simulated Qwen timeout"),
            ),
        ):
            result = rag_pipeline.run_rag_pipeline(INCIDENT)

        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["incident_id"], INCIDENT["incident_id"])
        self.assertEqual(
            result["observed_evidence"],
            INCIDENT["observed_evidence"],
        )
        self.assertTrue(result.get("technique_candidates"))
        self.assertTrue(result.get("nist_passages"))

    def test_invalid_qwen_json_preserves_retrieved_data(self):
        retrieval = make_retrieval()

        with (
            patch.object(
                rag_pipeline,
                "retrieve_knowledge",
                return_value=retrieval,
            ),
            patch.object(
                rag_pipeline,
                "analyze_with_qwen",
                return_value="This is not valid JSON",
            ),
        ):
            result = rag_pipeline.run_rag_pipeline(INCIDENT)

        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["incident_id"], INCIDENT["incident_id"])
        self.assertTrue(result.get("technique_candidates"))
        self.assertTrue(result.get("nist_passages"))

    def test_invalid_incident_is_rejected(self):
        invalid_incident = {
            "incident_id": "BAD-001",
            "observed_evidence": "This should be a list",
            "initial_hypotheses": [],
            "unknowns": [],
        }

        with self.assertRaises((TypeError, ValueError)):
            rag_pipeline.run_rag_pipeline(invalid_incident)


class TestRAGAtomicSave(unittest.TestCase):

    def test_save_analysis_creates_valid_json(self):
        result = {
            "status": "partial",
            "incident_id": "SYN-SAVE-001",
            "observed_evidence": ["Test evidence"],
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = Path(temp_dir) / "analysis.json"

            rag_pipeline.save_analysis(result, output_path)

            self.assertTrue(output_path.exists())

            with output_path.open("r", encoding="utf-8") as file:
                saved_result = json.load(file)

            self.assertEqual(saved_result, result)

    def test_failed_replacement_preserves_previous_file(self):
        previous_result = {
            "status": "success",
            "incident_id": "PREVIOUS-001",
        }

        new_result = {
            "status": "partial",
            "incident_id": "NEW-001",
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = Path(temp_dir) / "analysis.json"

            output_path.write_text(
                json.dumps(previous_result),
                encoding="utf-8",
            )

            with patch.object(
                rag_pipeline.os,
                "replace",
                side_effect=OSError("Simulated replacement failure"),
            ):
                with self.assertRaises(OSError):
                    rag_pipeline.save_analysis(
                        new_result,
                        output_path,
                    )

            with output_path.open("r", encoding="utf-8") as file:
                saved_result = json.load(file)

            self.assertEqual(saved_result, previous_result)


if __name__ == "__main__":
    unittest.main(verbosity=2)
