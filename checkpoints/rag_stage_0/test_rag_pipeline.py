"""Baseline tests for the RigShield RAG pipeline (Stage 0).

The retriever and Ollama are faked, so no embedding model, ChromaDB,
network access or file writes are needed.
"""

from __future__ import annotations

import contextlib
import copy
import importlib
import io
import json
import sys
import types
import unittest
from unittest import mock

from intelligence.risk.risk_engine import assess_risk


def _import_pipeline():
    """Import rag_pipeline with a stand-in retriever module."""
    fake = types.ModuleType("intelligence.rag.retriever")
    fake.retrieve_knowledge = mock.Mock(
        side_effect=AssertionError("retrieve_knowledge was not mocked")
    )
    with mock.patch.dict(sys.modules, {"intelligence.rag.retriever": fake}):
        sys.modules.pop("intelligence.rag.rag_pipeline", None)
        return importlib.import_module("intelligence.rag.rag_pipeline")


rag = _import_pipeline()

TECHNIQUE_URL = "https://attack.mitre.org/techniques/T0855/"

INCIDENT = {
    "incident_id": "SYN-001",
    "observed_evidence": ["Unusual commands were sent to a PLC."],
    "initial_hypotheses": [
        "The commands may represent unauthorized control activity."
    ],
    "unknowns": ["Source of the commands"],
}

RETRIEVAL = {
    "incident": "unused",
    "mitre": {
        "ids": [["mitre-1"]],
        "documents": [["Technique description."]],
        "metadatas": [[{
            "mitre_id": "T0855",
            "name": "Unauthorized Command Message",
            "url": TECHNIQUE_URL,
        }]],
        "distances": [[0.4]],
    },
    "nist": {
        "ids": [["nist-1"]],
        "documents": [["NIST passage text."]],
        "metadatas": [[{"page": 42}]],
        "distances": [[0.5]],
    },
}

QWEN_ANSWER = {
    "incident_summary": "Unusual commands were sent to a PLC.",
    "nist_context_summary": "Background.",
    "uncertainties": [
        "Command origin is unclear",
        "Source of the commands",
    ],
}

# Exact output of the pipeline before any Stage 1-4 change.
GOLDEN = {
    "status": "success",
    "incident_id": "SYN-001",
    "incident_summary": "Unusual commands were sent to a PLC.",
    "observed_evidence": ["Unusual commands were sent to a PLC."],
    "initial_hypotheses": [
        "The commands may represent unauthorized control activity."
    ],
    "unknowns": ["Source of the commands"],
    "mitre_assessment": {
        "confirmed_techniques": [],
        "candidate_techniques": [{
            "technique_id": "T0855",
            "name": "Unauthorized Command Message",
            "url": TECHNIQUE_URL,
            "mapping_status": "unverified_candidate",
            "reason": (
                "This technique was retrieved by similarity search. "
                "Retrieval alone does not establish that the technique "
                "occurred in this incident."
            ),
            "supporting_evidence": [],
            "human_review_required": True,
        }],
        "assessment": (
            "No technique is confirmed by this pipeline. "
            "Retrieved candidates require evidence-based "
            "analyst review."
        ),
    },
    "nist_context": {
        "summary": "Background.",
        "retrieved_passages": [{
            "page": 42,
            "excerpt": "NIST passage text.",
            "status": "retrieved_context_not_verified_guidance",
        }],
        "citation_warning": (
            "A retrieved page number confirms retrieval only. "
            "It does not prove that the passage supports a "
            "specific recommendation."
        ),
    },
    "uncertainties": [
        "Source of the commands",
        "Command origin is unclear",
    ],
    "recommendations": [
        {
            "action": (
                "Preserve the available incident records and collect "
                "the original alert details for analyst review."
            ),
            "rationale": (
                "The incident contains reported observations that "
                "require verification. Preserve the original evidence "
                "before drawing conclusions."
            ),
            "source_pages": [],
            "citation_status": "no_nist_citation_claimed",
            "human_approval_required": True,
        },
        {
            "action": (
                "Investigate the unresolved incident details using "
                "authorized logs and approved monitoring interfaces."
            ),
            "rationale": (
                "The incident report lists unresolved information. "
                "An analyst should establish the source, contents, "
                "authorization, and outcome of the reported activity."
            ),
            "source_pages": [],
            "citation_status": "no_nist_citation_claimed",
            "human_approval_required": True,
        },
    ],
    "validation_notes": [
        "Original incident observations were preserved.",
        "Hypotheses were kept separate from observations.",
        "Unknown information was preserved.",
        "MITRE retrieval results are labelled as unverified candidates.",
        "No MITRE technique is automatically confirmed.",
        "NIST passages are labelled as retrieved context.",
        "NIST page retrieval is not treated as semantic citation validation.",
        "Recommendations are generated by deterministic Python rules.",
        "No autonomous PLC operation is recommended.",
        "Human review is required before operational response.",
    ],
    "retrieved_sources": {
        "mitre": [{
            "technique_id": "T0855",
            "name": "Unauthorized Command Message",
            "url": TECHNIQUE_URL,
        }],
        "nist_pages": [42],
    },
}


def _ollama_response():
    body = {"message": {"content": json.dumps(QWEN_ANSWER)}}
    return io.BytesIO(json.dumps(body).encode("utf-8"))


class BaselineTests(unittest.TestCase):
    def run_pipeline(self, incident):
        retrieve = mock.patch.object(
            rag, "retrieve_knowledge",
            return_value=copy.deepcopy(RETRIEVAL),
        )
        urlopen = mock.patch.object(
            rag.urllib.request, "urlopen",
            return_value=_ollama_response(),
        )
        with retrieve as retrieve_mock, urlopen as urlopen_mock:
            with contextlib.redirect_stdout(io.StringIO()):
                result = rag.run_rag_pipeline(incident)
        return result, retrieve_mock, urlopen_mock

    def test_success_output_matches_golden(self):
        result, _, _ = self.run_pipeline(copy.deepcopy(INCIDENT))
        self.assertEqual(result, GOLDEN)

    def test_calls_and_input_are_unchanged(self):
        incident = copy.deepcopy(INCIDENT)
        _, retrieve, urlopen = self.run_pipeline(incident)
        self.assertEqual(incident, INCIDENT)
        retrieve.assert_called_once_with(
            INCIDENT["observed_evidence"][0] + "\n"
            + INCIDENT["initial_hypotheses"][0],
            top_k=5,
        )
        urlopen.assert_called_once()

    def test_risk_engine_accepts_baseline_output(self):
        result = assess_risk(copy.deepcopy(GOLDEN))
        self.assertEqual(result["status"], "success")
        self.assertEqual(
            result["score_range"], {"minimum": 8, "maximum": 88}
        )


if __name__ == "__main__":
    unittest.main()