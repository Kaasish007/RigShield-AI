
"""
RigShield AI - Investigation Agent

Purpose:
    Identify evidence gaps and generate prioritized, safe investigation
    recommendations using the original incident, Risk Engine output,
    and RAG output.

Design:
    - Deterministic Python implementation.
    - Does not modify input dictionaries.
    - Does not calculate or modify risk scores.
    - Does not treat hypotheses as confirmed evidence.
    - Deduplicates semantically equivalent evidence gaps.
    - Does not execute operational actions.
    - Continues when RAG has failed or is unavailable.
"""

import re
from typing import Any


AGENT_NAME = "rigshield-investigation-agent"
AGENT_VERSION = "1.1.0"


# ============================================================
# 1. INVESTIGATION KNOWLEDGE
# ============================================================

GAP_DEFINITIONS = {
    "asset_criticality": {
        "priority": "high",
        "action": (
            "Verify the affected asset's criticality using the approved "
            "asset inventory and documented operational classification."
        ),
        "purpose": "Establish the operational importance of the affected asset."
    },
    "authorization_status": {
        "priority": "critical",
        "action": (
            "Verify whether the observed commands were authorized by "
            "checking approved access records, operator activity logs, "
            "and relevant change or maintenance tickets."
        ),
        "purpose": "Determine whether the observed activity had valid authorization."
    },
    "integrity_impact": {
        "priority": "high",
        "action": (
            "Review approved PLC configuration records, integrity "
            "monitoring results, and available change records for "
            "unexpected modifications."
        ),
        "purpose": "Determine whether the PLC configuration or logic may have changed."
    },
    "availability_impact": {
        "priority": "high",
        "action": (
            "Review approved service-health records, availability logs, "
            "and operational monitoring for interruptions or degradation."
        ),
        "purpose": "Determine whether the incident affected asset availability."
    },
    "process_impact": {
        "priority": "high",
        "action": (
            "Review approved process telemetry and operator records "
            "to determine whether the observed activity affected "
            "normal industrial process behaviour."
        ),
        "purpose": "Determine whether the incident affected the physical process."
    }
}


PRIORITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3
}


# Textual aliases used to map an unknown to an existing
# investigation category. These are deliberately conservative.
GAP_ALIASES = {
    "authorization_status": (
        "authorization",
        "authorized",
        "authorised",
        "unauthorized",
        "unauthorised",
        "permission",
        "approval status",
        "access approval",
        "operator authorization",
        "operator authorisation"
    ),
    "integrity_impact": (
        "integrity",
        "plc configuration",
        "plc logic",
        "logic modification",
        "configuration change",
        "configuration modification",
        "program modification",
        "program change"
    ),
    "availability_impact": (
        "availability",
        "service interruption",
        "service degradation",
        "downtime",
        "system outage"
    ),
    "process_impact": (
        "process impact",
        "physical process",
        "process behaviour",
        "process behavior",
        "process telemetry",
        "industrial process"
    ),
    "asset_criticality": (
        "asset criticality",
        "asset importance",
        "operational criticality",
        "critical asset"
    )
}


# ============================================================
# 2. VALIDATION AND TEXT HELPERS
# ============================================================

def validate_input(
    incident: dict,
    risk_result: dict | None,
    rag_result: dict | None
) -> None:
    """Validate the minimum input contract."""

    if not isinstance(incident, dict):
        raise TypeError("incident must be a dictionary")

    incident_id = incident.get("incident_id")

    if not isinstance(incident_id, str) or not incident_id.strip():
        raise ValueError("incident_id must be a non-empty string")

    observed = incident.get("observed_evidence", [])

    if not isinstance(observed, list) or not all(
        isinstance(item, str) for item in observed
    ):
        raise ValueError("observed_evidence must be a list of strings")

    for name, value in (
        ("risk_result", risk_result),
        ("rag_result", rag_result)
    ):
        if value is not None and not isinstance(value, dict):
            raise TypeError(f"{name} must be a dictionary or None")


def get_string_list(data: dict, field: str) -> list[str]:
    """Return only valid, non-empty strings from a list field."""

    value = data.get(field, [])

    if not isinstance(value, list):
        return []

    return [
        item.strip()
        for item in value
        if isinstance(item, str) and item.strip()
    ]


def normalize_text(value: str) -> str:
    """Normalize text for deterministic duplicate comparison."""

    value = value.casefold().strip()
    value = re.sub(r"[^a-z0-9]+", " ", value)
    return " ".join(value.split())


def classify_gap(description: str) -> str | None:
    """
    Map a textual uncertainty to a known investigation category.

    Returns a canonical gap ID when a known category is identified.
    Otherwise returns None.
    """

    normalized = normalize_text(description)

    if not normalized:
        return None

    for gap_id, aliases in GAP_ALIASES.items():
        for alias in aliases:
            normalized_alias = normalize_text(alias)

            if normalized_alias and normalized_alias in normalized:
                return gap_id

    return None


def add_source(gap: dict, source: str) -> None:
    """Preserve all sources contributing to a deduplicated gap."""

    if source not in gap["sources"]:
        gap["sources"].append(source)


# ============================================================
# 3. EVIDENCE GAP IDENTIFICATION
# ============================================================

def identify_evidence_gaps(
    risk_result: dict | None,
    rag_result: dict | None,
    incident: dict
) -> list[dict]:
    """
    Combine missing information from all available sources.

    Semantically equivalent uncertainties are merged into one
    canonical investigation gap.

    Original descriptions and their sources are preserved.
    """

    risk_result = risk_result or {}
    rag_result = rag_result or {}

    gaps = []
    gaps_by_id = {}
    generic_seen = set()

    def add_canonical_gap(gap_id: str, source: str, original_text=None):
        """Add or update a known canonical gap."""

        definition = GAP_DEFINITIONS.get(gap_id)

        if not definition:
            return

        if gap_id not in gaps_by_id:
            gap = {
                "gap_id": gap_id,
                "description": definition["purpose"],
                "priority": definition["priority"],
                "source": source,
                "sources": [],
                "source_descriptions": [],
                "investigation_required": True
            }

            gaps.append(gap)
            gaps_by_id[gap_id] = gap

        gap = gaps_by_id[gap_id]
        add_source(gap, source)

        if isinstance(original_text, str) and original_text.strip():
            if original_text.strip() not in gap["source_descriptions"]:
                gap["source_descriptions"].append(original_text.strip())

    def add_unknown(description: str, source: str):
        """Add a textual unknown or merge it with a known category."""

        canonical_id = classify_gap(description)

        if canonical_id:
            add_canonical_gap(
                canonical_id,
                source,
                original_text=description
            )
            return

        normalized = normalize_text(description)

        if not normalized or normalized in generic_seen:
            # Preserve the source even if the exact unknown was
            # already recorded from another input.
            for gap in gaps:
                if (
                    gap["gap_id"].startswith("unknown_")
                    and normalize_text(gap["description"]) == normalized
                ):
                    add_source(gap, source)
                    if description not in gap["source_descriptions"]:
                        gap["source_descriptions"].append(description)
                    return
            return

        generic_seen.add(normalized)

        gap_id = f"unknown_{len(gaps) + 1}"

        gap = {
            "gap_id": gap_id,
            "description": description,
            "priority": "medium",
            "source": source,
            "sources": [source],
            "source_descriptions": [description],
            "investigation_required": True
        }

        gaps.append(gap)

    # 1. Risk Engine missing-information identifiers.
    for gap_id in get_string_list(risk_result, "missing_information"):
        if gap_id in GAP_DEFINITIONS:
            add_canonical_gap(gap_id, "risk_engine")
        else:
            add_unknown(gap_id, "risk_engine")

    # 2. Original incident unknowns.
    for unknown in get_string_list(incident, "unknowns"):
        add_unknown(unknown, "incident")

    # 3. RAG unknowns.
    for uncertainty in get_string_list(rag_result, "unknowns"):
        add_unknown(uncertainty, "rag")

    return gaps


# ============================================================
# 4. INVESTIGATION STEP GENERATION
# ============================================================

def generate_investigation_steps(
    evidence_gaps: list[dict],
    rag_result: dict | None
) -> list[dict]:
    """Generate deterministic, deduplicated investigation steps."""

    steps = []
    seen_actions = set()

    for gap in evidence_gaps:
        gap_id = gap["gap_id"]

        if gap_id in GAP_DEFINITIONS:
            definition = GAP_DEFINITIONS[gap_id]
            action = definition["action"]
            purpose = definition["purpose"]

        else:
            action = (
                "Investigate this information gap using authorized "
                "historical records and approved monitoring sources. "
                "Preserve original records."
            )
            purpose = gap["description"]

        normalized_action = normalize_text(action)

        if normalized_action in seen_actions:
            continue

        seen_actions.add(normalized_action)

        steps.append({
            "step_id": f"INV-{len(steps) + 1:03d}",
            "related_gap": gap_id,
            "priority": gap["priority"],
            "action": action,
            "purpose": purpose,
            "human_approval_required": True,
            "autonomous_action": False
        })

    # Preserve useful RAG recommendations without duplicating
    # existing investigation steps.
    rag_result = rag_result or {}

    recommendations = rag_result.get(
        "investigation_recommendations",
        []
    )

    if isinstance(recommendations, list):
        for recommendation in recommendations:

            if not isinstance(recommendation, dict):
                continue

            action = recommendation.get("recommendation")

            if not isinstance(action, str) or not action.strip():
                continue

            action = action.strip()
            normalized_action = normalize_text(action)

            if normalized_action in seen_actions:
                continue

            seen_actions.add(normalized_action)

            steps.append({
                "step_id": f"INV-{len(steps) + 1:03d}",
                "related_gap": None,
                "priority": "medium",
                "action": action,
                "purpose": recommendation.get(
                    "reason",
                    "Additional investigation recommendation."
                ),
                "human_approval_required": True,
                "autonomous_action": False
            })

    steps.sort(
        key=lambda item: PRIORITY_ORDER.get(
            item["priority"], 99
        )
    )

    # Reassign IDs after sorting.
    for index, step in enumerate(steps, start=1):
        step["step_id"] = f"INV-{index:03d}"

    return steps


# ============================================================
# 5. SOURCE AND LIMITATION ANALYSIS
# ============================================================

def identify_limitations(
    risk_result: dict | None,
    rag_result: dict | None
) -> list[str]:

    limitations = []

    risk_result = risk_result or {}
    rag_result = rag_result or {}

    if not risk_result:
        limitations.append(
            "Risk Engine output was unavailable."
        )

    elif risk_result.get("risk_score") is None:
        limitations.append(
            "The Risk Engine could not produce a numerical risk score "
            "from the available evidence."
        )

    if not rag_result:
        limitations.append(
            "RAG analysis was unavailable."
        )

    else:
        rag_status = rag_result.get("status", "unknown")

        if rag_status != "success":
            limitations.append(
                f"RAG analysis status is '{rag_status}'. "
                "Retrieved knowledge may be incomplete or unavailable."
            )

        retrieval_errors = rag_result.get(
            "retrieval_errors",
            {}
        )

        if isinstance(retrieval_errors, dict):
            for source, error in retrieval_errors.items():
                if error:
                    limitations.append(
                        f"{source} retrieval error: {error}"
                    )

    return limitations


# ============================================================
# 6. MAIN INVESTIGATION AGENT
# ============================================================

def investigate_incident(
    incident: dict,
    risk_result: dict | None = None,
    rag_result: dict | None = None
) -> dict:
    """
    Execute the Investigation Agent.

    Inputs:
        incident:
            Original validated incident.

        risk_result:
            Output of Risk Engine v1.1.1.

        rag_result:
            Output of the existing RAG pipeline.

    Returns:
        A structured investigation result.
    """

    validate_input(incident, risk_result, rag_result)

    risk_result = risk_result or {}
    rag_result = rag_result or {}

    evidence_gaps = identify_evidence_gaps(
        risk_result,
        rag_result,
        incident
    )

    investigation_steps = generate_investigation_steps(
        evidence_gaps,
        rag_result
    )

    limitations = identify_limitations(
        risk_result,
        rag_result
    )

    # Hypotheses remain hypotheses. They are never treated as evidence.
    hypotheses = get_string_list(
        incident,
        "initial_hypotheses"
    )

    observed_evidence = get_string_list(
        incident,
        "observed_evidence"
    )

    if evidence_gaps:
        status = "success"
        summary = (
            f"Identified {len(evidence_gaps)} unique evidence gaps and "
            f"generated {len(investigation_steps)} investigation steps."
        )
    else:
        status = "success"
        summary = (
            "No additional evidence gaps were identified from the "
            "available inputs."
        )

    if not risk_result and not rag_result:
        status = "partial"
        summary = (
            "Investigation was limited to the original incident "
            "because Risk Engine and RAG outputs were unavailable."
        )

    return {
        "status": status,
        "agent": AGENT_NAME,
        "agent_version": AGENT_VERSION,
        "incident_id": incident["incident_id"],

        "investigation_summary": summary,

        "observed_evidence": observed_evidence,
        "hypotheses_not_confirmed": hypotheses,

        "evidence_gaps": evidence_gaps,
        "investigation_steps": investigation_steps,

        "risk_context": {
            "risk_status": risk_result.get("status", "unavailable"),
            "risk_score": risk_result.get("risk_score"),
            "severity": risk_result.get("severity"),
            "coverage_percent": risk_result.get("coverage_percent")
        },

        "rag_context": {
            "rag_status": rag_result.get("status", "unavailable"),
            "confirmed_techniques": get_string_list(
                rag_result,
                "confirmed_techniques"
            ),
            "candidate_techniques_count": len(
                rag_result.get("technique_candidates", [])
                if isinstance(
                    rag_result.get("technique_candidates", []), list
                )
                else []
            )
        },

        "limitations": limitations,

        "human_review_required": True,
        "autonomous_action_permitted": False
    }
