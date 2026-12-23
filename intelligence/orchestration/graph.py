
from typing import TypedDict
from copy import deepcopy

from langgraph.graph import StateGraph, START, END


# ============================================================
# 1. LANGGRAPH STATE
# ============================================================

class RigShieldState(TypedDict, total=False):

    incident: dict
    evidence: dict | None

    is_valid: bool

    risk_result: dict | None
    rag_result: dict | None
    investigation_result: dict | None
    response_result: dict | None

    risk_status: str
    rag_status: str
    investigation_status: str
    response_status: str

    risk_error: str | None
    rag_error: str | None
    investigation_error: str | None
    response_error: str | None

    final_result: dict

    # Phase 2.4 - Case Management
    case_result: dict | None
    case_status: str
    case_error: str | None


# ============================================================
# 2. INCIDENT VALIDATION
# ============================================================

def validate_incident(state: RigShieldState):

    incident = state.get("incident")

    valid = (
        isinstance(incident, dict)
        and isinstance(incident.get("incident_id"), str)
        and bool(incident.get("incident_id", "").strip())
        and isinstance(incident.get("observed_evidence"), list)
        and all(
            isinstance(item, str)
            for item in incident.get("observed_evidence", [])
        )
    )

    if valid:
        valid = (
            isinstance(incident.get("initial_hypotheses", []), list)
            and all(
                isinstance(item, str)
                for item in incident.get("initial_hypotheses", [])
            )
            and isinstance(incident.get("unknowns", []), list)
            and all(
                isinstance(item, str)
                for item in incident.get("unknowns", [])
            )
        )

    return {"is_valid": valid}


# ============================================================
# 3. ROUTING
# ============================================================

def route_after_validation(state: RigShieldState):

    if state.get("is_valid"):
        return ["risk", "rag"]

    return ["aggregate"]


# ============================================================
# 4. RISK ENGINE INPUT ADAPTER
# ============================================================

def build_risk_input(incident: dict) -> dict:

    return {
        "status": "success",
        "incident_id": incident["incident_id"],
        "observed_evidence": incident["observed_evidence"],
        "initial_hypotheses": incident.get(
            "initial_hypotheses", []
        ),
        "unknowns": incident.get("unknowns", []),
        "mitre_assessment": {
            "candidate_techniques": [],
            "confirmed_techniques": []
        }
    }


# ============================================================
# 5. RISK ENGINE NODE
# ============================================================

def risk_node(state: RigShieldState):

    try:
        from intelligence.risk.risk_engine import assess_risk

        risk_input = build_risk_input(state["incident"])

        result = assess_risk(
            rag_data=risk_input,
            evidence=state.get("evidence")
        )

        return {
            "risk_result": result,
            "risk_status": "success",
            "risk_error": None
        }

    except Exception as exc:

        return {
            "risk_result": None,
            "risk_status": "error",
            "risk_error": f"{type(exc).__name__}: {exc}"
        }


# ============================================================
# 6. RAG NODE
# ============================================================

def rag_node(state: RigShieldState):

    try:
        from intelligence.rag.rag_pipeline import run_rag_pipeline

        incident = state["incident"]

        rag_incident = {
            "incident_id": incident["incident_id"],
            "observed_evidence": incident["observed_evidence"],
            "initial_hypotheses": incident.get(
                "initial_hypotheses", []
            ),
            "unknowns": incident.get("unknowns", [])
        }

        result = run_rag_pipeline(rag_incident)

        return {
            "rag_result": result,
            "rag_status": result.get("status", "unknown"),
            "rag_error": result.get("error")
        }

    except Exception as exc:

        return {
            "rag_result": None,
            "rag_status": "error",
            "rag_error": f"{type(exc).__name__}: {exc}"
        }


# ============================================================
# 7. INVESTIGATION AGENT NODE
# ============================================================

def investigation_node(state: RigShieldState):

    try:
        from intelligence.agents.investigation_agent import (
            investigate_incident
        )

        result = investigate_incident(
            incident=state["incident"],
            risk_result=state.get("risk_result"),
            rag_result=state.get("rag_result")
        )

        return {
            "investigation_result": result,
            "investigation_status": result.get(
                "status", "unknown"
            ),
            "investigation_error": result.get("error")
        }

    except Exception as exc:

        return {
            "investigation_result": None,
            "investigation_status": "error",
            "investigation_error": (
                f"{type(exc).__name__}: {exc}"
            )
        }


# ============================================================
# 8. RESPONSE RECOMMENDATION AGENT NODE
# ============================================================

def response_node(state: RigShieldState):
    """
    Generates advisory response recommendations.

    No operational action is executed.
    """

    try:
        from intelligence.agents.response_rule_engine import (
            generate_recommendations
        )

        result = generate_recommendations(
            incident=state["incident"],
            risk_result=state.get("risk_result") or {},
            investigation_result=(
                state.get("investigation_result") or {}
            )
        )

        return {
            "response_result": result,
            "response_status": result.get("status", "unknown"),
            "response_error": result.get("error")
        }

    except Exception as exc:

        return {
            "response_result": None,
            "response_status": "error",
            "response_error": (
                f"{type(exc).__name__}: {exc}"
            )
        }


# ============================================================
# 9. RESULT AGGREGATION
# ============================================================

def aggregate_results(state: RigShieldState):

    incident = state.get("incident") or {}

    return {
        "final_result": {
            "incident_id": incident.get("incident_id"),

            "validation": (
                "valid" if state.get("is_valid")
                else "invalid"
            ),

            "risk_status": state.get(
                "risk_status", "not_run"
            ),

            "rag_status": state.get(
                "rag_status", "not_run"
            ),

            "investigation_status": state.get(
                "investigation_status", "not_run"
            ),

            "response_status": state.get(
                "response_status", "not_run"
            ),

            "risk_result": state.get("risk_result"),
            "rag_result": state.get("rag_result"),
            "investigation_result": state.get(
                "investigation_result"
            ),
            "response_result": state.get("response_result"),

            "risk_error": state.get("risk_error"),
            "rag_error": state.get("rag_error"),
            "investigation_error": state.get(
                "investigation_error"
            ),
            "response_error": state.get("response_error"),

            "human_review_required": True,
            "autonomous_action_permitted": False
        }
    }


# ============================================================
# 9.5. CASE CREATION NODE - PHASE 2.4
# ============================================================

def create_case_node(state: RigShieldState):
    """
    Creates a persistent case after pipeline aggregation.

    Features:
        - Invalid incidents are skipped.
        - Duplicate incident IDs reuse existing cases.
        - Existing analyst records are not overwritten.
        - Partial pipeline results are preserved.
        - Storage failures are reported without losing
          the original pipeline result.
    """

    from intelligence.case_management.case_manager import CaseManager

    incident = state.get("incident")
    final_result = deepcopy(state.get("final_result") or {})

    # --------------------------------------------------------
    # 1. SKIP INVALID INCIDENTS
    # --------------------------------------------------------

    if not state.get("is_valid"):

        final_result["case_status"] = "skipped"
        final_result["case_id"] = None
        final_result["case_error"] = (
            "Incident validation failed."
        )

        return {
            "case_result": None,
            "case_status": "skipped",
            "case_error": None,
            "final_result": final_result
        }

    # --------------------------------------------------------
    # 2. CREATE OR RETRIEVE CASE
    # --------------------------------------------------------

    try:

        manager = CaseManager()

        incident_id = incident["incident_id"]

        # Check both active and closed cases.
        existing_cases = manager.list_cases(status="ALL")

        for summary in existing_cases:

            if summary.get("incident_id") == incident_id:

                existing_case = manager.get_case(
                    summary["case_id"]
                )

                final_result["case_status"] = "existing"
                final_result["case_id"] = (
                    existing_case["case_id"]
                )
                final_result["case_error"] = None

                return {
                    "case_result": existing_case,
                    "case_status": "existing",
                    "case_error": None,
                    "final_result": final_result
                }

        # ----------------------------------------------------
        # 3. CREATE NEW CASE
        # ----------------------------------------------------

        case = manager.create_case(
            incident=incident,
            evidence=state.get("evidence"),
            pipeline_result=final_result
        )

        final_result["case_status"] = "created"
        final_result["case_id"] = case["case_id"]
        final_result["case_error"] = None

        return {
            "case_result": case,
            "case_status": "created",
            "case_error": None,
            "final_result": final_result
        }

    # --------------------------------------------------------
    # 4. CASE STORAGE ERROR HANDLING
    # --------------------------------------------------------

    except Exception as exc:

        error_message = (
            f"{type(exc).__name__}: {exc}"
        )

        final_result["case_status"] = "error"
        final_result["case_id"] = None
        final_result["case_error"] = error_message

        return {
            "case_result": None,
            "case_status": "error",
            "case_error": error_message,
            "final_result": final_result
        }


# ============================================================
# 10. BUILD LANGGRAPH
# ============================================================

def build_graph():

    graph = StateGraph(RigShieldState)

    graph.add_node("validate", validate_incident)
    graph.add_node("risk", risk_node)
    graph.add_node("rag", rag_node)
    graph.add_node("investigation", investigation_node)
    graph.add_node("response", response_node)
    graph.add_node("aggregate", aggregate_results)

    # Phase 2.4
    graph.add_node("create_case", create_case_node)

    graph.add_edge(START, "validate")

    graph.add_conditional_edges(
        "validate",
        route_after_validation,
        ["risk", "rag", "aggregate"]
    )

    # Both branches must finish before investigation.
    graph.add_edge(
        ["risk", "rag"],
        "investigation"
    )

    graph.add_edge("investigation", "response")
    graph.add_edge("response", "aggregate")

    # Phase 2.4: Aggregate → Case Creation → END
    graph.add_edge("aggregate", "create_case")
    graph.add_edge("create_case", END)

    return graph.compile()


# ============================================================
# 11. DISPLAY HELPER
# ============================================================

def get_recommendation_name(recommendation: dict) -> str:
    """
    Safely obtains a readable recommendation name.
    """

    possible_fields = [
        "title",
        "name",
        "action_name",
        "action",
        "description"
    ]

    for field in possible_fields:

        value = recommendation.get(field)

        if isinstance(value, str) and value.strip():
            return value.strip()

    return recommendation.get(
        "action_id",
        "Unnamed recommendation"
    )


# ============================================================
# 12. TEST EXECUTION
# ============================================================

if __name__ == "__main__":

    app = build_graph()

    test_incident = {
        "incident_id": "SYN-001",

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

    result = app.invoke({
        "incident": test_incident,
        "evidence": None
    })

    final = result["final_result"]

    print("\n" + "=" * 60)
    print("RIGSHIELD AI - LANGGRAPH EXECUTION RESULT")
    print("=" * 60)

    print("\nIncident ID:", final["incident_id"])
    print("Risk Status:", final["risk_status"])
    print("RAG Status:", final["rag_status"])
    print("Investigation Status:", final["investigation_status"])
    print("Response Status:", final["response_status"])

    # --------------------------------------------------------
    # CASE MANAGEMENT RESULTS
    # --------------------------------------------------------

    print("\nCase Management:")
    print("Case Status:", final.get("case_status"))
    print("Case ID:", final.get("case_id"))

    if final.get("case_error"):
        print("Case Error:", final["case_error"])

    case = result.get("case_result")

    if case:
        print(
            "Stored Case Status:",
            case["metadata"]["status"]
        )

    # --------------------------------------------------------
    # ERROR DETAILS
    # --------------------------------------------------------

    for key in [
        "risk_error",
        "rag_error",
        "investigation_error",
        "response_error"
    ]:

        if final.get(key):
            print(
                f"\n{key.replace('_', ' ').title()}: "
                f"{final[key]}"
            )

    # --------------------------------------------------------
    # INVESTIGATION RESULTS
    # --------------------------------------------------------

    investigation = final.get("investigation_result")

    if investigation:

        print("\nInvestigation Summary:")

        print(
            investigation.get(
                "investigation_summary",
                "No summary available."
            )
        )

        print("\nEvidence Gaps:")

        for gap in investigation.get("evidence_gaps", []):

            print(
                f"- [{gap.get('priority', 'unknown').upper()}] "
                f"{gap.get('gap_id')}: "
                f"{gap.get('description')}"
            )

        print("\nInvestigation Steps:")

        for step in investigation.get(
            "investigation_steps", []
        ):

            print(
                f"- {step.get('step_id')}: "
                f"{step.get('action')}"
            )

    # --------------------------------------------------------
    # RESPONSE RECOMMENDATIONS
    # --------------------------------------------------------

    response = final.get("response_result")

    if response:

        print("\nResponse Recommendations:")

        recommendations = response.get(
            "recommendations", []
        )

        for recommendation in recommendations:

            action_name = get_recommendation_name(
                recommendation
            )

            print(
                f"- {recommendation.get('action_id')} | "
                f"{recommendation.get('priority')} | "
                f"{action_name}"
            )

        print(
            "\nRecommendation Count:",
            response.get("recommendation_count", 0)
        )

    # --------------------------------------------------------
    # SAFETY STATUS
    # --------------------------------------------------------

    print(
        "\nHuman Review Required:",
        final["human_review_required"]
    )

    print(
        "Autonomous Action Permitted:",
        final["autonomous_action_permitted"]
    )

    print("\n" + "=" * 60)
