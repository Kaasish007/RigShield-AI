
from typing import TypedDict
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

    risk_status: str
    rag_status: str

    risk_error: str | None
    rag_error: str | None

    final_result: dict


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
    """
    Adapt the original incident to the existing
    Risk Engine v1.1.1 input format.

    This does not use Qwen-generated analysis.
    """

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
    """
    Execute the deterministic Risk Engine independently.
    """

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
    """
    Execute the existing MITRE + NIST + Qwen RAG pipeline.

    RAG remains independent of the Risk Engine.
    """

    try:
        from intelligence.rag.rag_pipeline import run_rag_pipeline

        incident = state["incident"]

        # Ensure all expected RAG fields are present.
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
            "rag_status": "success",
            "rag_error": None
        }

    except Exception as exc:

        return {
            "rag_result": None,
            "rag_status": "error",
            "rag_error": f"{type(exc).__name__}: {exc}"
        }


# ============================================================
# 7. RESULT AGGREGATION
# ============================================================

def aggregate_results(state: RigShieldState):

    incident = state.get("incident", {})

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

            "risk_result": state.get("risk_result"),
            "rag_result": state.get("rag_result"),

            "risk_error": state.get("risk_error"),
            "rag_error": state.get("rag_error"),

            "human_review_required": True,
            "autonomous_action_permitted": False
        }
    }


# ============================================================
# 8. BUILD LANGGRAPH
# ============================================================

def build_graph():

    graph = StateGraph(RigShieldState)

    graph.add_node("validate", validate_incident)
    graph.add_node("risk", risk_node)
    graph.add_node("rag", rag_node)
    graph.add_node("aggregate", aggregate_results)

    graph.add_edge(START, "validate")

    # Run Risk and RAG branches in parallel.
    graph.add_conditional_edges(
        "validate",
        route_after_validation,
        ["risk", "rag", "aggregate"]
    )

    graph.add_edge("risk", "aggregate")
    graph.add_edge("rag", "aggregate")

    graph.add_edge("aggregate", END)

    return graph.compile()


# ============================================================
# 9. TEST EXECUTION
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

    print("\n" + "=" * 60)
    print("RIGSHIELD AI - LANGGRAPH EXECUTION RESULT")
    print("=" * 60)

    print("\nIncident ID:", result["final_result"]["incident_id"])

    print("\nRisk Engine Status:",
          result["final_result"]["risk_status"])

    print("RAG Pipeline Status:",
          result["final_result"]["rag_status"])

    if result["final_result"]["risk_error"]:
        print("\nRisk Error:",
              result["final_result"]["risk_error"])

    if result["final_result"]["rag_error"]:
        print("\nRAG Error:",
              result["final_result"]["rag_error"])

    if result["final_result"]["risk_result"]:
        risk = result["final_result"]["risk_result"]

        print("\nRisk Severity:",
              risk.get("severity", {}).get("category"))

        print("Risk Coverage:",
              risk.get("coverage_percent"), "%")

    if result["final_result"]["rag_result"]:
        rag = result["final_result"]["rag_result"]

        print("\nRAG Analysis Status:",
              rag.get("status"))

        print("Retrieved Sources:",
              rag.get("retrieved_sources"))

    print("\nHuman Review Required: True")
    print("Autonomous Action Permitted: False")

    print("\n" + "=" * 60)
