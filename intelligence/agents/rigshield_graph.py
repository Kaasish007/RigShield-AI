
from typing import TypedDict


# Shared state for RigShield investigation
class RigShieldState(TypedDict):

    alert_id: str
    event: str
    device: str
    severity: str

    analysis: str
    risk_result: str
    rag_context: str
    report: str


# Node 1: Analyse the incoming alert
def analyse_alert(state: RigShieldState):

    print("Analysing RigShield alert...")

    analysis = (
        f"Alert {state['alert_id']} reports "
        f"{state['event']} on {state['device']}."
    )

    return {
        "analysis": analysis
    }


# Node 2: Prepare an initial case summary
def prepare_case(state: RigShieldState):

    print("Preparing investigation case...")

    summary = (
        f"Device: {state['device']}\n"
        f"Severity: {state['severity']}\n"
        f"Analysis: {state['analysis']}"
    )

    return {
        "report": summary
    }

from langgraph.graph import StateGraph, START, END


# Create graph builder
builder = StateGraph(RigShieldState)


# Register nodes
builder.add_node("analyse", analyse_alert)
builder.add_node("prepare_case", prepare_case)


# Connect nodes
builder.add_edge(START, "analyse")
builder.add_edge("analyse", "prepare_case")
builder.add_edge("prepare_case", END)


# Compile graph
graph = builder.compile()


# Initial investigation data
initial_state = {
    "alert_id": "RS-001",
    "event": "Suspicious Modbus Write",
    "device": "PLC_01",
    "severity": "HIGH",
    "analysis": "",
    "risk_result": "",
    "rag_context": "",
    "report": ""
}


# Execute graph
final_state = graph.invoke(initial_state)


print("\n===== RIGSHIELD INVESTIGATION =====")
print(final_state["report"])
