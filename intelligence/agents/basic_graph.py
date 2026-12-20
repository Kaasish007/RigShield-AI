
from typing import TypedDict

from langgraph.graph import StateGraph, START, END


# STEP 1: Define the shared state
class InvestigationState(TypedDict):

    alert: str
    analysis: str
    report: str


# STEP 2: Create the first node
def analyse_alert(state: InvestigationState):

    print("\nAnalysing alert...")

    alert = state["alert"]

    analysis = f"Suspicious activity detected: {alert}"

    return {
        "analysis": analysis
    }


# STEP 3: Create the second node
def generate_report(state: InvestigationState):

    print("\nGenerating report...")

    analysis = state["analysis"]

    report = f"RIGSHIELD INVESTIGATION REPORT\n{analysis}"

    return {
        "report": report
    }


# STEP 4: Create the graph
builder = StateGraph(InvestigationState)


# STEP 5: Register nodes
builder.add_node("analyse", analyse_alert)

builder.add_node("report", generate_report)


# STEP 6: Connect nodes
builder.add_edge(START, "analyse")

builder.add_edge("analyse", "report")

builder.add_edge("report", END)


# STEP 7: Compile the graph
graph = builder.compile()


# STEP 8: Provide initial state
initial_state = {
    "alert": "Suspicious Modbus write on PLC_01",
    "analysis": "",
    "report": ""
}


# STEP 9: Execute the graph
final_state = graph.invoke(initial_state)


print("\nFINAL INVESTIGATION REPORT")
print(final_state["report"])
