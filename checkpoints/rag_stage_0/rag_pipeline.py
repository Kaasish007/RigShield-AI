
import json
import urllib.request
import urllib.error
from pathlib import Path

from intelligence.rag.retriever import retrieve_knowledge

# ============================================================
# 1. CONFIGURATION
# ============================================================

OLLAMA_URL = "http://localhost:11434/api/chat"
MODEL_NAME = "qwen2.5:1.5b"

OUTPUT_FILENAME = "latest_rag_analysis.json"


# ============================================================
# 2. INCIDENT VALIDATION
# ============================================================

def validate_incident(incident):

    if isinstance(incident, str):
        incident = {
            "incident_id": "UNKNOWN",
            "observed_evidence": [incident],
            "initial_hypotheses": [],
            "unknowns": []
        }

    if not isinstance(incident, dict):
        raise TypeError("Incident must be a dictionary or string.")

    result = {
        "incident_id": str(incident.get("incident_id", "UNKNOWN")),
        "observed_evidence": incident.get("observed_evidence", []),
        "initial_hypotheses": incident.get("initial_hypotheses", []),
        "unknowns": incident.get("unknowns", [])
    }

    for field in [
        "observed_evidence",
        "initial_hypotheses",
        "unknowns"
    ]:
        if not isinstance(result[field], list):
            raise ValueError(f"{field} must be a list.")

        if not all(isinstance(x, str) for x in result[field]):
            raise ValueError(f"Every item in {field} must be a string.")

    return result


def format_incident_for_retrieval(incident):

    parts = []

    parts.extend(incident["observed_evidence"])
    parts.extend(incident["initial_hypotheses"])

    return "\n".join(parts)


# ============================================================
# 3. RETRIEVAL RESULT NORMALIZATION
# ============================================================

def extract_records(results):

    if isinstance(results, tuple) and len(results) == 2:
        return results

    if not isinstance(results, dict):
        raise ValueError("Unexpected retrieval result format.")

    mitre_keys = ["mitre", "mitre_results", "mitre_techniques"]
    nist_keys = ["nist", "nist_results", "nist_chunks"]

    mitre_results = None
    nist_results = None

    for key in mitre_keys:
        if key in results:
            mitre_results = results[key]
            break

    for key in nist_keys:
        if key in results:
            nist_results = results[key]
            break

    if mitre_results is None or nist_results is None:
        raise ValueError(
            "Could not identify MITRE and NIST retrieval results. "
            "Check retriever.py."
        )

    return mitre_results, nist_results


def normalize_records(data):

    if data is None:
        return []

    if isinstance(data, list):
        return data

    if not isinstance(data, dict):
        return []

    if "metadatas" in data and "documents" in data:

        metadatas = data.get("metadatas") or []
        documents = data.get("documents") or []
        ids = data.get("ids") or []

        if metadatas and isinstance(metadatas[0], list):
            metadatas = metadatas[0]

        if documents and isinstance(documents[0], list):
            documents = documents[0]

        if ids and isinstance(ids[0], list):
            ids = ids[0]

        records = []

        for index, metadata in enumerate(metadatas):
            records.append({
                "metadata": metadata or {},
                "document": (
                    documents[index]
                    if index < len(documents)
                    else ""
                ),
                "id": ids[index] if index < len(ids) else ""
            })

        return records

    if "metadata" in data or "document" in data:
        return [data]

    return []


def get_record_details(record):

    if not isinstance(record, dict):
        return {}, ""

    metadata = record.get("metadata", record)
    document = record.get("document", record.get("text", ""))

    if not isinstance(metadata, dict):
        metadata = {}

    return metadata, str(document or "")


# ============================================================
# 4. PREPARE RETRIEVED KNOWLEDGE
# ============================================================

def prepare_sources(results):

    mitre_raw, nist_raw = extract_records(results)

    mitre_records = normalize_records(mitre_raw)
    nist_records = normalize_records(nist_raw)

    techniques = {}
    nist_passages = []

    # ---------------- MITRE ----------------

    for record in mitre_records:

        metadata, document = get_record_details(record)

        technique_id = metadata.get("mitre_id")

        if not technique_id:
            continue

        technique_id = str(technique_id)

        techniques[technique_id] = {
            "technique_id": technique_id,
            "name": str(metadata.get("name", "Unknown technique")),
            "url": str(metadata.get("url", "")),
            "description": document
        }

    # ---------------- NIST ----------------

    for record in nist_records:

        metadata, document = get_record_details(record)

        page = metadata.get("page")

        try:
            page = int(page)
        except (ValueError, TypeError):
            continue

        if not document.strip():
            continue

        nist_passages.append({
            "page": page,
            "content": document
        })

    return {
        "techniques": techniques,
        "nist_passages": nist_passages
    }


# ============================================================
# 5. BUILD QWEN PROMPT
# ============================================================

def build_prompt(incident, sources):

    # Give Qwen retrieved material for context.
    # It is not allowed to confirm attack techniques.

    nist_context = []

    for passage in sources["nist_passages"]:
        nist_context.append({
            "page": passage["page"],
            "content": passage["content"][:1500]
        })

    prompt_data = {
        "incident": incident,
        "retrieved_nist_context": nist_context
    }

    return f"""
You are an industrial cybersecurity investigation assistant.

This is a SIMULATED industrial control system incident.

Analyze only the supplied incident information.

INCIDENT AND RETRIEVED CONTEXT:

{json.dumps(prompt_data, indent=2, ensure_ascii=False)}

STRICT RULES:

1. Only observed_evidence contains confirmed observations.

2. initial_hypotheses are possibilities, not confirmed facts.

3. unknowns must remain unknown.

4. Do not invent devices, users, IP addresses, malware,
   command contents, attacker identities, or attack actions.

5. Do not claim that a MITRE technique occurred.
   Python will separately list retrieved techniques as
   unverified candidates.

6. Retrieved NIST passages may provide background context.
   Do not claim that a passage supports a specific response
   recommendation unless that support has been independently
   established.

7. Do not invent NIST guidance or page references.

8. Do not recommend autonomous PLC changes, shutdowns,
   or direct control-system operations.

9. Recommend investigation and evidence preservation only.

Return ONLY valid JSON in this format:

{{
    "incident_summary": "A cautious summary based only on observations",
    "nist_context_summary": "A brief description of relevant retrieved background, or an empty string",
    "uncertainties": [
        "Information that cannot currently be confirmed"
    ]
}}

Do not include Markdown or text outside the JSON.
"""


# ============================================================
# 6. CALL LOCAL QWEN MODEL
# ============================================================

def analyze_with_qwen(incident, sources):

    prompt = build_prompt(incident, sources)

    payload = {
        "model": MODEL_NAME,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are a cautious cybersecurity investigation "
                    "assistant. Never invent incident facts. "
                    "Return valid JSON only."
                )
            },
            {
                "role": "user",
                "content": prompt
            }
        ],
        "format": "json",
        "stream": False,
        "options": {
            "temperature": 0.1
        }
    }

    request = urllib.request.Request(
        OLLAMA_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    try:
        with urllib.request.urlopen(request, timeout=180) as response:
            result = json.loads(response.read().decode("utf-8"))

        return result["message"]["content"]

    except urllib.error.URLError as error:
        raise RuntimeError(
            "Could not connect to Ollama. Make sure Ollama is running. "
            f"Details: {error}"
        ) from error

    except (KeyError, json.JSONDecodeError) as error:
        raise RuntimeError(
            f"Unexpected Ollama response: {error}"
        ) from error


# ============================================================
# 7. DETERMINISTIC VALIDATION
# ============================================================

def build_technique_candidates(sources):

    candidates = []

    for technique in sources["techniques"].values():

        candidates.append({
            "technique_id": technique["technique_id"],
            "name": technique["name"],
            "url": technique["url"],

            "mapping_status": "unverified_candidate",

            "reason": (
                "This technique was retrieved by similarity search. "
                "Retrieval alone does not establish that the technique "
                "occurred in this incident."
            ),

            "supporting_evidence": [],

            "human_review_required": True
        })

    return candidates


def build_investigation_recommendations(incident):

    recommendations = []

    observed = incident["observed_evidence"]
    unknowns = incident["unknowns"]

    if not observed:
        return recommendations

    recommendations.append({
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
        "human_approval_required": True
    })

    if unknowns:
        recommendations.append({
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
            "human_approval_required": True
        })

    return recommendations


def validate_analysis(raw_output, incident, sources):

    try:
        analysis = json.loads(raw_output)

    except json.JSONDecodeError:
        return {
            "status": "validation_failed",
            "error": "Qwen returned invalid JSON.",
            "raw_output": raw_output
        }

    if not isinstance(analysis, dict):
        return {
            "status": "validation_failed",
            "error": "Qwen output must be a JSON object."
        }

    summary = analysis.get("incident_summary", "")

    if not isinstance(summary, str):
        summary = ""

    context_summary = analysis.get("nist_context_summary", "")

    if not isinstance(context_summary, str):
        context_summary = ""

    uncertainties = analysis.get("uncertainties", [])

    if not isinstance(uncertainties, list):
        uncertainties = []

    # Preserve original unknowns even if Qwen omits them.
    uncertainties = list(dict.fromkeys(
        incident["unknowns"] +
        [str(item) for item in uncertainties if isinstance(item, str)]
    ))

    # Technique retrieval is not confirmation.
    technique_candidates = build_technique_candidates(sources)

    # Recommendations are generated by Python.
    # No NIST citations are attached without semantic verification.
    recommendations = build_investigation_recommendations(incident)

    return {
        "status": "success",
        "incident_id": incident["incident_id"],

        "incident_summary": summary,

        "observed_evidence": incident["observed_evidence"],

        "initial_hypotheses": incident["initial_hypotheses"],

        "unknowns": incident["unknowns"],

        "mitre_assessment": {
            "confirmed_techniques": [],
            "candidate_techniques": technique_candidates,
            "assessment": (
                "No technique is confirmed by this pipeline. "
                "Retrieved candidates require evidence-based "
                "analyst review."
            )
        },

        "nist_context": {
            "summary": context_summary,
            "retrieved_passages": [
                {
                    "page": passage["page"],
                    "excerpt": passage["content"][:1000],
                    "status": "retrieved_context_not_verified_guidance"
                }
                for passage in sources["nist_passages"]
            ],
            "citation_warning": (
                "A retrieved page number confirms retrieval only. "
                "It does not prove that the passage supports a "
                "specific recommendation."
            )
        },

        "uncertainties": uncertainties,

        "recommendations": recommendations,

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
            "Human review is required before operational response."
        ]
    }


# ============================================================
# 8. MAIN RAG PIPELINE
# ============================================================

def run_rag_pipeline(incident):

    incident = validate_incident(incident)

    print("\n" + "=" * 55)
    print("RIGSHIELD AI - GROUNDED ANALYSIS")
    print("=" * 55)

    # ---------------- RETRIEVAL ----------------

    print("\n[1/4] Retrieving MITRE and NIST knowledge...")

    retrieval_query = format_incident_for_retrieval(incident)

    retrieval_results = retrieve_knowledge(
        retrieval_query,
        top_k=5
    )

    sources = prepare_sources(retrieval_results)

    print("Knowledge retrieval completed.")

    print(
        "Retrieved MITRE candidates:",
        len(sources["techniques"])
    )

    print(
        "Retrieved NIST passages:",
        len(sources["nist_passages"])
    )

    if not sources["techniques"] and not sources["nist_passages"]:
        raise RuntimeError("No usable knowledge was retrieved.")

    # ---------------- QWEN ----------------

    print("\n[2/4] Sending context to Qwen...")

    raw_output = analyze_with_qwen(incident, sources)

    print("Qwen analysis completed.")

    # ---------------- VALIDATION ----------------

    print("\n[3/4] Applying deterministic validation...")

    final_result = validate_analysis(
        raw_output,
        incident,
        sources
    )

    print("Validation completed.")

    # ---------------- TRACEABILITY ----------------

    final_result["retrieved_sources"] = {
        "mitre": [
            {
                "technique_id": item["technique_id"],
                "name": item["name"],
                "url": item["url"]
            }
            for item in sources["techniques"].values()
        ],
        "nist_pages": sorted(set(
            item["page"] for item in sources["nist_passages"]
        ))
    }

    print("\n[4/4] Analysis ready.")

    return final_result


# ============================================================
# 9. SAVE ANALYSIS
# ============================================================

def save_analysis(result):

    project_root = Path(__file__).resolve().parents[2]

    output_directory = (
        project_root / "knowledge_base" / "processed"
    )

    output_directory.mkdir(parents=True, exist_ok=True)

    output_file = output_directory / OUTPUT_FILENAME

    with open(output_file, "w", encoding="utf-8") as file:
        json.dump(
            result,
            file,
            indent=4,
            ensure_ascii=False
        )

    print("\nAnalysis saved to:")
    print(output_file)


# ============================================================
# 10. SYNTHETIC TEST INCIDENT
# ============================================================

if __name__ == "__main__":

    test_incident = {
        "incident_id": "SYN-001",

        "observed_evidence": [
            "Unusual commands were sent to a PLC."
        ],

        "initial_hypotheses": [
            "The commands may represent unauthorized control activity."
        ],

        "unknowns": [
            "Source of the commands",
            "Actual command contents",
            "Whether the commands were authorized",
            "Whether the PLC executed the commands"
        ]
    }

    try:

        result = run_rag_pipeline(test_incident)

        print("\n" + "=" * 55)
        print("RIGSHIELD AI - GROUNDED ANALYSIS")
        print("=" * 55)

        print(json.dumps(
            result,
            indent=4,
            ensure_ascii=False
        ))

        save_analysis(result)

    except Exception as error:

        print("\nRAG pipeline failed:")
        print(error)
