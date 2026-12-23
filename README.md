<div align="center">

# 🛡️ RigShield AI

### Multi-Agent AI-Powered Industrial OT Security & Threat Investigation Platform

**Intelligent Threat Detection • Context-Aware Investigation • Safety-Aware Response**

[![Python](https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.168-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-19.3-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-7.0-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![LangGraph](https://img.shields.io/badge/Orchestration-LangGraph-1C3C3C)](https://langchain-ai.github.io/langgraph/)
[![ChromaDB](https://img.shields.io/badge/Vector%20DB-ChromaDB-FF6F00)](https://www.trychroma.com/)
[![Tests](https://img.shields.io/badge/Tests-103%2F103%20Passing-2EA44F)](RIGSHIELD_E2E_VALIDATION_REPORT.md)
[![Status](https://img.shields.io/badge/Status-Academic%20Prototype-blue)](#-safety-considerations-and-limitations)

[Overview](#-project-overview) • [Features](#-key-features) • [Architecture](#-system-architecture) • [Workflows](#-detection-architecture) • [Installation](#-installation-and-execution) • [Validation](#-testing-and-validation-results) • [Safety](#-safety-considerations-and-limitations)

</div>

---

## 📋 Project Overview

**RigShield AI** is an academic industrial cybersecurity platform designed to monitor simulated Operational Technology (OT) and Industrial Control System (ICS) environments, detect suspicious Modbus/network activity and physical process anomalies, investigate alerts through a multi-agent workflow, and present safety-aware response recommendations with mandatory human approval.

It bridges **machine learning detection**, **deterministic risk scoring**, **Retrieval-Augmented Generation (RAG)** grounded in **MITRE ATT&CK for ICS** and **NIST SP 800-82r3**, **LangGraph orchestration**, and **JSON-backed case management** inside a **React + TypeScript** dashboard.

**Core questions RigShield AI helps an OT security analyst answer:**
- What is happening across the simulated PLC, SCADA, and sensor telemetry?
- Is the activity a network/Modbus intrusion or a physical process anomaly?
- What concrete evidence supports the alert, and what facts remain unverified?
- Which MITRE ATT&CK for ICS techniques and NIST SP 800-82r3 controls are relevant?
- What is the safest advisory response requiring human sign-off?

---

## ✨ Key Features

| Domain | Capabilities |
|---|---|
| **🏭 Industrial Simulation** | Simulated Modbus TCP PLC server (`127.0.0.1:5020`), sensor publisher (`NORMAL` / `ATTACK` modes), SCADA polling client, and attack event simulator (`Simulator/`). |
| **🤖 Dual ML Detection** | Random Forest classifier (`intrusion_model.pkl`) for Modbus/network security events and Autoencoder (`process_autoencoder.pkl`) for continuous sensor telemetry anomalies (`detection/`). |
| **📚 OT Threat Intelligence** | Semantic retrieval over **MITRE ATT&CK for ICS** and **NIST SP 800-82r3** stored in a local **ChromaDB** vector database (`knowledge_base/chroma_db/`). |
| **🧠 Multi-Agent Investigation** | LangGraph `StateGraph` coordinating validation, parallel Risk + RAG execution, Investigation Agent gap analysis, Response Rule Engine, and Case Creation (`intelligence/`). |
| **🛡️ Safety-Aware Governance** | Deterministic risk scoring (`intelligence/risk/`), advisory-only response recommendations, explicit `human_review_required: true`, and `autonomous_action_permitted: false`. |
| **📁 Case & Audit Management** | Atomic JSON case persistence (`incident_cases/active/` & `closed/`), duplicate-alert protection, analyst Approve/Reject action logging, and full audit history. |
| **🖥️ React OT Dashboard** | 7-view interface (`Dashboard`, `Plant Monitoring`, `Security Alerts`, `Investigations`, `Reports`, `System Control`, `Settings`) built with React, TypeScript, and Vite (`frontend/`). |

---

## 🧰 Technology Stack

| Layer | Technologies |
|---|---|
| **Backend & API** | Python 3.13, FastAPI `0.168.4`, Uvicorn `0.58.0`, Pydantic `2.14.4` |
| **Frontend** | React `19.3.1`, TypeScript `~7.0.2`, Vite `8.4.3` |
| **Machine Learning** | Scikit-learn `1.9.1`, PyTorch `2.6.0`, Pandas `3.1.2`, NumPy `2.5.5` |
| **AI & RAG** | LangGraph `1.3.5`, ChromaDB `1.5.9`, Sentence Transformers `6.3.0`, Ollama `0.6.5` |
| **Threat Intelligence** | MITRE ATT&CK for ICS (`ics-attack.json`), NIST SP 800-82r3 (`NIST_SP_800-82r3.pdf`) |
| **OT Simulation** | Modbus TCP, PyModbus `3.11.4` |
| **Testing** | Python `unittest` (103 tests), TypeScript `tsc` & Vite production build |

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    SIM["Industrial Power Plant Simulator\n(PLC Server, Sensor Publisher, SCADA Client)"] -->|"Modbus TCP :5020\n& process_telemetry.jsonl"| DET["Detection Engine\n(detection/pipeline_runner.py)"]
    ATK["Attack Simulator\n(security_events.jsonl)"] --> DET

    DET -->|"Unified Alerts\n(alerts.jsonl)"| API["FastAPI Backend\n(backend/main.py :8000)"]
    UI["React + TypeScript Dashboard\n(frontend/ :5173)"] <-->|"REST / JSON\nCORS"| API

    API -->|"POST /api/investigate/{alert_id}\nor POST /api/investigate"| LG["LangGraph Orchestrator\n(intelligence/orchestration/graph.py)"]

    LG -->|"Parallel"| RISK["Deterministic Risk Engine\n(intelligence/risk/risk_engine.py)"]
    LG -->|"Parallel"| RAG["MITRE ICS & NIST RAG\n(intelligence/rag/)"]

    RISK --> INV["Investigation Agent\n(intelligence/agents/investigation_agent.py)"]
    RAG --> INV
    INV --> RESP["Response Rule Engine\n(intelligence/agents/response_rule_engine.py)"]
    RESP -->|"Advisory Only\nHuman Approval Required"| CM["Case Manager\n(intelligence/case_management/)"]
    CM -->|"Atomic JSON"| CASES["Persisted Cases\n(incident_cases/)"]
    CM --> API
```

---

## 🔄 Detection Architecture

RigShield AI enforces strict separation between **network intrusion detection** and **physical process anomaly detection** so each model operates only on the features it was trained for:

### 1. Network Intrusion Detection Pipeline
```text
Simulated Modbus / Network Events (security_events.jsonl)
  → Event Collector & Normalizer (event_collector.py, event_normalizer.py)
  → Random Forest Classifier (intrusion_model.pkl via predict.py & run_detection.py)
  → Unified Alert Manager (alert_manager.py → detection_source: "SECURITY")
```
- Evaluates `normal_modbus_read`, `unauthorized_device_connection`, `suspicious_modbus_write`, and `unusual_communication_frequency` using network features (`request_count`, `register_address`, `is_write`, `source_is_authorized`).

### 2. Industrial Process Anomaly Detection Pipeline
```text
Simulated Sensor Readings (process_telemetry.jsonl: temperature, pressure, voltage)
  → StandardScaler + MLP Autoencoder (process_autoencoder.pkl via telemetry_detector.py)
  → Reconstruction Error vs. Calibrated 95th-Percentile Threshold (telemetry_threshold.json)
  → Unified Alert Manager (alert_manager.py → detection_source: "TELEMETRY")
```
- `abnormal_process_reading` events in `security_events.jsonl` are intentionally excluded from `run_detection.py`'s `SUPPORTED_EVENTS` to avoid misapplying the network classifier and prevent duplicate process-anomaly alerts.

---

## 🤖 Multi-Agent Investigation Workflow

When an alert is investigated via `POST /api/investigate/{alert_id}` (or a manual simulated incident via `POST /api/investigate`), [`intelligence/orchestration/graph.py`](intelligence/orchestration/graph.py) executes the following LangGraph pipeline:

```mermaid
flowchart LR
    V["1. Validate Incident\n(validate_incident)"] -->|"Valid"| R["2a. Risk Engine\n(Deterministic Rules)"]
    V -->|"Valid"| G["2b. RAG Pipeline\n(MITRE + NIST)"]
    R --> I["3. Investigation Agent\n(Evidence Gaps & Steps)"]
    G --> I
    I --> P["4. Response Rule Engine\n(Advisory Actions)"]
    P --> A["5. Aggregate Results\n(human_review_required=True)"]
    A --> C["6. Case Manager\n(Save Case & Audit Log)"]
```

- **Duplicate Prevention**: Re-investigating the same `alert_id` returns the existing investigation and reuses the persisted case without creating duplicates.
- **Evidence Integrity**: Hypotheses and ML predictions are never promoted to confirmed evidence; missing information and unknowns are preserved explicitly.

---

## 📚 MITRE ATT&CK & NIST Intelligence Integration

- **Vector Store (`knowledge_base/chroma_db/`)**: Indexed embeddings of MITRE ATT&CK for ICS techniques (`mitre_ingestion.py`) and NIST SP 800-82r3 OT security guidance (`nist_ingestion.py`).
- **Grounded Retrieval (`intelligence/rag/retriever.py` & `rag_pipeline.py`)**:
  - Returns candidate MITRE ICS technique IDs (e.g., `T0855`, `T0840`, `T0842`) labeled as **unverified candidates** for analyst review.
  - Returns relevant NIST SP 800-82r3 page excerpts and optional local **Ollama** summary.
  - Degrades gracefully if Ollama or RAG is unavailable—never blocking deterministic risk scoring or investigation step generation.

---

## 📸 Application Screenshots

> *Placeholders below are reserved for live dashboard captures. No fabricated screenshots are included.*

| View | Screenshot Placeholder |
|---|---|
| **Dashboard Overview** | `![Dashboard Overview](docs/screenshots/dashboard.png)` *(Placeholder — capture `Dashboard` page)* |
| **Plant Monitoring** | `![Plant Monitoring](docs/screenshots/plant-monitoring.png)` *(Placeholder — capture `Plant Monitoring` page)* |
| **System Control (Sim Only)** | `![System Control](docs/screenshots/system-control.png)` *(Placeholder — capture `System Control` page)* |
| **Investigations & Case Audit** | `![Investigations](docs/screenshots/investigations.png)` *(Placeholder — capture `Investigations` page)* |

---

## ⚙️ Installation and Execution

### Prerequisites
- **Python 3.13** (verified on Windows 11 with Python `3.13.2`)
- **Node.js & npm** (for the React + Vite frontend)
- **Ollama** (optional, for local LLM summarization in `rag_pipeline.py`)

### 1. Clone & Set Up Python Environment
```powershell
git clone https://github.com/Kaasish007/RigShield-AI.git
cd RigShield-AI
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 2. Start the FastAPI Backend (Port `8000`)
```powershell
$env:PYTHONPATH = "."
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```
Interactive API docs: `http://127.0.0.1:8000/docs`

### 3. Start the React Frontend (Port `5173`)
In a separate terminal:
```powershell
cd frontend
npm install
npm run dev -- --port 5173
```
Open `http://localhost:5173` in your browser.

<details>
<summary><strong>📡 Available Backend API Endpoints</strong></summary>

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Backend health & simulator/detection availability |
| `GET` | `/api/system/status` | Live status of all 4 simulator subprocesses and detection runner |
| `POST` | `/api/system/start` | Start PLC server, sensor publisher, SCADA client, attack simulator & detection |
| `POST` | `/api/system/stop` | Stop simulator and detection subprocesses |
| `GET` | `/api/telemetry/latest` | Latest reading from `data/simulated_logs/process_telemetry.jsonl` |
| `GET` | `/api/alerts/history` | All alerts from `data/simulated_logs/alerts.jsonl` |
| `GET` | `/api/alerts/new` | Incremental unread alerts using `backend/api_alert_position.txt` |
| `GET` | `/api/alerts/{alert_id}` | Retrieve a single alert by ID |
| `POST` | `/api/investigate/{alert_id}` | Convert alert to incident, run LangGraph, and persist case |
| `POST` | `/api/investigate` | Submit a manual simulated incident directly to LangGraph |
| `GET` | `/api/investigations/{id}` | Retrieve an in-memory investigation record |
| `GET` | `/api/cases?status=ALL\|OPEN\|CLOSED` | List persisted case summaries |
| `GET` | `/api/cases/{case_id}` | Retrieve full case details, pipeline outputs, and audit history |
| `POST` | `/api/cases/{case_id}/approve` | Record analyst `APPROVED` or `REJECTED` decision on an advisory action |
| `POST` | `/api/cases/{case_id}/close` | Close an open case with an analyst reason |
| `POST` | `/api/cases/{case_id}/reopen` | Reopen a closed case with an analyst reason |
| `POST` | `/api/cases/{case_id}/events` | Append a custom analyst audit event |

</details>

---

## 📁 Project Folder Structure

<details open>
<summary><strong>Repository Layout</strong></summary>

```text
RigShield-AI/
├── Simulator/                    # Virtual PLC, SCADA client, sensor publisher & attack simulator
├── detection/                    # Random Forest & Autoencoder models, pipeline_runner & alert_manager
├── intelligence/
│   ├── agents/                   # Investigation agent, response rule engine & action catalogue
│   ├── case_management/          # CaseManager, schema validation & atomic JSON storage
│   ├── orchestration/            # LangGraph StateGraph workflow (graph.py)
│   ├── rag/                      # MITRE ICS & NIST ingestion, ChromaDB retriever & RAG pipeline
│   └── risk/                     # Deterministic OT risk engine (risk_engine.py)
├── backend/
│   ├── main.py                   # FastAPI application & REST endpoints
│   └── services/                 # Subprocess lifecycle, alert reader & investigation services
├── frontend/                     # React + TypeScript + Vite dashboard
├── knowledge_base/               # Raw MITRE/NIST sources, ChromaDB store & processed JSONs
├── data/simulated_logs/          # Simulated telemetry, security events & unified alerts
├── incident_cases/               # Persisted JSON incident cases (active/ and closed/)
├── tests/                        # 103 automated unittest unit & integration tests
├── requirements.txt              # Pinned Python dependencies
├── RIGSHIELD_E2E_VALIDATION_REPORT.md
└── README.md
```

</details>

---

## 🧪 Testing and Validation Results

Run the full Python test suite and frontend production build:
```powershell
# Python unit & integration tests
$env:PYTHONPATH = "."
.\.venv\Scripts\python.exe -m unittest discover -s tests

# Frontend TypeScript check & Vite production build
cd frontend
npm run build
```

| Check | Result | Evidence |
|---|---|---|
| **Python Unit & Integration Suite** | **103 / 103 Passed** (`0` failed, `0` skipped) | Executed via `unittest discover -s tests` (`2.632s`) |
| **Frontend Build (`tsc && vite build`)** | **Passed** (`0` errors) | Built `dist/` in `427ms` |
| **Live Simulator & Detection Lifecycle** | **Passed** | Verified `Start Simulation` (`4/4` processes + `detection.pipeline_runner`), `NORMAL`/`ATTACK` telemetry & `Stop Simulation` |
| **Alert-to-Investigation & Case Persistence** | **Passed** | Verified `POST /api/investigate/{alert_id}`, MITRE/NIST RAG, duplicate prevention, and `CaseManager` persistence |
| **Human Approval & Audit Trail** | **Passed** | Verified `Approve Advisory Action` / `Reject` recording in `audit_history` |

Full validation evidence is documented in [`RIGSHIELD_E2E_VALIDATION_REPORT.md`](RIGSHIELD_E2E_VALIDATION_REPORT.md).

---

## 🔐 Safety Considerations and Limitations

### Safety Invariants
- **Simulation Only**: Operates exclusively on a local Modbus TCP simulation (`127.0.0.1:5020`). Never connects to real PLCs or industrial equipment.
- **Advisory Responses Only**: `human_review_required: true` and `autonomous_action_permitted: false` are enforced across the LangGraph pipeline and FastAPI boundary.
- **Deterministic Risk Scoring**: Risk scores and severity are computed deterministically by `risk_engine.py`; the LLM cannot override risk scores.

### Known Limitations
- **Academic Prototype**: Not certified or intended for production OT/ICS environments.
- **Benign Scikit-learn Warning**: `StandardScaler` emits a `UserWarning` about feature names during Autoencoder inference (predictions remain unaffected).
- **Local LLM Latency**: Running `rag_pipeline.py` with live local Ollama adds ~15–60s depending on model load; if Ollama is offline, RAG degrades gracefully while still returning retrieved MITRE/NIST records.
- **Telemetry vs. Security Event Split**: `attack_simulator.py` logs `abnormal_process_reading` to `security_events.jsonl` for simulation logging, where `run_detection.py` intentionally skips it (all process-anomaly detection runs through `process_telemetry.jsonl` + `telemetry_detector.py`).

---

## 🔭 Future Enhancements

- Integrate typed asset inventory and change-management records into the `evidence` bundle passed to `risk_engine.py` for higher risk coverage.
- Add real-time WebSocket or Server-Sent Events (SSE) streaming for live telemetry and alerts in place of polling.
- Support configurable alert auto-triage policies while preserving human-in-the-loop approval for all operational actions.
- Package backend and frontend with Docker Compose for single-command lab deployment.

---

## 👨‍💻 Developer Information

**Guru Kaasish M.**  
Integrated M.Sc. Cyber Security — PSG College of Technology  

- Focus Areas: Industrial OT/ICS Cybersecurity, AI Security Engineering, Threat Intelligence & Multi-Agent Systems
- Repository: [github.com/Kaasish007/RigShield-AI](https://github.com/Kaasish007/RigShield-AI)

---

<div align="center">
  <strong>Built with a focus on industrial cybersecurity, evidence integrity, and safety-aware AI.</strong>
</div>
