import { useState, useEffect, useRef } from "react";
import "./App.css";
import "./pages.css";
import { DashboardPage } from "./pages/DashboardPage";
import { PlantMonitoringPage } from "./pages/PlantMonitoringPage";
import { ReportsPage } from "./pages/ReportsPage";
import { SystemControlPage } from "./pages/SystemControlPage";
import { SettingsPage } from "./pages/SettingsPage";
import {
  loadPreferences,
  savePreferences,
  type FrontendPreferences,
} from "./lib/preferences";
import { api } from "./lib/api";

type MetricCardProps = {
  title: string;
  value: string;
  description: string;
  color?: string;
};

function MetricCard({
  title,
  value,
  description,
  color = "#e2e8f0",
}: MetricCardProps) {
  return (
    <div className="metric-card">
      <p className="metric-title">{title}</p>

      <h2 style={{ color }}>{value}</h2>

      <p className="metric-description">{description}</p>
    </div>
  );
}

type Telemetry = {
  event_id: string;
  event_type: string;
  device_id: string;
  temperature: number;
  pressure: number;
  voltage: number;
  mode: string;
  timestamp: string;
};

export function TelemetryPanel() {
  const [data, setData] = useState<Telemetry | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    async function fetchTelemetry() {
      try {
        const response = await fetch(
          "http://127.0.0.1:8000/api/telemetry/latest"
        );

        if (!response.ok) {
          throw new Error("Failed to fetch telemetry");
        }

        const result: Telemetry = await response.json();

        setData(result);
        setError("");
      } catch {
        setError("Backend connection unavailable");
      }
    }

    fetchTelemetry();

    const interval = setInterval(fetchTelemetry, 5000);

    return () => clearInterval(interval);
  }, []);

  if (error) {
    return (
      <section className="telemetry-panel">
        <p className="telemetry-error">{error}</p>
      </section>
    );
  }

  if (!data) {
    return (
      <section className="telemetry-panel">
        <p className="telemetry-loading">Loading telemetry...</p>
      </section>
    );
  }

  return (
    <section className="telemetry-panel">
      <div className="section-header">
        <div>
          <h2>Live Plant Telemetry</h2>
          <p>Latest readings from simulated PLC</p>
        </div>

        <span className="simulation-badge">{data.mode}</span>
      </div>

      <div className="telemetry-grid">
        <div className="telemetry-card">
          <p>Temperature</p>
          <h2>{data.temperature.toFixed(2)} °C</h2>
        </div>

        <div className="telemetry-card">
          <p>Pressure</p>
          <h2>{data.pressure.toFixed(2)}</h2>
        </div>

        <div className="telemetry-card">
          <p>Voltage</p>
          <h2>{data.voltage.toFixed(2)} V</h2>
        </div>
      </div>

      <div className="telemetry-footer">
        <p className="telemetry-device">Device: {data.device_id}</p>
        <p className="telemetry-time">Last update: {data.timestamp}</p>
      </div>
    </section>
  );
}

export function PlantOverview() {
  const equipment = [
    { name: "Raw Material Tank", type: "TANK-01", status: "Standby" },
    { name: "Industrial Pump", type: "PUMP-01", status: "Standby" },
    { name: "Process Reactor", type: "REACTOR-01", status: "Standby" },
    { name: "Storage Tank", type: "TANK-02", status: "Standby" },
  ];

  return (
    <section className="plant-overview">
      <div className="section-header">
        <div>
          <h2>Industrial Plant Overview</h2>
          <p>Simulated industrial process schematic</p>
        </div>

        <span className="simulation-badge">SIMULATION</span>
      </div>

      <div className="process-flow">
        {equipment.map((item, index) => (
          <div className="process-step" key={item.type}>
            <div className="equipment">
              <div className="equipment-icon">
                {index === 0 || index === 3
                  ? "▤"
                  : index === 1
                  ? "⚙"
                  : "▥"}
              </div>

              <h3>{item.name}</h3>
              <p>{item.type}</p>

              <span className="equipment-status">{item.status}</span>
            </div>

            {index < equipment.length - 1 && (
              <div className="process-arrow">→</div>
            )}
          </div>
        ))}
      </div>

      <div className="telemetry-notice">
        <span className="notice-dot"></span>
        Simulated equipment schematic — individual equipment telemetry
        integration is pending.
      </div>
    </section>
  );
}

type SecurityAlert = {
  alert_id: string;
  event_id: string;
  timestamp: string;
  alert_created_at: string;
  event_type: string;
  detection_source?: string | null; // "SECURITY" or "TELEMETRY" (older alerts have none)
  source_ip: string | null; // null for telemetry alerts
  device_id?: string | null; // e.g. "PLC_01" (null for network alerts)
  severity: string;
  confidence: number | null; // null for telemetry (autoencoder) alerts
  reconstruction_error?: number | null;
  threshold?: number | null;
  status: string;
  description: string;
};

function formatConfidence(value: number | null | undefined): string {
  return value === null || value === undefined ? "Not available" : `${value}%`;
}



function AlertDetails({ alertId, onClose }: {
  alertId: string;
  onClose: () => void;
}) {
  const [alert, setAlert] = useState<SecurityAlert | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const panelRef = useRef<HTMLDivElement>(null);

  // When the details open, bring the panel into view so it is not left
  // off-screen if the user had scrolled far down the alert list.
  useEffect(() => {
    panelRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  }, [alertId]);

  useEffect(() => {
    // "cancelled" stops old requests from updating the screen if the user
    // clicks Back or picks another alert before the response arrives.
    let cancelled = false;

    async function fetchAlertDetails() {
      try {
        setLoading(true);
        setError("");
        setAlert(null);

        const response = await fetch(
          `http://127.0.0.1:8000/api/alerts/${encodeURIComponent(alertId)}`
        );

        if (response.status === 404) {
          throw new Error("not-found");
        }

        if (!response.ok) {
          throw new Error("server-error");
        }

        const data: SecurityAlert = await response.json();

        // Missing-alert guard: the backend replied, but with nothing usable.
        if (!data || !data.alert_id) {
          throw new Error("not-found");
        }

        if (!cancelled) {
          setAlert(data);
        }
      } catch (err) {
        if (!cancelled) {
          setError(
            err instanceof Error && err.message === "not-found"
              ? "This alert could not be found. It may have been removed."
              : "Failed to load alert details. Please check that the backend is running."
          );
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    }

    fetchAlertDetails();

    return () => {
      cancelled = true;
    };
  }, [alertId]);

  return (
    <div className="panel" ref={panelRef}>
      <button onClick={onClose}>← Back to Alerts</button>

      <h2>Alert Details</h2>

      {loading && <p>Loading alert details...</p>}

      {!loading && error && <p className="alert-error">{error}</p>}

      {!loading && !error && alert && (
        <>
          <p><strong>Alert ID:</strong> {alert.alert_id}</p>
          <p><strong>Event ID:</strong> {alert.event_id}</p>
          <p><strong>Event Type:</strong> {alert.event_type}</p>
          <p><strong>Severity:</strong> {alert.severity}</p>
          <p><strong>Confidence:</strong> {formatConfidence(alert.confidence)}</p>
          <p><strong>Status:</strong> {alert.status}</p>
          <p><strong>Source IP:</strong> {alert.source_ip ?? "Not available"}</p>
          <p><strong>Description:</strong> {alert.description}</p>
          <p><strong>Event Time:</strong> {alert.timestamp}</p>
          <p><strong>Alert Created:</strong> {alert.alert_created_at}</p>
        </>
      )}
    </div>
  );
}

// ==============================
// SECURITY ALERTS PAGE (SOC-style layout)
// ==============================

type AlertFilters = {
  timeRange: string;
  severity: string;
  eventType: string;
  asset: string;
  status: string;
};

const DEFAULT_FILTERS: AlertFilters = {
  timeRange: "all",
  severity: "all",
  eventType: "all",
  asset: "all",
  status: "all",
};

// "hours: null" means no time limit.
const TIME_RANGES = [
  { value: "all", label: "All time", hours: null },
  { value: "1h", label: "Last hour", hours: 1 },
  { value: "24h", label: "Last 24 hours", hours: 24 },
  { value: "7d", label: "Last 7 days", hours: 24 * 7 },
  { value: "30d", label: "Last 30 days", hours: 24 * 30 },
];

// Special value for alerts that have no device_id (e.g. network alerts).
const NO_ASSET = "__no_asset__";

const SEVERITIES = ["HIGH", "MEDIUM", "LOW"];

function formatTimestamp(value: string): string {
  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return value;
  }

  return date.toLocaleString("en-GB", {
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

// Shows a value, or a muted "Not available" text when the backend has none.
function OrUnavailable({ value }: { value: string | number | null | undefined }) {
  if (value === null || value === undefined || value === "") {
    return <span className="sa-muted">Not available</span>;
  }

  return <>{value}</>;
}

async function readErrorMessage(response: Response, fallback: string) {
  try {
    const body = await response.json();

    if (body && typeof body.detail === "string") {
      return body.detail;
    }
  } catch {
    // The body was not JSON - use the fallback text.
  }

  return fallback;
}

type RiskFactorBreakdown = {
  factor: string;
  value: string;
  points: number | null;
  max_points: number;
  rule_id?: string;
  explanation?: string;
};

type RiskResult = {
  status?: string;
  risk_score?: number | null;
  score_range?: { minimum: number; maximum: number };
  coverage_percent?: number;
  severity?: {
    category?: string;
    qualifier?: string;
    explanation?: string;
  };
  score_breakdown?: RiskFactorBreakdown[];
  triggered_rules?: string[];
  missing_information?: string[];
  warnings?: string[];
};

type MitreCandidate = {
  technique_id: string;
  name: string;
  url?: string | null;
  mapping_status?: string;
  description?: string;
  human_review_required?: boolean;
};

type NistPassage = {
  page: number;
  excerpt: string;
  citation_status?: string;
};

type RagResult = {
  status?: string;
  error?: string | null;
  llm_status?: string;
  llm_draft?: string | null;
  nist_context?: {
    summary?: string | null;
    summary_status?: string;
  };
  citation_warning?: string;
  retrieval_errors?: {
    embedding?: string | null;
    mitre?: string | null;
    nist?: string | null;
  };
  technique_candidates?: MitreCandidate[];
  confirmed_techniques?: string[];
  nist_passages?: NistPassage[];
  uncertainties?: string[];
};

type EvidenceGap = {
  gap_id: string;
  description: string;
  priority: string;
  source?: string;
  sources?: string[];
};

type InvestigationStep = {
  step_id: string;
  related_gap?: string | null;
  priority: string;
  action: string;
  purpose?: string;
  human_approval_required?: boolean;
};

type InvestigationAgentResult = {
  status?: string;
  investigation_summary?: string;
  evidence_gaps?: EvidenceGap[];
  investigation_steps?: InvestigationStep[];
  limitations?: string[];
};

type ResponseRecommendation = {
  action_id: string;
  name: string;
  category?: string;
  description?: string;
  priority: string;
  operational_impact?: string;
  safety_considerations?: string[];
  approval_required?: boolean;
  autonomous_execution_permitted?: boolean;
  matched_conditions?: string[];
};

type ResponseResult = {
  status?: string;
  triggered_conditions?: string[];
  recommendation_count?: number;
  recommendations?: ResponseRecommendation[];
};

type InvestigationFinalResult = {
  incident_id?: string | null;
  validation?: string;
  risk_status?: string;
  rag_status?: string;
  investigation_status?: string;
  response_status?: string;
  case_status?: string | null;
  case_id?: string | null;
  risk_error?: string | null;
  rag_error?: string | null;
  investigation_error?: string | null;
  response_error?: string | null;
  case_error?: string | null;
  risk_result?: RiskResult | null;
  rag_result?: RagResult | null;
  investigation_result?: InvestigationAgentResult | null;
  response_result?: ResponseResult | null;
  human_review_required?: boolean;
  autonomous_action_permitted?: boolean;
};

type InvestigationRecord = {
  investigation_id: string;
  alert_id: string;
  case_id?: string | null;
  case_status?: string | null;
  status: string;
  created_at: string;
  result: InvestigationFinalResult;
};

type CaseSummary = {
  case_id: string;
  incident_id: string;
  status: string;
  created_at: string;
  updated_at: string;
};

type PersistedCase = {
  case_id: string;
  incident_id: string;
  metadata: {
    created_at: string;
    updated_at: string;
    closed_at: string | null;
    status: string;
    source: string;
  };
  incident: Record<string, unknown>;
  evidence: Record<string, unknown> | null;
  pipeline: InvestigationFinalResult;
  audit_history: Array<{
    event_id: string;
    event: string;
    timestamp: string;
    description: string;
  }>;
};

function severityBadgeClass(level: string | undefined | null): string {
  const normalized = (level ?? "").toLowerCase();

  if (normalized === "critical" || normalized === "high") {
    return "high";
  }

  if (normalized === "medium") {
    return "medium";
  }

  if (normalized === "low") {
    return "low";
  }

  return "neutral";
}

function statusBadgeClass(status: string | undefined | null): string {
  const normalized = (status ?? "").toLowerCase();

  if (normalized === "completed" || normalized === "success" || normalized === "created" || normalized === "existing") {
    return "ok";
  }

  if (normalized === "partial") {
    return "warn";
  }

  if (normalized === "failed" || normalized === "error") {
    return "err";
  }

  return "neutral";
}

function deriveOverallStatusFromPipeline(pipeline: InvestigationFinalResult): string {
  if (pipeline.validation && pipeline.validation !== "valid") {
    return "FAILED";
  }

  const stages = [
    pipeline.risk_status,
    pipeline.rag_status,
    pipeline.investigation_status,
    pipeline.response_status,
  ];

  if (stages.every((s) => s === "error" || s === "failed")) {
    return "FAILED";
  }

  if (stages.some((s) => s !== "success") || pipeline.case_status === "error") {
    return "PARTIAL";
  }

  return "COMPLETED";
}

function getOllamaWarning(pipeline: InvestigationFinalResult): string | null {
  const ragError = pipeline.rag_error ?? pipeline.rag_result?.error ?? "";
  const llmStatus = pipeline.rag_result?.llm_status;

  if (/ollama|qwen/i.test(ragError)) {
    return `Ollama LLM analysis unavailable: ${ragError}. Retrieved MITRE and NIST records are still displayed when available.`;
  }

  if (llmStatus === "failed") {
    return "Ollama LLM summary failed. Retrieved MITRE and NIST records are shown without an LLM-generated summary.";
  }

  if (llmStatus === "not_called") {
    return "LLM summary was not called for this investigation run.";
  }

  return null;
}

function InvestigationReportView({
  pipeline,
  overallStatus,
  detectorSeverity,
  caseId,
  caseStatus,
  createdAt,
  onApproveAction,
  approvalBusy,
}: {
  pipeline: InvestigationFinalResult;
  overallStatus: string;
  detectorSeverity?: string | null;
  caseId?: string | null;
  caseStatus?: string | null;
  createdAt?: string | null;
  onApproveAction?: (actionId: string, decision: "APPROVED" | "REJECTED") => void;
  approvalBusy?: boolean;
}) {
  const risk = pipeline.risk_result ?? null;
  const rag = pipeline.rag_result ?? null;
  const agent = pipeline.investigation_result ?? null;
  const response = pipeline.response_result ?? null;

  const riskSeverity = risk?.severity?.category ?? "UNAVAILABLE";
  const mitreCandidates = rag?.technique_candidates ?? [];
  const nistPassages = rag?.nist_passages ?? [];
  const evidenceGaps = agent?.evidence_gaps ?? [];
  const investigationSteps = agent?.investigation_steps ?? [];
  const recommendations = response?.recommendations ?? [];
  const limitations = agent?.limitations ?? [];
  const ollamaWarning = getOllamaWarning(pipeline);

  const stageErrors = [
    { label: "Risk Engine", error: pipeline.risk_error },
    { label: "RAG Pipeline", error: pipeline.rag_error },
    { label: "Investigation Agent", error: pipeline.investigation_error },
    { label: "Response Engine", error: pipeline.response_error },
    { label: "Case Manager", error: pipeline.case_error },
  ].filter((item): item is { label: string; error: string } => Boolean(item.error));

  return (
    <div className="inv-report">
      {/* Header status strip */}
      <div className="inv-status-strip">
        <div className="inv-status-group">
          <span className="inv-label">Investigation Status</span>
          <span className={`inv-badge ${statusBadgeClass(overallStatus)}`}>
            {overallStatus}
          </span>
        </div>

        <div className="inv-status-group">
          <span className="inv-label">Case ID</span>
          <span className="sa-mono inv-value">
            {caseId ?? pipeline.case_id ?? "Not created"}
          </span>
          {(caseStatus ?? pipeline.case_status) && (
            <span className={`inv-badge ${statusBadgeClass(caseStatus ?? pipeline.case_status)}`}>
              {caseStatus ?? pipeline.case_status}
            </span>
          )}
        </div>

        {createdAt && (
          <div className="inv-status-group">
            <span className="inv-label">Timestamp</span>
            <span className="inv-muted-text">{formatTimestamp(createdAt)}</span>
          </div>
        )}
      </div>

      {/* Honest safety & PARTIAL warnings */}
      <div className="inv-safety-banner">
        <span>
          Human Review Required:{" "}
          <strong>{pipeline.human_review_required === false ? "No" : "Yes"}</strong>
        </span>
        <span>
          Autonomous Action Permitted:{" "}
          <strong>{pipeline.autonomous_action_permitted ? "Yes" : "No"}</strong>
        </span>
      </div>

      {overallStatus === "PARTIAL" && (
        <div className="inv-warning-banner">
          <strong>PARTIAL Result:</strong> One or more pipeline stages did not
          complete with full success. Review stage statuses and errors below
          before relying on this assessment.
        </div>
      )}

      {overallStatus === "FAILED" && (
        <div className="sa-error">
          <strong>Investigation Failed:</strong> The workflow could not produce
          a valid investigation result.
        </div>
      )}

      {ollamaWarning && (
        <div className="inv-warning-banner">{ollamaWarning}</div>
      )}

      {/* Stage status pills */}
      <div className="inv-stage-grid">
        {[
          { label: "Risk Engine", status: pipeline.risk_status },
          { label: "RAG Pipeline", status: pipeline.rag_status },
          { label: "Investigation Agent", status: pipeline.investigation_status },
          { label: "Response Engine", status: pipeline.response_status },
          { label: "Case Manager", status: pipeline.case_status ?? caseStatus },
        ].map((stage) => (
          <div className="inv-stage-card" key={stage.label}>
            <span className="inv-label">{stage.label}</span>
            <span className={`inv-badge ${statusBadgeClass(stage.status)}`}>
              {stage.status ?? "not_run"}
            </span>
          </div>
        ))}
      </div>

      {/* Detector Severity vs Risk Engine Severity (kept strictly separate) */}
      <div className="inv-section">
        <h3>Risk Assessment &amp; Severity Comparison</h3>
        <div className="inv-severity-compare">
          <div className="evidence-card">
            <p>Detector Alert Severity</p>
            <div className="inv-severity-row">
              {detectorSeverity ? (
                <span className={`severity-badge ${severityBadgeClass(detectorSeverity)}`}>
                  {detectorSeverity}
                </span>
              ) : (
                <span className="sa-muted">Not included in case view</span>
              )}
            </div>
            <span className="inv-subnote">
              Assigned by the detection rule / alert manager
            </span>
          </div>

          <div className="evidence-card">
            <p>Risk Engine Severity</p>
            <div className="inv-severity-row">
              <span className={`severity-badge ${severityBadgeClass(riskSeverity)}`}>
                {riskSeverity}
              </span>
              {risk?.severity?.qualifier && (
                <span className="inv-subnote">
                  ({risk.severity.qualifier.replaceAll("_", " ")})
                </span>
              )}
            </div>
            <span className="inv-subnote">
              Computed deterministically from verified evidence
            </span>
          </div>

          <div className="evidence-card">
            <p>Risk Score &amp; Coverage</p>
            <h4>
              {risk?.risk_score !== null && risk?.risk_score !== undefined
                ? `${risk.risk_score} / 100`
                : "Undetermined"}
            </h4>
            <span className="inv-subnote">
              Coverage: {risk?.coverage_percent ?? 0}%
              {risk?.score_range
                ? ` · Range: ${risk.score_range.minimum}–${risk.score_range.maximum}`
                : ""}
            </span>
          </div>
        </div>

        {risk?.severity?.explanation && (
          <p className="inv-explanation">{risk.severity.explanation}</p>
        )}

        {risk?.score_breakdown && risk.score_breakdown.length > 0 && (
          <div className="inv-table-wrap">
            <table className="sa-table">
              <thead>
                <tr>
                  <th>Factor</th>
                  <th>Value</th>
                  <th>Points</th>
                  <th>Rule</th>
                </tr>
              </thead>
              <tbody>
                {risk.score_breakdown.map((item) => (
                  <tr key={item.factor}>
                    <td className="sa-capitalize">{item.factor.replaceAll("_", " ")}</td>
                    <td>{item.value}</td>
                    <td>
                      {item.points === null ? "—" : item.points} / {item.max_points}
                    </td>
                    <td className="sa-mono">{item.rule_id ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Investigation Summary & Evidence Gaps */}
      <div className="inv-section">
        <h3>Investigation Summary &amp; Evidence Gaps</h3>
        <p className="inv-explanation">
          {agent?.investigation_summary ?? "No investigation summary returned."}
        </p>

        {evidenceGaps.length === 0 ? (
          <p className="sa-muted">No evidence gaps reported.</p>
        ) : (
          <div className="inv-card-list">
            {evidenceGaps.map((gap) => (
              <div className="inv-item-card" key={gap.gap_id}>
                <div className="inv-item-top">
                  <span className="sa-mono inv-item-id">{gap.gap_id}</span>
                  <span className={`severity-badge ${severityBadgeClass(gap.priority)}`}>
                    {gap.priority.toUpperCase()}
                  </span>
                </div>
                <p>{gap.description}</p>
                {(gap.sources?.length || gap.source) && (
                  <span className="inv-subnote">
                    Source: {(gap.sources ?? [gap.source]).filter(Boolean).join(", ")}
                  </span>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Investigation Steps */}
      <div className="inv-section">
        <h3>Recommended Investigation Steps</h3>
        {investigationSteps.length === 0 ? (
          <p className="sa-muted">No investigation steps returned.</p>
        ) : (
          <div className="inv-card-list">
            {investigationSteps.map((step) => (
              <div className="inv-item-card" key={step.step_id}>
                <div className="inv-item-top">
                  <span className="sa-mono inv-item-id">{step.step_id}</span>
                  <div className="inv-chip-row">
                    {step.human_approval_required && (
                      <span className="inv-badge neutral">Approval required</span>
                    )}
                    <span className={`severity-badge ${severityBadgeClass(step.priority)}`}>
                      {step.priority.toUpperCase()}
                    </span>
                  </div>
                </div>
                <p>{step.action}</p>
                {step.purpose && <span className="inv-subnote">{step.purpose}</span>}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* MITRE ATT&CK for ICS candidates */}
      <div className="inv-section">
        <h3>MITRE ATT&amp;CK for ICS Candidates</h3>
        <p className="inv-subnote inv-mb">
          Unverified candidates retrieved from the knowledge base — human review
          required before confirming any technique mapping.
        </p>

        {mitreCandidates.length === 0 ? (
          <p className="sa-muted">No MITRE technique candidates were retrieved.</p>
        ) : (
          <div className="inv-card-list">
            {mitreCandidates.map((tech) => (
              <div className="inv-item-card" key={tech.technique_id}>
                <div className="inv-item-top">
                  <strong>
                    <span className="sa-mono">{tech.technique_id}</span> — {tech.name}
                  </strong>
                  <span className="inv-badge neutral">
                    {(tech.mapping_status ?? "unverified_candidate").replaceAll("_", " ")}
                  </span>
                </div>
                {tech.description && (
                  <p className="inv-clamp">{tech.description}</p>
                )}
                {tech.url && (
                  <a
                    className="inv-link"
                    href={tech.url}
                    target="_blank"
                    rel="noreferrer"
                  >
                    MITRE Reference ↗
                  </a>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* NIST SP 800-82 Context */}
      <div className="inv-section">
        <h3>NIST SP 800-82 Context</h3>
        {rag?.nist_context?.summary ? (
          <div className="inv-item-card inv-mb">
            <div className="inv-item-top">
              <strong>LLM Context Summary</strong>
              <span className="inv-badge neutral">
                {rag.nist_context.summary_status ?? "llm_unverified"}
              </span>
            </div>
            <p>{rag.nist_context.summary}</p>
          </div>
        ) : (
          <p className="sa-muted inv-mb">
            LLM-generated NIST summary unavailable (LLM status:{" "}
            {rag?.llm_status ?? "unavailable"}).
          </p>
        )}

        {nistPassages.length === 0 ? (
          <p className="sa-muted">No NIST passages were retrieved.</p>
        ) : (
          <div className="inv-card-list">
            {nistPassages.map((passage, index) => (
              <div className="inv-item-card" key={`${passage.page}-${index}`}>
                <div className="inv-item-top">
                  <strong>Page {passage.page}</strong>
                  <span className="inv-badge neutral">Retrieved context</span>
                </div>
                <p className="inv-clamp">{passage.excerpt}</p>
              </div>
            ))}
          </div>
        )}
        {rag?.citation_warning && (
          <p className="inv-subnote inv-mt">{rag.citation_warning}</p>
        )}
      </div>

      {/* Response Recommendations */}
      <div className="inv-section">
        <h3>Advisory Response Recommendations</h3>
        {recommendations.length === 0 ? (
          <p className="sa-muted">No response recommendations returned.</p>
        ) : (
          <div className="inv-card-list">
            {recommendations.map((action) => (
              <div className="inv-item-card" key={action.action_id}>
                <div className="inv-item-top">
                  <strong>
                    <span className="sa-mono">{action.action_id}</span> — {action.name}
                  </strong>
                  <div className="inv-chip-row">
                    {action.approval_required && (
                      <span className="inv-badge warn">Approval required</span>
                    )}
                    <span className={`severity-badge ${severityBadgeClass(action.priority)}`}>
                      {action.priority}
                    </span>
                  </div>
                </div>
                {action.description && <p>{action.description}</p>}
                <div className="inv-meta-row">
                  {action.category && (
                    <span>Category: {action.category.replaceAll("_", " ")}</span>
                  )}
                  {action.operational_impact && (
                    <span>Impact: {action.operational_impact}</span>
                  )}
                  {action.matched_conditions && action.matched_conditions.length > 0 && (
                    <span>
                      Matched: {action.matched_conditions.join(", ")}
                    </span>
                  )}
                </div>
                {onApproveAction && caseStatus === "OPEN" && (
                  <div style={{ display: "flex", gap: "0.5rem", marginTop: "0.65rem" }}>
                    <button
                      type="button"
                      className="sa-button primary"
                      disabled={approvalBusy}
                      onClick={() => onApproveAction(action.action_id, "APPROVED")}
                    >
                      Approve Advisory Action
                    </button>
                    <button
                      type="button"
                      className="sa-button"
                      disabled={approvalBusy}
                      onClick={() => onApproveAction(action.action_id, "REJECTED")}
                    >
                      Reject
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Errors & Limitations */}
      {(stageErrors.length > 0 || limitations.length > 0) && (
        <div className="inv-section">
          <h3>Warnings, Errors &amp; Limitations</h3>
          {stageErrors.length > 0 && (
            <ul className="inv-list inv-error-list">
              {stageErrors.map((item) => (
                <li key={item.label}>
                  <strong>{item.label}:</strong> {item.error}
                </li>
              ))}
            </ul>
          )}
          {limitations.length > 0 && (
            <ul className="inv-list">
              {limitations.map((item, idx) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}

function AlertDetailPanel({
  alertId,
  listCopy,
  onClose,
}: {
  alertId: string;
  listCopy: SecurityAlert;
  onClose: () => void;
}) {
  const [detail, setDetail] = useState<SecurityAlert | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [investigating, setInvestigating] = useState(false);
  const [investigation, setInvestigation] = useState<InvestigationRecord | null>(
    null
  );
  const [investigationError, setInvestigationError] = useState("");

  const panelRef = useRef<HTMLElement>(null);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;

    return () => {
      mounted.current = false;
    };
  }, []);

  // On small screens the panel sits below the table, so scroll to it.
  useEffect(() => {
    if (window.innerWidth <= 1200) {
      panelRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }, []);

  // Fetch this alert from GET /api/alerts/{alert_id}
  useEffect(() => {
    let cancelled = false;

    async function fetchDetail() {
      try {
        setLoading(true);
        setError("");

        const response = await fetch(
          `http://127.0.0.1:8000/api/alerts/${encodeURIComponent(alertId)}`
        );

        if (response.status === 404) {
          throw new Error("This alert no longer exists on the backend.");
        }

        if (!response.ok) {
          throw new Error("The backend could not return this alert.");
        }

        const data: SecurityAlert = await response.json();

        if (!data || !data.alert_id) {
          throw new Error("The backend returned an empty alert.");
        }

        if (!cancelled) {
          setDetail(data);
        }
      } catch (err) {
        if (!cancelled) {
          setError(
            err instanceof Error
              ? err.message
              : "Failed to load alert details."
          );
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    }

    fetchDetail();

    return () => {
      cancelled = true;
    };
  }, [alertId]);

  // POST /api/investigate/{alert_id}, then GET /api/investigations/{id}
  async function runInvestigation() {
    setInvestigating(true);
    setInvestigationError("");

    try {
      const response = await fetch(
        `http://127.0.0.1:8000/api/investigate/${encodeURIComponent(alertId)}`,
        { method: "POST" }
      );

      if (!response.ok) {
        throw new Error(
          await readErrorMessage(response, "The investigation failed.")
        );
      }

      let record = (await response.json()) as InvestigationRecord;

      // If the backend gave us an investigation id, load the stored result.
      if (record && typeof record.investigation_id === "string") {
        try {
          const stored = await fetch(
            `http://127.0.0.1:8000/api/investigations/${encodeURIComponent(
              record.investigation_id
            )}`
          );

          if (stored.ok) {
            const storedResult = (await stored.json()) as InvestigationRecord;

            if (storedResult && storedResult.result) {
              record = storedResult;
            }
          }
        } catch {
          // Keep the result returned by the POST request.
        }
      }

      if (mounted.current) {
        setInvestigation(record);
      }
    } catch (err) {
      if (mounted.current) {
        setInvestigationError(
          err instanceof Error ? err.message : "The investigation failed."
        );
      }
    } finally {
      if (mounted.current) {
        setInvestigating(false);
      }
    }
  }

  // Use the full record when we have it, otherwise the row from the table.
  const alert = detail ?? listCopy;
  const pipeline = investigation?.result ?? null;
  const mitreCandidates = pipeline?.rag_result?.technique_candidates ?? [];
  const recommendations = pipeline?.response_result?.recommendations ?? [];
  const riskSeverity = pipeline?.risk_result?.severity?.category;
  const ollamaWarning = pipeline ? getOllamaWarning(pipeline) : null;

  return (
    <aside className="sa-details" ref={panelRef}>
      <div className="sa-details-header">
        <div>
          <p className="sa-details-label">Alert Details</p>
          <h3 className="sa-details-id" title={alert.alert_id}>
            {alert.alert_id}
          </h3>
        </div>

        <div className="sa-details-actions">
          <span
            className={`severity-badge ${alert.severity.toLowerCase()}`}
          >
            {alert.severity}
          </span>

          <button
            className="sa-icon-button"
            onClick={onClose}
            aria-label="Close alert details"
          >
            ✕
          </button>
        </div>
      </div>

      {loading && <p className="sa-note">Refreshing from backend...</p>}

      {error && (
        <p className="sa-error">
          {error} Showing the data from the alert list instead.
        </p>
      )}

      <dl className="sa-fields">
        <div>
          <dt>Timestamp</dt>
          <dd>{formatTimestamp(alert.timestamp)}</dd>
        </div>
        <div>
          <dt>Alert created</dt>
          <dd>{formatTimestamp(alert.alert_created_at)}</dd>
        </div>
        <div>
          <dt>Affected asset</dt>
          <dd>
            {alert.device_id ? (
              alert.device_id
            ) : (
              <span className="sa-muted">Not reported by detector</span>
            )}
          </dd>
        </div>
        <div>
          <dt>Source IP</dt>
          <dd>
            <OrUnavailable value={alert.source_ip} />
          </dd>
        </div>
        <div>
          <dt>Threat type</dt>
          <dd className="sa-capitalize">
            {alert.event_type.replaceAll("_", " ")}
          </dd>
        </div>
        <div>
          <dt>Detection source</dt>
          <dd>
            <OrUnavailable value={alert.detection_source} />
          </dd>
        </div>
        <div>
          <dt>Confidence score</dt>
          <dd>
            {alert.confidence === null || alert.confidence === undefined ? (
              <span className="sa-muted">Not available</span>
            ) : (
              `${alert.confidence}%`
            )}
          </dd>
        </div>
        {alert.reconstruction_error !== null &&
          alert.reconstruction_error !== undefined && (
            <div>
              <dt>Anomaly score</dt>
              <dd>
                {alert.reconstruction_error}
                {alert.threshold !== null && alert.threshold !== undefined
                  ? ` (threshold ${alert.threshold})`
                  : ""}
              </dd>
            </div>
          )}
        <div>
          <dt>Status</dt>
          <dd>{alert.status}</dd>
        </div>
        <div>
          <dt>Event ID</dt>
          <dd className="sa-break">{alert.event_id}</dd>
        </div>
      </dl>

      <div className="sa-block">
        <h4>Event Description</h4>
        <p>{alert.description}</p>
      </div>

      <div className="sa-block">
        <h4>MITRE ATT&amp;CK for ICS</h4>
        {mitreCandidates.length > 0 ? (
          <ul className="sa-list">
            {mitreCandidates.map((tech) => (
              <li key={tech.technique_id}>
                <span className="sa-mono">{tech.technique_id}</span> — {tech.name}{" "}
                <span className="sa-muted">(unverified candidate)</span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="sa-muted">
            {investigation
              ? "No MITRE technique candidates were returned by the RAG pipeline."
              : "Run an investigation to retrieve unverified MITRE candidates from the knowledge base."}
          </p>
        )}
      </div>

      <div className="sa-block">
        <h4>Evidence Files</h4>
        <p className="sa-muted">
          Not available. The backend does not expose evidence files for
          alerts.
        </p>
      </div>

      <div className="sa-block">
        <h4>Recommended Actions</h4>
        {recommendations.length > 0 ? (
          <ul className="sa-list">
            {recommendations.map((action) => (
              <li key={action.action_id}>
                <span className="sa-mono">{action.action_id}</span> [{action.priority}]{" "}
                {action.name}
                {action.approval_required && (
                  <span className="sa-muted"> (approval required)</span>
                )}
              </li>
            ))}
          </ul>
        ) : (
          <p className="sa-muted">
            {investigation
              ? "No response recommendations were returned."
              : "Run an investigation to generate advisory response recommendations."}
          </p>
        )}
      </div>

      {investigationError && (
        <p className="sa-error">{investigationError}</p>
      )}

      {investigation && pipeline && (
        <div className="sa-block">
          <h4>Investigation Result</h4>

          <div className="sa-inv-meta">
            <span className={`inv-badge ${statusBadgeClass(investigation.status)}`}>
              {investigation.status}
            </span>
            {investigation.case_id && (
              <span className="sa-mono inv-subnote">{investigation.case_id}</span>
            )}
          </div>

          {ollamaWarning && (
            <div className="inv-warning-banner inv-mt">{ollamaWarning}</div>
          )}

          <dl className="sa-investigation inv-mt">
            <div>
              <dt>Detector vs Risk Engine Severity</dt>
              <dd>
                Detector: <strong>{alert.severity}</strong> · Risk Engine:{" "}
                <strong>{riskSeverity ?? "UNAVAILABLE"}</strong>
              </dd>
            </div>
            <div>
              <dt>Risk Score / Coverage</dt>
              <dd>
                {pipeline.risk_result?.risk_score !== null &&
                pipeline.risk_result?.risk_score !== undefined
                  ? `${pipeline.risk_result.risk_score}/100`
                  : "Undetermined"}{" "}
                ({pipeline.risk_result?.coverage_percent ?? 0}% coverage)
              </dd>
            </div>
            <div>
              <dt>Summary</dt>
              <dd>
                {pipeline.investigation_result?.investigation_summary ??
                  "No summary returned."}
              </dd>
            </div>
            <div>
              <dt>Evidence Gaps / Steps</dt>
              <dd>
                {pipeline.investigation_result?.evidence_gaps?.length ?? 0} gaps ·{" "}
                {pipeline.investigation_result?.investigation_steps?.length ?? 0} steps
              </dd>
            </div>
            <div>
              <dt>Case Status</dt>
              <dd>{investigation.case_status ?? pipeline.case_status ?? "not_run"}</dd>
            </div>
          </dl>
        </div>
      )}

      <p className="sa-note">
        Acknowledge is disabled: the backend has no endpoint for it yet.
      </p>

      <div className="sa-button-row">
        <button
          className="sa-button primary"
          onClick={runInvestigation}
          disabled={investigating}
        >
          {investigating
            ? "Investigating..."
            : investigation
            ? "Re-run Investigation"
            : "Investigate Alert"}
        </button>

        <button
          className="sa-button"
          disabled
          title="The backend has no endpoint for acknowledging alerts yet"
        >
          Acknowledge
        </button>
      </div>

    </aside>
  );
}

function SecurityAlerts() {
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);

  const [draftFilters, setDraftFilters] =
    useState<AlertFilters>(DEFAULT_FILTERS);
  const [appliedFilters, setAppliedFilters] =
    useState<AlertFilters>(DEFAULT_FILTERS);

  const [currentPage, setCurrentPage] = useState(1);
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);
  const alertsPerPage = 10;

  useEffect(() => {
    async function fetchAlerts() {
      try {
        const response = await fetch(
          "http://127.0.0.1:8000/api/alerts/history"
        );

        if (!response.ok) {
          throw new Error("Failed to fetch alerts");
        }

        const result: { total_alerts: number; alerts: SecurityAlert[] } =
          await response.json();

        setAlerts(result.alerts);
        setLastUpdated(new Date());
        setError("");
      } catch {
        setError("Unable to connect to security alerts API");
      } finally {
        setLoading(false);
      }
    }

    fetchAlerts();

    const interval = setInterval(fetchAlerts, 10000);

    return () => clearInterval(interval);
  }, []);

  // ---- Summary numbers (always from ALL alerts, not the filtered list) ----
  const countBySeverity = (severity: string) =>
    alerts.filter((alert) => alert.severity.toUpperCase() === severity).length;

  const highCount = countBySeverity("HIGH");
  const mediumCount = countBySeverity("MEDIUM");
  const lowCount = countBySeverity("LOW");
  const openCount = alerts.filter(
    (alert) => alert.status.toUpperCase() === "OPEN"
  ).length;

  const percentOfTotal = (count: number) =>
    alerts.length === 0 ? "0%" : `${Math.round((count / alerts.length) * 100)}%`;

  // ---- Options for the filter drop-downs, built from the real data ----
  const eventTypes = Array.from(
    new Set(alerts.map((alert) => alert.event_type))
  ).sort();
  const assets = Array.from(
    new Set(
      alerts
        .map((alert) => alert.device_id)
        .filter((id): id is string => Boolean(id))
    )
  ).sort();
  const hasAlertsWithoutAsset = alerts.some((alert) => !alert.device_id);
  const statuses = Array.from(
    new Set(alerts.map((alert) => alert.status))
  ).sort();

  // ---- Apply the filters, newest alert first ----
  const filteredAlerts = alerts
    .filter((alert) => {
      const filters = appliedFilters;

      if (
        filters.severity !== "all" &&
        alert.severity.toUpperCase() !== filters.severity
      ) {
        return false;
      }

      if (filters.eventType !== "all" && alert.event_type !== filters.eventType) {
        return false;
      }

      if (filters.status !== "all" && alert.status !== filters.status) {
        return false;
      }

      if (filters.asset === NO_ASSET && alert.device_id) {
        return false;
      }

      if (
        filters.asset !== "all" &&
        filters.asset !== NO_ASSET &&
        alert.device_id !== filters.asset
      ) {
        return false;
      }

      const range = TIME_RANGES.find((item) => item.value === filters.timeRange);

      if (range && range.hours !== null) {
        const cutoff = Date.now() - range.hours * 60 * 60 * 1000;

        if (new Date(alert.timestamp).getTime() < cutoff) {
          return false;
        }
      }

      return true;
    })
    .sort(
      (a, b) =>
        new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
    );

  // ---- Pagination (10 per page) ----
  const totalPages = Math.max(1, Math.ceil(filteredAlerts.length / alertsPerPage));
  const page = Math.min(currentPage, totalPages);
  const startIndex = (page - 1) * alertsPerPage;
  const currentAlerts = filteredAlerts.slice(
    startIndex,
    startIndex + alertsPerPage
  );

  const selectedAlert = alerts.find(
    (alert) => alert.alert_id === selectedAlertId
  );

  function updateDraft(field: keyof AlertFilters, value: string) {
    setDraftFilters((current) => ({ ...current, [field]: value }));
  }

  function applyFilters() {
    setAppliedFilters(draftFilters);
    setCurrentPage(1);
  }

  function resetFilters() {
    setDraftFilters(DEFAULT_FILTERS);
    setAppliedFilters(DEFAULT_FILTERS);
    setCurrentPage(1);
  }

  return (
    <section className="sa-page">
      <div className="sa-header">
        <p className="sa-subtitle">
          Real-time threat monitoring and alert management
        </p>

        <span className="sa-live">
          <span className="sa-live-dot"></span>
          {lastUpdated
            ? `Live · updated ${lastUpdated.toLocaleTimeString("en-GB")}`
            : "Connecting..."}
        </span>
      </div>

      {/* Summary cards */}
      <div className="sa-summary">
        <div className="sa-stat high">
          <p>High Severity</p>
          <h2>{loading ? "…" : highCount}</h2>
          <span>{percentOfTotal(highCount)} of all alerts</span>
        </div>

        <div className="sa-stat medium">
          <p>Medium Severity</p>
          <h2>{loading ? "…" : mediumCount}</h2>
          <span>{percentOfTotal(mediumCount)} of all alerts</span>
        </div>

        <div className="sa-stat low">
          <p>Low Severity</p>
          <h2>{loading ? "…" : lowCount}</h2>
          <span>{percentOfTotal(lowCount)} of all alerts</span>
        </div>

        <div className="sa-stat total">
          <p>Total Alerts</p>
          <h2>{loading ? "…" : alerts.length}</h2>
          <span>{openCount} currently open</span>
        </div>
      </div>

      {/* Filter bar */}
      <form
        className="sa-filters"
        onSubmit={(event) => {
          event.preventDefault();
          applyFilters();
        }}
      >
        <label>
          Time Range
          <select
            value={draftFilters.timeRange}
            onChange={(event) => updateDraft("timeRange", event.target.value)}
          >
            {TIME_RANGES.map((range) => (
              <option key={range.value} value={range.value}>
                {range.label}
              </option>
            ))}
          </select>
        </label>

        <label>
          Severity
          <select
            value={draftFilters.severity}
            onChange={(event) => updateDraft("severity", event.target.value)}
          >
            <option value="all">All severities</option>
            {SEVERITIES.map((severity) => (
              <option key={severity} value={severity}>
                {severity}
              </option>
            ))}
          </select>
        </label>

        <label>
          Threat Type
          <select
            value={draftFilters.eventType}
            onChange={(event) => updateDraft("eventType", event.target.value)}
          >
            <option value="all">All threat types</option>
            {eventTypes.map((type) => (
              <option key={type} value={type}>
                {type.replaceAll("_", " ")}
              </option>
            ))}
          </select>
        </label>

        <label>
          Asset
          <select
            value={draftFilters.asset}
            onChange={(event) => updateDraft("asset", event.target.value)}
          >
            <option value="all">All assets</option>
            {assets.map((asset) => (
              <option key={asset} value={asset}>
                {asset}
              </option>
            ))}
            {hasAlertsWithoutAsset && (
              <option value={NO_ASSET}>Not reported</option>
            )}
          </select>
        </label>

        <label>
          Status
          <select
            value={draftFilters.status}
            onChange={(event) => updateDraft("status", event.target.value)}
          >
            <option value="all">All statuses</option>
            {statuses.map((status) => (
              <option key={status} value={status}>
                {status}
              </option>
            ))}
          </select>
        </label>

        <div className="sa-filter-buttons">
          <button type="submit" className="sa-button primary">
            Apply
          </button>
          <button type="button" className="sa-button" onClick={resetFilters}>
            Reset
          </button>
        </div>
      </form>

      {error && <p className="alert-error">{error}</p>}

      {/* Table (left) + details panel (right) */}
      <div className="sa-layout">
        <div className="sa-table-card">
          {loading && <p className="sa-note">Loading alerts...</p>}

          {!loading && (
            <>
              <div className="sa-table-scroll">
                <table className="sa-table">
                  <thead>
                    <tr>
                      <th>Timestamp</th>
                      <th>Alert ID</th>
                      <th>Severity</th>
                      <th>Affected Asset</th>
                      <th>Threat Type</th>
                      <th>Status</th>
                      <th>Actions</th>
                    </tr>
                  </thead>

                  <tbody>
                    {currentAlerts.length === 0 && (
                      <tr>
                        <td colSpan={7} className="sa-empty">
                          {alerts.length === 0
                            ? "No security alerts found."
                            : "No alerts match the selected filters."}
                        </td>
                      </tr>
                    )}

                    {currentAlerts.map((alert) => (
                      <tr
                        key={alert.alert_id}
                        className={
                          alert.alert_id === selectedAlertId ? "selected" : ""
                        }
                        tabIndex={0}
                        onClick={() => setSelectedAlertId(alert.alert_id)}
                        onKeyDown={(event) => {
                          if (event.key === "Enter") {
                            setSelectedAlertId(alert.alert_id);
                          }
                        }}
                      >
                        <td className="sa-nowrap">
                          {formatTimestamp(alert.timestamp)}
                        </td>
                        <td title={alert.alert_id} className="sa-mono">
                          {alert.alert_id.slice(0, 8)}
                        </td>
                        <td>
                          <span
                            className={`severity-badge ${alert.severity.toLowerCase()}`}
                          >
                            {alert.severity}
                          </span>
                        </td>
                        <td>
                          {alert.device_id ? (
                            alert.device_id
                          ) : (
                            <span className="sa-muted">Not reported</span>
                          )}
                        </td>
                        <td className="sa-capitalize">
                          {alert.event_type.replaceAll("_", " ")}
                        </td>
                        <td>
                          <span className="sa-status">{alert.status}</span>
                        </td>
                        <td>
                          <button
                            className="sa-link-button"
                            onClick={(event) => {
                              event.stopPropagation();
                              setSelectedAlertId(alert.alert_id);
                            }}
                          >
                            View Details
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="pagination sa-pagination">
                <span className="sa-range">
                  {filteredAlerts.length === 0
                    ? "0 alerts"
                    : `Showing ${startIndex + 1}–${Math.min(
                        startIndex + alertsPerPage,
                        filteredAlerts.length
                      )} of ${filteredAlerts.length}`}
                </span>

                <button
                  onClick={() => setCurrentPage(page - 1)}
                  disabled={page === 1}
                >
                  Previous
                </button>

                <span>
                  Page {page} of {totalPages}
                </span>

                <button
                  onClick={() => setCurrentPage(page + 1)}
                  disabled={page === totalPages}
                >
                  Next
                </button>
              </div>
            </>
          )}
        </div>

        {selectedAlert ? (
          <AlertDetailPanel
            key={selectedAlert.alert_id}
            alertId={selectedAlert.alert_id}
            listCopy={selectedAlert}
            onClose={() => setSelectedAlertId(null)}
          />
        ) : (
          <aside className="sa-details sa-details-empty">
            <p className="sa-details-label">Alert Details</p>
            <p className="sa-muted">
              Select an alert from the table to see its details here.
            </p>
          </aside>
        )}
      </div>
    </section>
  );
}


// ==============================
// CURRENT SECURITY ALERTS - DASHBOARD
// ==============================

export function CurrentSecurityAlerts() {
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);

  useEffect(() => {
    async function fetchCurrentAlerts() {
      try {
        const response = await fetch(
          "http://127.0.0.1:8000/api/alerts/history"
        );

        if (!response.ok) {
          throw new Error("Failed to fetch current alerts");
        }

        const result: { total_alerts: number; alerts: SecurityAlert[] } =
          await response.json();

        // The JSONL alert file is append-based, so show its latest entries.
        setAlerts(result.alerts.slice(-5).reverse());
        setError("");
      } catch {
        setError("Unable to load current security alerts.");
      } finally {
        setLoading(false);
      }
    }

    fetchCurrentAlerts();

    // Refresh the dashboard alert preview every 10 seconds.
    const interval = setInterval(fetchCurrentAlerts, 10000);

    return () => clearInterval(interval);
  }, []);

  // An alert is selected: show only its details (with a Back button)
  // instead of the list, so the details are never hidden below the cards.
  if (selectedAlertId) {
    return (
      <section className="security-alerts current-security-alerts">
        <AlertDetails
          alertId={selectedAlertId}
          onClose={() => setSelectedAlertId(null)}
        />
      </section>
    );
  }

  return (
    <section className="security-alerts current-security-alerts">
      <div className="section-header">
        <div>
          <h2>Current Security Alerts</h2>
          <p>Latest alerts reported by the detection pipeline</p>
        </div>
        <span className="alert-count">{alerts.length} Recent</span>
      </div>

      {loading && <p>Loading current alerts...</p>}
      {error && <p className="alert-error">{error}</p>}

      {!loading && !error && alerts.length === 0 && (
        <p>No security alerts are currently available.</p>
      )}

      {!loading && !error && alerts.length > 0 && (
        <div className="alert-list">
          {alerts.map((alert) => (
            <div className="alert-card" key={alert.alert_id}>
              <div className="alert-top">
                <h3>{alert.event_type.replaceAll("_", " ")}</h3>
                <span
                  className={`severity-badge ${alert.severity.toLowerCase()}`}
                >
                  {alert.severity}
                </span>
              </div>

              <p className="alert-description">{alert.description}</p>

              <div className="alert-details">
                <span>Alert ID: {alert.alert_id}</span>
                <span>Source: {alert.source_ip ?? "n/a"}</span>
                <span>Status: {alert.status}</span>
              </div>

              <p className="alert-timestamp">
                Event time: {alert.timestamp}
              </p>

              <button onClick={() => setSelectedAlertId(alert.alert_id)}>
                View Details
              </button>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}


export function PagePlaceholder({
  title,
  description,
}: {
  title: string;
  description: string;
}) {
  return (
    <section className="plant-overview">
      <div className="section-header">
        <div>
          <h2>{title}</h2>
          <p>{description}</p>
        </div>
      </div>

      <div className="telemetry-notice">
        <span className="notice-dot"></span>
        This module is under development.
      </div>
    </section>
  );
}


function InvestigationPage() {
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [selectedId, setSelectedId] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [investigating, setInvestigating] = useState(false);
  const [investigationError, setInvestigationError] = useState("");
  const [activeInvestigation, setActiveInvestigation] =
    useState<InvestigationRecord | null>(null);

  const [cases, setCases] = useState<CaseSummary[]>([]);
  const [casesError, setCasesError] = useState("");
  const [selectedCase, setSelectedCase] = useState<PersistedCase | null>(null);
  const [loadingCase, setLoadingCase] = useState(false);

  const [manualIncidentId, setManualIncidentId] = useState(
    () => `SIM-${new Date().toISOString().slice(11, 19).replaceAll(":", "")}`
  );
  const [manualEvidence, setManualEvidence] = useState(
    "Unusual Modbus write commands were sent to PLC-01."
  );
  const [manualHypotheses, setManualHypotheses] = useState(
    "The commands may represent unauthorized control activity."
  );
  const [manualUnknowns, setManualUnknowns] = useState(
    "Authorization status is not yet verified.\nNo PLC integrity assessment is available."
  );
  const [manualBusy, setManualBusy] = useState(false);
  const [caseActionBusy, setCaseActionBusy] = useState(false);

  const fetchCases = async () => {
    try {
      const response = await fetch("http://127.0.0.1:8000/api/cases");

      if (!response.ok) {
        throw new Error("Failed to load saved cases");
      }

      const result: { total_cases: number; cases: CaseSummary[] } =
        await response.json();

      setCases(result.cases ?? []);
      setCasesError("");
    } catch {
      setCasesError("Unable to load persisted investigation cases.");
    }
  };

  useEffect(() => {
    async function fetchAlerts() {
      try {
        const response = await fetch(
          "http://127.0.0.1:8000/api/alerts/history"
        );

        if (!response.ok) {
          throw new Error("Failed to fetch alerts");
        }

        const result: { total_alerts: number; alerts: SecurityAlert[] } =
          await response.json();

        setAlerts(result.alerts);

        if (result.alerts.length > 0) {
          setSelectedId(result.alerts[result.alerts.length - 1].alert_id);
        }
      } catch {
        setError("Unable to load alerts for investigation.");
      } finally {
        setLoading(false);
      }
    }

    fetchAlerts();
    fetchCases();
  }, []);

  const selectedAlert = alerts.find(
    (alert) => alert.alert_id === selectedId
  );

  async function runInvestigation() {
    if (!selectedId) {
      return;
    }

    setInvestigating(true);
    setInvestigationError("");
    setSelectedCase(null);

    try {
      const response = await fetch(
        `http://127.0.0.1:8000/api/investigate/${encodeURIComponent(selectedId)}`,
        { method: "POST" }
      );

      if (!response.ok) {
        throw new Error(
          await readErrorMessage(response, "Investigation failed.")
        );
      }

      let record = (await response.json()) as InvestigationRecord;

      if (record && typeof record.investigation_id === "string") {
        try {
          const stored = await fetch(
            `http://127.0.0.1:8000/api/investigations/${encodeURIComponent(
              record.investigation_id
            )}`
          );

          if (stored.ok) {
            const storedRecord = (await stored.json()) as InvestigationRecord;

            if (storedRecord && storedRecord.result) {
              record = storedRecord;
            }
          }
        } catch {
          // Keep the POST response if follow-up GET fails.
        }
      }

      setActiveInvestigation(record);
      fetchCases();
    } catch (err) {
      setInvestigationError(
        err instanceof Error ? err.message : "Investigation failed."
      );
    } finally {
      setInvestigating(false);
    }
  }

  async function openCase(caseId: string) {
    setLoadingCase(true);
    setInvestigationError("");

    try {
      const response = await fetch(
        `http://127.0.0.1:8000/api/cases/${encodeURIComponent(caseId)}`
      );

      if (!response.ok) {
        throw new Error(
          await readErrorMessage(response, "Could not load case details.")
        );
      }

      const data = (await response.json()) as PersistedCase;
      setSelectedCase(data);
      setActiveInvestigation(null);

      if (alerts.some((a) => a.alert_id === data.incident_id)) {
        setSelectedId(data.incident_id);
      }
    } catch (err) {
      setInvestigationError(
        err instanceof Error ? err.message : "Could not load case details."
      );
    } finally {
      setLoadingCase(false);
    }
  }

  async function runManualInvestigation(event: React.FormEvent) {
    event.preventDefault();
    const id = manualIncidentId.trim();
    if (!id) {
      setInvestigationError("Incident ID is required.");
      return;
    }

    setManualBusy(true);
    setInvestigationError("");
    try {
      const result = await api.investigateIncident({
        incident: {
          incident_id: id,
          observed_evidence: manualEvidence
            .split("\n")
            .map((s) => s.trim())
            .filter(Boolean),
          initial_hypotheses: manualHypotheses
            .split("\n")
            .map((s) => s.trim())
            .filter(Boolean),
          unknowns: manualUnknowns
            .split("\n")
            .map((s) => s.trim())
            .filter(Boolean),
        },
        evidence: null,
      });

      await fetchCases();
      if (typeof result.case_id === "string" && result.case_id) {
        await openCase(result.case_id);
      }
      setManualIncidentId(
        `SIM-${new Date().toISOString().slice(11, 19).replaceAll(":", "")}`
      );
    } catch (err) {
      setInvestigationError(
        err instanceof Error ? err.message : "Manual investigation failed."
      );
    } finally {
      setManualBusy(false);
    }
  }

  async function handleCaseStatusToggle(targetStatus: "CLOSE" | "REOPEN") {
    if (!selectedCase) return;
    setCaseActionBusy(true);
    setInvestigationError("");
    try {
      if (targetStatus === "CLOSE") {
        await api.closeCase(
          selectedCase.case_id,
          "Analyst closed case after review."
        );
      } else {
        await api.reopenCase(
          selectedCase.case_id,
          "Analyst reopened case for follow-up."
        );
      }
      await openCase(selectedCase.case_id);
      await fetchCases();
    } catch (err) {
      setInvestigationError(
        err instanceof Error ? err.message : "Failed to update case status."
      );
    } finally {
      setCaseActionBusy(false);
    }
  }

  async function handleActionApproval(
    actionId: string,
    decision: "APPROVED" | "REJECTED"
  ) {
    if (!selectedCase) return;
    setCaseActionBusy(true);
    setInvestigationError("");
    try {
      await api.approveCaseAction(selectedCase.case_id, actionId, decision);
      await openCase(selectedCase.case_id);
      await fetchCases();
    } catch (err) {
      setInvestigationError(
        err instanceof Error ? err.message : "Failed to record action decision."
      );
    } finally {
      setCaseActionBusy(false);
    }
  }

  const matchedCaseAlert = selectedCase
    ? alerts.find((a) => a.alert_id === selectedCase.incident_id)
    : undefined;

  return (
    <section className="investigation-page">
      <div className="section-header">
        <div>
          <h2>Incident Investigation</h2>
          <p>
            Select a real security or telemetry alert to run the LangGraph
            investigation workflow (Risk, RAG, Investigation Agent, Response
            Rule Engine, and Case Manager).
          </p>
        </div>
        <span className="simulation-badge">HUMAN REVIEW REQUIRED</span>
      </div>

      {loading && <p>Loading alerts...</p>}

      {error && <p className="alert-error">{error}</p>}

      {!loading && !error && alerts.length === 0 && (
        <p className="sa-muted" style={{ marginBottom: "1rem" }}>
          No live detection alerts available (detection engine is not present in
          this repository). Use Manual Simulated Incident Submission below or
          inspect persisted cases.
        </p>
      )}

      {/* Manual Simulated Incident Submission */}
      <div className="investigation-details" style={{ marginBottom: "1.25rem" }}>
        <h3>Manual Simulated Incident Submission</h3>
        <p className="sa-muted" style={{ marginBottom: "0.75rem" }}>
          Submit a simulated OT incident to run the real LangGraph workflow
          (Risk Engine, MITRE/NIST RAG, Investigation Agent, Advisory Response
          Rules, and Case Manager).
        </p>
        <form onSubmit={runManualInvestigation} className="rs-form-grid">
          <div style={{ display: "grid", gap: "0.75rem" }}>
            <label>
              <span>Incident ID</span>
              <input
                type="text"
                value={manualIncidentId}
                onChange={(e) => setManualIncidentId(e.target.value)}
                style={{
                  width: "100%",
                  padding: "0.5rem",
                  background: "#0f172a",
                  color: "#e2e8f0",
                  border: "1px solid #334155",
                  borderRadius: "6px",
                }}
              />
            </label>
            <label>
              <span>Observed Evidence (one per line)</span>
              <textarea
                rows={2}
                value={manualEvidence}
                onChange={(e) => setManualEvidence(e.target.value)}
                style={{
                  width: "100%",
                  padding: "0.5rem",
                  background: "#0f172a",
                  color: "#e2e8f0",
                  border: "1px solid #334155",
                  borderRadius: "6px",
                }}
              />
            </label>
            <label>
              <span>Initial Hypotheses (one per line, unconfirmed)</span>
              <textarea
                rows={2}
                value={manualHypotheses}
                onChange={(e) => setManualHypotheses(e.target.value)}
                style={{
                  width: "100%",
                  padding: "0.5rem",
                  background: "#0f172a",
                  color: "#e2e8f0",
                  border: "1px solid #334155",
                  borderRadius: "6px",
                }}
              />
            </label>
            <label>
              <span>Unknowns / Evidence Gaps (one per line)</span>
              <textarea
                rows={2}
                value={manualUnknowns}
                onChange={(e) => setManualUnknowns(e.target.value)}
                style={{
                  width: "100%",
                  padding: "0.5rem",
                  background: "#0f172a",
                  color: "#e2e8f0",
                  border: "1px solid #334155",
                  borderRadius: "6px",
                }}
              />
            </label>
            <div>
              <button
                type="submit"
                className="sa-button primary inv-run-btn"
                disabled={manualBusy}
              >
                {manualBusy ? "Running Pipeline..." : "Run Simulated Investigation"}
              </button>
            </div>
          </div>
        </form>
      </div>

      {!loading && !error && alerts.length > 0 && (
        <>
          <div className="investigation-selector">
            <label htmlFor="alert-select">Select Security Alert</label>

            <div className="inv-controls">
              <select
                id="alert-select"
                value={selectedId}
                onChange={(event) => {
                  setSelectedId(event.target.value);
                  setInvestigationError("");
                }}
              >
                {alerts.map((alert) => (
                  <option key={alert.alert_id} value={alert.alert_id}>
                    {alert.event_type} | {alert.severity} |{" "}
                    {alert.detection_source ?? "LEGACY"} |{" "}
                    {alert.device_id ?? alert.source_ip ?? "no source"} |{" "}
                    {alert.alert_id.slice(0, 8)}
                  </option>
                ))}
              </select>

              <button
                className="sa-button primary inv-run-btn"
                onClick={runInvestigation}
                disabled={investigating || !selectedId}
              >
                {investigating ? "Investigating..." : "Run Investigation"}
              </button>
            </div>
          </div>

          {selectedAlert && (
            <div className="investigation-details">
              <h3>Selected Alert Evidence</h3>

              <div className="investigation-grid">
                <div className="evidence-card">
                  <p>Event Type</p>
                  <h4 className="sa-capitalize">
                    {selectedAlert.event_type.replaceAll("_", " ")}
                  </h4>
                </div>

                <div className="evidence-card">
                  <p>Detector Severity</p>
                  <h4>
                    <span
                      className={`severity-badge ${severityBadgeClass(
                        selectedAlert.severity
                      )}`}
                    >
                      {selectedAlert.severity}
                    </span>
                  </h4>
                </div>

                <div className="evidence-card">
                  <p>Detection Source</p>
                  <h4>{selectedAlert.detection_source ?? "Not recorded"}</h4>
                </div>

                <div className="evidence-card">
                  <p>Asset / Source IP</p>
                  <h4>
                    {selectedAlert.device_id ??
                      selectedAlert.source_ip ??
                      "Not available"}
                  </h4>
                </div>

                <div className="evidence-card">
                  <p>Confidence</p>
                  <h4>{formatConfidence(selectedAlert.confidence)}</h4>
                </div>

                <div className="evidence-card">
                  <p>Alert Timestamp</p>
                  <h4>{formatTimestamp(selectedAlert.timestamp)}</h4>
                </div>
              </div>

              <div className="evidence-description">
                <h3>Detection Description</h3>
                <p>{selectedAlert.description}</p>
              </div>
            </div>
          )}
        </>
      )}

      {investigationError && (
            <p className="sa-error inv-mt">{investigationError}</p>
          )}

          {investigating && (
            <div className="telemetry-notice">
              <span className="notice-dot"></span>
              Running LangGraph investigation (Risk Engine, ChromaDB RAG
              retrieval, Investigation Agent, Response Rule Engine, and Case
              Manager)...
            </div>
          )}

          {loadingCase && (
            <div className="telemetry-notice">
              <span className="notice-dot"></span>
              Loading persisted case record...
            </div>
          )}

          {activeInvestigation && !investigating && (
            <div className="investigation-details">
              <h3>Investigation Output</h3>
              <InvestigationReportView
                pipeline={activeInvestigation.result}
                overallStatus={activeInvestigation.status}
                detectorSeverity={selectedAlert?.severity ?? null}
                caseId={activeInvestigation.case_id}
                caseStatus={activeInvestigation.case_status}
                createdAt={activeInvestigation.created_at}
              />
            </div>
          )}

          {selectedCase && !loadingCase && !investigating && (
            <div className="investigation-details">
              <div className="section-header" style={{ marginBottom: "0.75rem" }}>
                <div>
                  <h3>Persisted Case Record ({selectedCase.case_id})</h3>
                  <p className="sa-muted">
                    Incident ID: <span className="sa-mono">{selectedCase.incident_id}</span>
                  </p>
                </div>
                <div style={{ display: "flex", gap: "0.5rem" }}>
                  {selectedCase.metadata.status === "OPEN" ? (
                    <button
                      className="sa-button"
                      disabled={caseActionBusy}
                      onClick={() => handleCaseStatusToggle("CLOSE")}
                    >
                      {caseActionBusy ? "Updating..." : "Close Case"}
                    </button>
                  ) : (
                    <button
                      className="sa-button primary"
                      disabled={caseActionBusy}
                      onClick={() => handleCaseStatusToggle("REOPEN")}
                    >
                      {caseActionBusy ? "Updating..." : "Reopen Case"}
                    </button>
                  )}
                </div>
              </div>
              <InvestigationReportView
                pipeline={selectedCase.pipeline}
                overallStatus={deriveOverallStatusFromPipeline(
                  selectedCase.pipeline
                )}
                detectorSeverity={matchedCaseAlert?.severity ?? null}
                caseId={selectedCase.case_id}
                caseStatus={selectedCase.metadata.status}
                createdAt={selectedCase.metadata.created_at}
                onApproveAction={handleActionApproval}
                approvalBusy={caseActionBusy}
              />
              {selectedCase.audit_history && selectedCase.audit_history.length > 0 && (
                <div className="inv-section" style={{ marginTop: "1rem" }}>
                  <h3>Audit History</h3>
                  <div className="inv-table-wrap">
                    <table className="sa-table">
                      <thead>
                        <tr>
                          <th>Event</th>
                          <th>Timestamp</th>
                          <th>Description</th>
                        </tr>
                      </thead>
                      <tbody>
                        {selectedCase.audit_history.map((ev) => (
                          <tr key={ev.event_id}>
                            <td className="sa-mono">{ev.event}</td>
                            <td className="sa-nowrap">{formatTimestamp(ev.timestamp)}</td>
                            <td>{ev.description}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Persisted Cases List */}
          <div className="investigation-details">
            <div className="section-header inv-cases-header">
              <div>
                <h3>Persisted Investigation Cases</h3>
                <p>Saved by Case Manager in incident_cases/</p>
              </div>
              <button className="sa-button" onClick={fetchCases}>
                Refresh Cases
              </button>
            </div>

            {casesError && <p className="sa-error">{casesError}</p>}

            {!casesError && cases.length === 0 && (
              <p className="sa-muted">
                No persisted cases yet. Run an investigation above to create one.
              </p>
            )}

            {cases.length > 0 && (
              <div className="inv-table-wrap">
                <table className="sa-table">
                  <thead>
                    <tr>
                      <th>Case ID</th>
                      <th>Alert / Incident ID</th>
                      <th>Status</th>
                      <th>Created</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {cases.map((item) => (
                      <tr
                        key={item.case_id}
                        className={
                          selectedCase?.case_id === item.case_id
                            ? "selected"
                            : ""
                        }
                      >
                        <td className="sa-mono">{item.case_id}</td>
                        <td className="sa-mono">{item.incident_id}</td>
                        <td>
                          <span className="sa-status">{item.status}</span>
                        </td>
                        <td className="sa-nowrap">
                          {formatTimestamp(item.created_at)}
                        </td>
                        <td>
                          <button
                            className="sa-link-button"
                            onClick={() => openCase(item.case_id)}
                          >
                            View Case
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
    </section>
  );
}


// Dashboard cards that show real alert counts from the backend.
export function AlertMetricCards() {
  const [counts, setCounts] = useState<{ total: number; open: number } | null>(
    null
  );
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    async function fetchCounts() {
      try {
        const response = await fetch(
          "http://127.0.0.1:8000/api/alerts/history"
        );

        if (!response.ok) {
          throw new Error("Failed to fetch alert counts");
        }

        const result: { alerts: SecurityAlert[] } = await response.json();

        setCounts({
          total: result.alerts.length,
          open: result.alerts.filter(
            (alert) => alert.status.toUpperCase() === "OPEN"
          ).length,
        });
        setFailed(false);
      } catch {
        setFailed(true);
      }
    }

    fetchCounts();

    const interval = setInterval(fetchCounts, 10000);

    return () => clearInterval(interval);
  }, []);

  const show = (value: number | undefined) =>
    value !== undefined ? String(value) : failed ? "N/A" : "...";

  return (
    <>
      <MetricCard
        title="Active Alerts"
        value={show(counts?.open)}
        description="Alerts with status OPEN"
        color="#fbbf24"
      />

      <MetricCard
        title="Threats Detected"
        value={show(counts?.total)}
        description="Total alerts generated"
        color="#f87171"
      />
    </>
  );
}

function App() {
  const [activePage, setActivePage] = useState("Dashboard");
  const [preferences, setPreferences] = useState<FrontendPreferences>(() =>
    loadPreferences()
  );

  function updatePreferences(next: FrontendPreferences) {
    setPreferences(next);
    savePreferences(next);
  }

  const menuItems = [
    "Dashboard",
    "Plant Monitoring",
    "Security Alerts",
    "Investigations",
    "Reports",
    "System Control",
    "Settings",
  ];

  return (
    <div
      className={`app-container${
        preferences.theme === "light" ? " rs-theme-light" : ""
      }`}
    >
      {/* Sidebar */}
      <aside className="sidebar">
        <div className="logo">
          <h2>
            {preferences.systemName.endsWith(" AI") ? (
              <>
                {preferences.systemName.slice(0, -3)} <span>AI</span>
              </>
            ) : (
              preferences.systemName
            )}
          </h2>
          <p>Industrial Cybersecurity</p>
        </div>

        <nav>
          {menuItems.map((item) => (
            <button
              key={item}
              className={
                activePage === item
                  ? "nav-item active"
                  : "nav-item"
              }
              onClick={() => setActivePage(item)}
            >
              {item}
            </button>
          ))}
        </nav>

        <div className="sidebar-footer">
          <p>OT Security Platform</p>
          <span>Version 1.0</span>
        </div>
      </aside>

      {/* Main Content */}
      <main className="main-content">
        <h1>{activePage}</h1>

        {/* Dashboard Page */}
        {activePage === "Dashboard" && (
          <DashboardPage
            preferences={preferences}
            onNavigate={setActivePage}
          />
        )}

        {/* Plant Monitoring Page */}
        {activePage === "Plant Monitoring" && (
          <PlantMonitoringPage preferences={preferences} />
        )}

        {/* Security Alerts Page */}
        {activePage === "Security Alerts" && (
          <SecurityAlerts />
        )}

        {/* Investigations Page */}
        {activePage === "Investigations" && (
          <InvestigationPage/>
        )}

        {/* Reports Page */}
        {activePage === "Reports" && (
          <ReportsPage preferences={preferences} />
        )}

        {/* System Control Page */}
        {activePage === "System Control" && (
          <SystemControlPage preferences={preferences} />
        )}

        {/* Settings Page */}
        {activePage === "Settings" && (
          <SettingsPage
            preferences={preferences}
            onUpdatePreferences={updatePreferences}
          />
        )}
      </main>
    </div>
  );
}

export default App;