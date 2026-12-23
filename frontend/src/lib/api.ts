export const API_BASE_URL = "http://127.0.0.1:8000";

export type TelemetryReading = {
  event_id: string;
  event_type: string;
  device_id: string;
  temperature: number;
  pressure: number;
  voltage: number;
  mode: string;
  timestamp: string;
};

export type SystemStatusResponse = {
  simulation: Record<string, "running" | "stopped" | "unavailable" | string>;
  detection: {
    status: "running" | "stopped" | "unavailable" | string;
    pid?: number;
  };
  available?: boolean;
  message?: string;
};

export type AlertItem = {
  alert_id: string;
  event_id: string;
  timestamp: string;
  alert_created_at: string;
  event_type: string;
  detection_source?: string | null;
  source_ip: string | null;
  device_id?: string | null;
  severity: string;
  confidence: number | null;
  reconstruction_error?: number | null;
  threshold?: number | null;
  status: string;
  description: string;
};

export type AlertHistoryResponse = {
  total_alerts: number;
  alerts: AlertItem[];
  available?: boolean;
  message?: string;
};

export type CaseSummaryItem = {
  case_id: string;
  incident_id: string;
  status: string;
  created_at: string;
  updated_at: string;
};

export type CasesListResponse = {
  total_cases: number;
  cases: CaseSummaryItem[];
};

export type CaseDetailItem = {
  case_id: string;
  incident_id: string;
  schema_version?: string;
  metadata: {
    created_at: string;
    updated_at: string;
    closed_at: string | null;
    status: string;
    source: string;
  };
  incident: {
    incident_id?: string;
    observed_evidence?: string[];
    initial_hypotheses?: string[];
    unknowns?: string[];
    [key: string]: unknown;
  };
  evidence: Record<string, unknown> | null;
  pipeline: {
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
    human_review_required?: boolean;
    autonomous_action_permitted?: boolean;
    risk_result?: {
      risk_score?: number | null;
      coverage_percent?: number;
      score_range?: { minimum: number; maximum: number };
      severity?: {
        category?: string;
        qualifier?: string;
        explanation?: string;
      };
      score_breakdown?: Array<{
        factor: string;
        value: string;
        points: number | null;
        max_points: number;
        rule_id?: string;
        explanation?: string;
      }>;
      missing_information?: string[];
    } | null;
    rag_result?: {
      status?: string;
      llm_status?: string;
      error?: string | null;
      technique_candidates?: Array<{
        technique_id: string;
        name: string;
        url?: string | null;
      }>;
      nist_passages?: Array<{
        page: number;
        excerpt: string;
      }>;
      nist_context?: {
        summary?: string | null;
        summary_status?: string;
      };
    } | null;
    investigation_result?: {
      investigation_summary?: string;
      evidence_gaps?: Array<{
        gap_id: string;
        description: string;
        priority: string;
      }>;
      investigation_steps?: Array<{
        step_id: string;
        action: string;
        priority: string;
      }>;
      limitations?: string[];
    } | null;
    response_result?: {
      recommendations?: Array<{
        action_id: string;
        name: string;
        priority: string;
        category?: string;
        description?: string;
        approval_required?: boolean;
      }>;
    } | null;
  };
  audit_history: Array<{
    event_id: string;
    event: string;
    timestamp: string;
    description: string;
  }>;
};

export type SystemControlResponse = {
  message: string;
  simulation: unknown;
  detection: unknown;
};

async function fetchJson<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${path}`, init);

  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const body = await response.json();
      if (body && typeof body.detail === "string") {
        message = body.detail;
      } else if (
        body &&
        typeof body.detail === "object" &&
        body.detail !== null &&
        typeof body.detail.message === "string"
      ) {
        message = body.detail.message;
      }
    } catch {
      // Ignore non-JSON error payloads.
    }
    throw new Error(message);
  }

  return (await response.json()) as T;
}

export type InvestigateRequestPayload = {
  incident: {
    incident_id: string;
    observed_evidence: string[];
    initial_hypotheses: string[];
    unknowns: string[];
  };
  evidence?: Record<string, unknown> | null;
};

export type InvestigateResponse = {
  incident_id: string;
  validation: string;
  risk_status: string;
  rag_status: string;
  investigation_status: string;
  response_status: string;
  case_status?: string;
  case_id?: string | null;
  case_error?: string | null;
  human_review_required: boolean;
  autonomous_action_permitted: boolean;
  [key: string]: unknown;
};

export const api = {
  health: () =>
    fetchJson<{
      message: string;
      status?: string;
      simulator_available?: boolean;
      detection_available?: boolean;
    }>("/"),
  getSystemStatus: () => fetchJson<SystemStatusResponse>("/api/system/status"),
  startSystem: () =>
    fetchJson<SystemControlResponse>("/api/system/start", { method: "POST" }),
  stopSystem: () =>
    fetchJson<SystemControlResponse>("/api/system/stop", { method: "POST" }),
  getLatestTelemetry: () => fetchJson<TelemetryReading>("/api/telemetry/latest"),
  getAlertHistory: () => fetchJson<AlertHistoryResponse>("/api/alerts/history"),
  getCases: (status: "ALL" | "OPEN" | "CLOSED" = "ALL") =>
    fetchJson<CasesListResponse>(`/api/cases?status=${status}`),
  getCaseById: (caseId: string) =>
    fetchJson<CaseDetailItem>(`/api/cases/${encodeURIComponent(caseId)}`),
  investigateIncident: (payload: InvestigateRequestPayload) =>
    fetchJson<InvestigateResponse>("/api/investigate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  closeCase: (caseId: string, reason: string) =>
    fetchJson<CaseDetailItem>(`/api/cases/${encodeURIComponent(caseId)}/close`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reason }),
    }),
  reopenCase: (caseId: string, reason: string) =>
    fetchJson<CaseDetailItem>(`/api/cases/${encodeURIComponent(caseId)}/reopen`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reason }),
    }),
  approveCaseAction: (
    caseId: string,
    actionId: string,
    decision: "APPROVED" | "REJECTED",
    analystNote = ""
  ) =>
    fetchJson<CaseDetailItem>(`/api/cases/${encodeURIComponent(caseId)}/approve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        action_id: actionId,
        decision,
        analyst_note: analystNote,
      }),
    }),
};

/** Reference operating ranges taken from Simulator/sensors.py */
export const SIMULATOR_RANGES = {
  temperature: { normalMin: 70, normalMax: 80, attackMin: 110, attackMax: 150, unit: "°C" },
  pressure: { normalMin: 100, normalMax: 120, attackMin: 150, attackMax: 180, unit: "PSI" },
  voltage: { normalMin: 410, normalMax: 420, attackMin: 440, attackMax: 460, unit: "V" },
} as const;

export function formatShortTime(value: string, timeZone?: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;

  try {
    return date.toLocaleTimeString("en-GB", {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
      ...(timeZone && timeZone !== "local" ? { timeZone } : {}),
    });
  } catch {
    return date.toLocaleTimeString("en-GB", { hour12: false });
  }
}

export function formatDateTime(value: string, timeZone?: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;

  try {
    return date.toLocaleString("en-GB", {
      day: "2-digit",
      month: "short",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
      ...(timeZone && timeZone !== "local" ? { timeZone } : {}),
    });
  } catch {
    return date.toLocaleString("en-GB", { hour12: false });
  }
}

export function countRunningSimProcesses(status: SystemStatusResponse | null): {
  running: number;
  knownTotal: number;
  expectedTotal: number;
} {
  const expectedTotal = 4; // plc_server, sensor_publisher, scada_client, attack_simulator
  if (!status?.simulation) {
    return { running: 0, knownTotal: 0, expectedTotal };
  }
  const values = Object.values(status.simulation);
  return {
    running: values.filter((state) => state === "running").length,
    knownTotal: values.length,
    expectedTotal,
  };
}
