import { useCallback, useEffect, useMemo, useState } from "react";
import {
  api,
  countRunningSimProcesses,
  formatDateTime,
  formatShortTime,
  type AlertItem,
  type CaseDetailItem,
  type CaseSummaryItem,
  type SystemStatusResponse,
  type TelemetryReading,
} from "../lib/api";
import type { FrontendPreferences } from "../lib/preferences";
import { LineTrendChart, type TrendPoint } from "../components/Charts";
import { KpiTile, PanelCard, StatusPill } from "../components/UiPrimitives";

type ReportType = "ALL" | "INCIDENT" | "OPERATIONAL" | "PERFORMANCE";

type ReportEntry = {
  id: string;
  title: string;
  type: "INCIDENT" | "OPERATIONAL" | "PERFORMANCE";
  severity: string;
  createdAt: string;
  asset: string;
  detectionSource: string;
  caseId?: string;
  alert?: AlertItem;
};

function downloadFile(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function ReportsPage({
  preferences,
}: {
  preferences: FrontendPreferences;
}) {
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [cases, setCases] = useState<CaseSummaryItem[]>([]);
  const [telemetry, setTelemetry] = useState<TelemetryReading | null>(null);
  const [systemStatus, setSystemStatus] = useState<SystemStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [dateRange, setDateRange] = useState("all");
  const [reportType, setReportType] = useState<ReportType>("ALL");
  const [severityFilter, setSeverityFilter] = useState("ALL");

  const [selectedReportId, setSelectedReportId] = useState<string | null>(null);
  const [selectedCaseDetail, setSelectedCaseDetail] = useState<CaseDetailItem | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);

  const [tempPoints, setTempPoints] = useState<TrendPoint[]>([]);

  const loadData = useCallback(async () => {
    setLoading(true);
    const [alertsRes, casesRes, telRes, statusRes] = await Promise.allSettled([
      api.getAlertHistory(),
      api.getCases("ALL"),
      api.getLatestTelemetry(),
      api.getSystemStatus(),
    ]);

    if (alertsRes.status === "fulfilled") setAlerts(alertsRes.value.alerts ?? []);
    if (casesRes.status === "fulfilled") setCases(casesRes.value.cases ?? []);
    if (telRes.status === "fulfilled") {
      const r = telRes.value;
      setTelemetry(r);
      const label = formatShortTime(r.timestamp, preferences.timezone);
      setTempPoints((prev) =>
        prev.length > 0 && prev[prev.length - 1].label === label
          ? prev
          : [...prev.slice(-19), { label, value: r.temperature }]
      );
    }
    if (statusRes.status === "fulfilled") setSystemStatus(statusRes.value);

    if (alertsRes.status === "rejected" && casesRes.status === "rejected") {
      setError("Unable to reach backend report sources (/api/alerts/history and /api/cases).");
    } else {
      setError("");
    }
    setLoading(false);
  }, [preferences.timezone]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  // Build real report entries from persisted cases, telemetry alerts, and live system status.
  const allReports = useMemo<ReportEntry[]>(() => {
    const alertMap = new Map(alerts.map((a) => [a.alert_id, a]));
    const entries: ReportEntry[] = [];

    for (const c of cases) {
      const matched = alertMap.get(c.incident_id);
      entries.push({
        id: `INC-${c.case_id}`,
        title: matched
          ? `Incident Analysis: ${matched.event_type.replaceAll("_", " ")}`
          : `Incident Case ${c.incident_id} (${c.case_id.slice(0, 13)})`,
        type: "INCIDENT",
        severity: matched?.severity?.toUpperCase() ?? "UNKNOWN",
        createdAt: c.created_at,
        asset: matched?.device_id ?? matched?.source_ip ?? "Not reported",
        detectionSource: matched?.detection_source ?? "CASE_MANAGER",
        caseId: c.case_id,
        alert: matched,
      });
    }

    const operationalAlerts = [...alerts]
      .filter((a) => a.detection_source === "TELEMETRY")
      .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
      .slice(0, 20);

    for (const a of operationalAlerts) {
      entries.push({
        id: `OPS-${a.alert_id}`,
        title: `Operational Anomaly: ${a.event_type.replaceAll("_", " ")}`,
        type: "OPERATIONAL",
        severity: a.severity.toUpperCase(),
        createdAt: a.timestamp,
        asset: a.device_id ?? "Not reported",
        detectionSource: "TELEMETRY",
        alert: a,
      });
    }

    if (systemStatus) {
      const sim = countRunningSimProcesses(systemStatus);
      const detRunning = systemStatus.detection.status === "running";
      entries.push({
        id: "PERF-LIVE-SNAPSHOT",
        title: "Live System Performance Snapshot",
        type: "PERFORMANCE",
        severity: detRunning && sim.running > 0 ? "LOW" : "MEDIUM",
        createdAt: telemetry?.timestamp ?? new Date().toISOString(),
        asset: telemetry?.device_id ?? "RigShield Platform",
        detectionSource: "SYSTEM_STATUS",
      });
    }

    return entries.sort(
      (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
    );
  }, [alerts, cases, systemStatus, telemetry]);

  const filteredReports = useMemo(() => {
    const now = Date.now();
    const hoursMap: Record<string, number | null> = {
      all: null,
      "24h": 24,
      "7d": 24 * 7,
      "30d": 24 * 30,
    };
    const maxHours = hoursMap[dateRange] ?? null;

    return allReports.filter((item) => {
      if (reportType !== "ALL" && item.type !== reportType) return false;
      if (severityFilter !== "ALL" && item.severity !== severityFilter) return false;
      if (maxHours !== null) {
        const ts = new Date(item.createdAt).getTime();
        if (!Number.isNaN(ts) && ts < now - maxHours * 3600 * 1000) return false;
      }
      return true;
    });
  }, [allReports, dateRange, reportType, severityFilter]);

  useEffect(() => {
    if (!selectedReportId && filteredReports.length > 0) {
      setSelectedReportId(filteredReports[0].id);
    }
  }, [filteredReports, selectedReportId]);

  const activeReport = filteredReports.find((r) => r.id === selectedReportId) ?? filteredReports[0] ?? null;

  useEffect(() => {
    let cancelled = false;
    async function loadCase() {
      if (!activeReport?.caseId) {
        setSelectedCaseDetail(null);
        return;
      }
      setLoadingDetail(true);
      try {
        const detail = await api.getCaseById(activeReport.caseId);
        if (!cancelled) setSelectedCaseDetail(detail);
      } catch {
        if (!cancelled) setSelectedCaseDetail(null);
      } finally {
        if (!cancelled) setLoadingDetail(false);
      }
    }
    loadCase();
    return () => {
      cancelled = true;
    };
  }, [activeReport?.caseId]);

  const incidentCount = allReports.filter((r) => r.type === "INCIDENT").length;
  const operationalCount = allReports.filter((r) => r.type === "OPERATIONAL").length;
  const performanceCount = allReports.filter((r) => r.type === "PERFORMANCE").length;

  function exportJson() {
    if (!activeReport) return;
    const payload = {
      exported_at: new Date().toISOString(),
      export_source: "RigShield AI Frontend (client-side export from real API data)",
      report: activeReport,
      case_detail: selectedCaseDetail,
      latest_telemetry: telemetry,
      system_status: systemStatus,
    };
    downloadFile(
      `${activeReport.id.toLowerCase()}.json`,
      JSON.stringify(payload, null, 2),
      "application/json"
    );
  }

  function exportCsv() {
    const header = ["Report ID", "Title", "Type", "Severity", "Asset", "Detection Source", "Created At"];
    const escape = (s: string) => `"${s.replaceAll('"', '""')}"`;
    const rows = filteredReports.map((r) =>
      [r.id, r.title, r.type, r.severity, r.asset, r.detectionSource, r.createdAt]
        .map(escape)
        .join(",")
    );
    downloadFile("rigshield-reports.csv", [header.join(","), ...rows].join("\n"), "text/csv;charset=utf-8");
  }

  const recommendations = selectedCaseDetail?.pipeline?.response_result?.recommendations ?? [];
  const risk = selectedCaseDetail?.pipeline?.risk_result ?? null;
  const ragError = selectedCaseDetail?.pipeline?.rag_error ?? null;

  return (
    <div className="rs-page">
      <div className="rs-topbar rs-no-print">
        <div>
          <p className="rs-subtitle">
            Security &amp; Operational Reports built from real persisted cases, alerts, and telemetry
          </p>
          <span className="rs-tiny">
            No backend PDF/report generation endpoint exists — exports run client-side from live API data.
          </span>
        </div>
        <div className="rs-pill-row">
          <button className="rs-btn" onClick={exportCsv} disabled={filteredReports.length === 0}>
            Export CSV
          </button>
          <button className="rs-btn" onClick={exportJson} disabled={!activeReport}>
            Export JSON
          </button>
          <button className="rs-btn rs-btn-primary" onClick={() => window.print()} disabled={!activeReport}>
            Print / Save PDF
          </button>
        </div>
      </div>

      {error && <p className="rs-error">{error}</p>}

      {/* KPI Summary */}
      <div className="rs-kpi-grid">
        <KpiTile
          label="Total Reports"
          value={loading ? "…" : String(allReports.length)}
          sublabel="Derived from real backend records"
          tone="info"
        />
        <KpiTile
          label="Incident Reports"
          value={loading ? "…" : String(incidentCount)}
          sublabel="From persisted cases (/api/cases)"
          tone={incidentCount > 0 ? "warn" : "neutral"}
        />
        <KpiTile
          label="Operational Reports"
          value={loading ? "…" : String(operationalCount)}
          sublabel="Latest TELEMETRY anomalies (max 20)"
          tone="info"
        />
        <KpiTile
          label="System Performance"
          value={loading ? "…" : String(performanceCount)}
          sublabel="Live snapshot (/api/system/status)"
          tone={systemStatus ? "ok" : "neutral"}
        />
      </div>

      {/* Filters */}
      <div className="rs-filter-bar rs-no-print">
        <label>
          Date Range
          <select value={dateRange} onChange={(e) => setDateRange(e.target.value)}>
            <option value="all">All time</option>
            <option value="24h">Last 24 hours</option>
            <option value="7d">Last 7 days</option>
            <option value="30d">Last 30 days</option>
          </select>
        </label>
        <label>
          Report Type
          <select value={reportType} onChange={(e) => setReportType(e.target.value as ReportType)}>
            <option value="ALL">All types</option>
            <option value="INCIDENT">Incident Reports</option>
            <option value="OPERATIONAL">Operational Reports</option>
            <option value="PERFORMANCE">System Performance</option>
          </select>
        </label>
        <label>
          Severity
          <select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
            <option value="ALL">All severities</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
            <option value="UNKNOWN">UNKNOWN</option>
          </select>
        </label>
        <button className="rs-btn" onClick={loadData}>
          Refresh Data
        </button>
      </div>

      {/* History + Detail Report */}
      <div className="rs-grid-2-wide">
        <PanelCard
          title="Report History"
          subtitle={`${filteredReports.length} matching real record(s)`}
          className="rs-no-print"
        >
          {loading ? (
            <p className="rs-muted">Loading reports from backend...</p>
          ) : filteredReports.length === 0 ? (
            <p className="rs-muted">No real records match the current filters.</p>
          ) : (
            <div className="rs-table-wrap rs-scroll-y">
              <table className="rs-table">
                <thead>
                  <tr>
                    <th>Report</th>
                    <th>Type</th>
                    <th>Severity</th>
                    <th>Created</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredReports.map((item) => (
                    <tr
                      key={item.id}
                      className={activeReport?.id === item.id ? "rs-row-selected" : ""}
                      onClick={() => setSelectedReportId(item.id)}
                      style={{ cursor: "pointer" }}
                    >
                      <td>
                        <strong className="rs-cap">{item.title}</strong>
                        <div className="rs-tiny rs-mono">{item.id.slice(0, 18)}</div>
                      </td>
                      <td>
                        <StatusPill label={item.type} tone={item.type === "INCIDENT" ? "warn" : item.type === "OPERATIONAL" ? "info" : "ok"} />
                      </td>
                      <td>
                        <span className={`severity-badge ${item.severity.toLowerCase() === "high" ? "high" : item.severity.toLowerCase() === "medium" ? "medium" : item.severity.toLowerCase() === "low" ? "low" : "neutral"}`}>
                          {item.severity}
                        </span>
                      </td>
                      <td className="rs-nowrap">{formatShortTime(item.createdAt, preferences.timezone)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </PanelCard>

        <PanelCard
          title={activeReport ? activeReport.title : "Incident Analysis Report"}
          subtitle={
            activeReport
              ? `${activeReport.type} · Generated from real API record`
              : "Select a report from history"
          }
        >
          {!activeReport ? (
            <p className="rs-muted">No report selected.</p>
          ) : loadingDetail ? (
            <p className="rs-muted">Loading full persisted case details...</p>
          ) : (
            <div className="rs-report-body">
              <div className="rs-detail-grid">
                <div className="rs-mini-card">
                  <span>Affected Asset</span>
                  <strong>{activeReport.asset}</strong>
                </div>
                <div className="rs-mini-card">
                  <span>Detection Source</span>
                  <strong>{activeReport.detectionSource}</strong>
                </div>
                <div className="rs-mini-card">
                  <span>Detector Severity</span>
                  <strong>{activeReport.severity}</strong>
                </div>
                <div className="rs-mini-card">
                  <span>Risk Engine Severity</span>
                  <strong>{risk?.severity?.category ?? "Not assessed"}</strong>
                </div>
              </div>

              <div className="rs-report-block">
                <h4>Incident Summary</h4>
                <p>
                  {selectedCaseDetail?.pipeline?.investigation_result?.investigation_summary ??
                    activeReport.alert?.description ??
                    (activeReport.type === "PERFORMANCE"
                      ? `Detection engine is ${systemStatus?.detection.status ?? "unknown"}. Simulation processes running: ${countRunningSimProcesses(systemStatus).running}/${countRunningSimProcesses(systemStatus).expectedTotal}.`
                      : "No summary available.")}
                </p>
                {ragError && (
                  <p className="rs-warn-note">
                    RAG / LLM note: {ragError}
                  </p>
                )}
              </div>

              <div className="rs-report-block">
                <h4>Risk Analysis</h4>
                {risk ? (
                  <>
                    <p>
                      Score:{" "}
                      <strong>
                        {risk.risk_score !== null && risk.risk_score !== undefined
                          ? `${risk.risk_score}/100`
                          : "Undetermined"}
                      </strong>{" "}
                      · Coverage: <strong>{risk.coverage_percent ?? 0}%</strong>
                    </p>
                    {risk.severity?.explanation && (
                      <p className="rs-tiny" style={{ marginTop: 6 }}>
                        {risk.severity.explanation}
                      </p>
                    )}
                  </>
                ) : (
                  <p className="rs-muted">
                    No Risk Engine assessment attached to this record. Run an investigation from the Investigations page to generate one.
                  </p>
                )}
              </div>

              <div className="rs-report-block">
                <h4>Telemetry Snapshot Trend</h4>
                <LineTrendChart
                  title="Latest Session Temperature"
                  unit="°C"
                  color="#38bdf8"
                  points={tempPoints}
                  height={140}
                />
              </div>

              <div className="rs-report-block">
                <h4>Incident Timeline</h4>
                <ul className="rs-timeline">
                  {activeReport.alert && (
                    <li>
                      <span className="rs-mono">{formatDateTime(activeReport.alert.timestamp, preferences.timezone)}</span>
                      <span>Alert event recorded ({activeReport.alert.event_type})</span>
                    </li>
                  )}
                  {selectedCaseDetail?.audit_history?.map((ev) => (
                    <li key={ev.event_id}>
                      <span className="rs-mono">{formatDateTime(ev.timestamp, preferences.timezone)}</span>
                      <span>
                        <strong>{ev.event}</strong> — {ev.description}
                      </span>
                    </li>
                  ))}
                  {!activeReport.alert && !selectedCaseDetail?.audit_history?.length && (
                    <li>
                      <span className="rs-mono">{formatDateTime(activeReport.createdAt, preferences.timezone)}</span>
                      <span>Performance snapshot captured from live APIs.</span>
                    </li>
                  )}
                </ul>
              </div>

              <div className="rs-report-block">
                <h4>Recommendations</h4>
                {recommendations.length > 0 ? (
                  <ul className="rs-rec-list">
                    {recommendations.map((rec) => (
                      <li key={rec.action_id}>
                        <span className="rs-mono">{rec.action_id}</span>{" "}
                        <strong>{rec.name}</strong> ({rec.priority})
                        {rec.approval_required && <span className="rs-tiny"> · Human approval required</span>}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="rs-muted">
                    No advisory response recommendations linked to this record.
                  </p>
                )}
              </div>
            </div>
          )}
        </PanelCard>
      </div>
    </div>
  );
}
