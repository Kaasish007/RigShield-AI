import { useCallback, useEffect, useState } from "react";
import {
  api,
  countRunningSimProcesses,
  formatDateTime,
  formatShortTime,
  SIMULATOR_RANGES,
  type AlertItem,
  type CaseSummaryItem,
  type SystemStatusResponse,
  type TelemetryReading,
} from "../lib/api";
import type { FrontendPreferences } from "../lib/preferences";
import {
  LineTrendChart,
  SeverityDonutChart,
  type TrendPoint,
} from "../components/Charts";
import {
  ConfirmDialog,
  KpiTile,
  PanelCard,
  StatusPill,
} from "../components/UiPrimitives";

const MAX_POINTS = 24;

export function DashboardPage({
  preferences,
  onNavigate,
}: {
  preferences: FrontendPreferences;
  onNavigate: (page: string) => void;
}) {
  const [apiOnline, setApiOnline] = useState<boolean | null>(null);
  const [systemStatus, setSystemStatus] = useState<SystemStatusResponse | null>(null);
  const [telemetry, setTelemetry] = useState<TelemetryReading | null>(null);
  const [telemetryError, setTelemetryError] = useState("");
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [alertsError, setAlertsError] = useState("");
  const [cases, setCases] = useState<CaseSummaryItem[]>([]);
  const [casesError, setCasesError] = useState("");

  const [tempHistory, setTempHistory] = useState<TrendPoint[]>([]);
  const [pressHistory, setPressHistory] = useState<TrendPoint[]>([]);
  const [voltHistory, setVoltHistory] = useState<TrendPoint[]>([]);

  const [actionBusy, setActionBusy] = useState(false);
  const [actionMessage, setActionMessage] = useState<{
    tone: "ok" | "err";
    text: string;
  } | null>(null);
  const [confirmStopOpen, setConfirmStopOpen] = useState(false);
  const [lastRefreshed, setLastRefreshed] = useState<string | null>(null);

  const loadSnapshot = useCallback(async () => {
    const [healthRes, statusRes, telemetryRes, alertsRes, casesRes] =
      await Promise.allSettled([
        api.health(),
        api.getSystemStatus(),
        api.getLatestTelemetry(),
        api.getAlertHistory(),
        api.getCases("ALL"),
      ]);

    setApiOnline(healthRes.status === "fulfilled");

    if (statusRes.status === "fulfilled") {
      setSystemStatus(statusRes.value);
    }

    if (telemetryRes.status === "fulfilled") {
      const reading = telemetryRes.value;
      setTelemetry(reading);
      setTelemetryError("");
      const label = formatShortTime(reading.timestamp, preferences.timezone);

      const appendUnique = (prev: TrendPoint[], nextVal: number) => {
        if (prev.length > 0 && prev[prev.length - 1].label === label && prev[prev.length - 1].value === nextVal) {
          return prev;
        }
        return [...prev.slice(-(MAX_POINTS - 1)), { label, value: nextVal }];
      };

      setTempHistory((prev) => appendUnique(prev, reading.temperature));
      setPressHistory((prev) => appendUnique(prev, reading.pressure));
      setVoltHistory((prev) => appendUnique(prev, reading.voltage));
    } else {
      setTelemetryError(
        telemetryRes.reason instanceof Error
          ? telemetryRes.reason.message
          : "Telemetry unavailable"
      );
    }

    if (alertsRes.status === "fulfilled") {
      setAlerts(alertsRes.value.alerts ?? []);
      setAlertsError("");
    } else {
      setAlertsError("Unable to load alert history.");
    }

    if (casesRes.status === "fulfilled") {
      setCases(casesRes.value.cases ?? []);
      setCasesError("");
    } else {
      setCasesError("Unable to load investigation cases.");
    }

    setLastRefreshed(new Date().toISOString());
  }, [preferences.timezone]);

  useEffect(() => {
    loadSnapshot();
    const timer = window.setInterval(loadSnapshot, preferences.refreshIntervalMs);
    return () => window.clearInterval(timer);
  }, [loadSnapshot, preferences.refreshIntervalMs]);

  async function handleStartSystem() {
    setActionBusy(true);
    setActionMessage(null);
    try {
      const res = await api.startSystem();
      setActionMessage({ tone: "ok", text: res.message });
      await loadSnapshot();
    } catch (err) {
      setActionMessage({
        tone: "err",
        text: err instanceof Error ? err.message : "Failed to start system.",
      });
    } finally {
      setActionBusy(false);
    }
  }

  async function handleStopSystem() {
    setActionBusy(true);
    setActionMessage(null);
    try {
      const res = await api.stopSystem();
      setActionMessage({ tone: "ok", text: res.message });
      setConfirmStopOpen(false);
      await loadSnapshot();
    } catch (err) {
      setActionMessage({
        tone: "err",
        text: err instanceof Error ? err.message : "Failed to stop system.",
      });
    } finally {
      setActionBusy(false);
    }
  }

  const simCounts = countRunningSimProcesses(systemStatus);
  const detectionRunning = systemStatus?.detection?.status === "running";
  const openInvestigations = cases.filter(
    (c) => c.status.toUpperCase() === "OPEN"
  ).length;

  const severityCounts = {
    critical: alerts.filter((a) => a.severity.toUpperCase() === "CRITICAL").length,
    high: alerts.filter((a) => a.severity.toUpperCase() === "HIGH").length,
    medium: alerts.filter((a) => a.severity.toUpperCase() === "MEDIUM").length,
    low: alerts.filter((a) => a.severity.toUpperCase() === "LOW").length,
  };

  const recentAlerts = [...alerts]
    .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
    .slice(0, 6);

  const plantModeLabel = telemetry?.mode
    ? telemetry.mode.toUpperCase()
    : "UNKNOWN";

  return (
    <div className="rs-page">
      {/* Top status bar */}
      <div className="rs-topbar">
        <div>
          <p className="rs-subtitle">
            Industrial Energy Systems · Simulated OT/ICS Security Overview
          </p>
          {lastRefreshed && (
            <span className="rs-tiny">
              Last synced: {formatDateTime(lastRefreshed, preferences.timezone)} · Refresh{" "}
              {Math.round(preferences.refreshIntervalMs / 1000)}s
            </span>
          )}
        </div>
        <div className="rs-pill-row">
          <StatusPill
            label={apiOnline === null ? "Checking API" : apiOnline ? "FastAPI Online" : "API Offline"}
            tone={apiOnline === null ? "neutral" : apiOnline ? "ok" : "err"}
          />
          <StatusPill
            label={simCounts.running > 0 ? `Sim ${simCounts.running}/${simCounts.expectedTotal}` : "Simulation Stopped"}
            tone={simCounts.running > 0 ? "ok" : "warn"}
          />
          <StatusPill
            label={detectionRunning ? "Detection Running" : "Detection Stopped"}
            tone={detectionRunning ? "ok" : "warn"}
          />
        </div>
      </div>

      {/* KPI Cards */}
      <div className="rs-kpi-grid">
        <KpiTile
          label="Plant Status (Simulated)"
          value={plantModeLabel}
          sublabel={
            telemetry
              ? `Device ${telemetry.device_id} · ${simCounts.running}/${simCounts.expectedTotal} processes`
              : telemetryError || "Waiting for /api/telemetry/latest"
          }
          tone={
            plantModeLabel === "ATTACK"
              ? "err"
              : plantModeLabel === "NORMAL"
              ? "ok"
              : "neutral"
          }
        />
        <KpiTile
          label="Detection Engine"
          value={detectionRunning ? "RUNNING" : "STOPPED"}
          sublabel={
            detectionRunning && systemStatus?.detection?.pid
              ? `RF + Autoencoder (PID ${systemStatus.detection.pid})`
              : "pipeline_runner not active"
          }
          tone={detectionRunning ? "ok" : "warn"}
        />
        <KpiTile
          label="Total Security Alerts"
          value={alertsError ? "N/A" : String(alerts.length)}
          sublabel={
            alertsError
              ? alertsError
              : `${severityCounts.high + severityCounts.critical} high · ${severityCounts.medium} medium`
          }
          tone={alerts.length > 0 ? "err" : "ok"}
        />
        <KpiTile
          label="Open Investigations"
          value={casesError ? "N/A" : String(openInvestigations)}
          sublabel={
            casesError
              ? casesError
              : `${cases.length} total persisted case(s)`
          }
          tone={openInvestigations > 0 ? "warn" : "info"}
        />
      </div>

      {/* Quick Actions */}
      <PanelCard
        title="Quick Actions"
        subtitle="Real backend start/stop controls and direct navigation"
        right={
          actionMessage && (
            <StatusPill
              label={actionMessage.text}
              tone={actionMessage.tone === "ok" ? "ok" : "err"}
            />
          )
        }
      >
        <div className="rs-action-row">
          <button
            className="rs-btn rs-btn-primary"
            onClick={handleStartSystem}
            disabled={actionBusy || apiOnline === false}
          >
            Start Simulation &amp; Detection
          </button>
          <button
            className="rs-btn rs-btn-danger"
            onClick={() => setConfirmStopOpen(true)}
            disabled={actionBusy || apiOnline === false}
          >
            Stop System
          </button>
          <button className="rs-btn" onClick={() => onNavigate("Plant Monitoring")}>
            Open Plant Monitoring
          </button>
          <button className="rs-btn" onClick={() => onNavigate("Security Alerts")}>
            View Security Alerts
          </button>
          <button className="rs-btn" onClick={() => onNavigate("Investigations")}>
            Open Investigations
          </button>
          <button className="rs-btn" onClick={() => onNavigate("Reports")}>
            Generate Reports
          </button>
          <button className="rs-btn" onClick={loadSnapshot}>
            Refresh Now
          </button>
        </div>
      </PanelCard>

      {/* SCADA Process Overview + Live Readings */}
      <div className="rs-grid-2">
        <PanelCard
          title="SCADA Process Overview"
          subtitle="Simulated Modbus TCP architecture (127.0.0.1:5020)"
          right={<StatusPill label="SIMULATED" tone="info" />}
        >
          <div className="rs-scada-flow">
            {[
              { name: "Feed Tank", tag: "TANK-01", note: "Simulated" },
              { name: "Pump", tag: "PUMP-01", note: "Simulated" },
              { name: "Reactor", tag: "REACTOR-01", note: telemetry ? `${telemetry.temperature.toFixed(1)}°C` : "—" },
              { name: "Heat Exchanger", tag: "HX-01", note: telemetry ? `${telemetry.pressure.toFixed(1)} PSI` : "—" },
              { name: "Storage Tank", tag: "TANK-02", note: telemetry ? `${telemetry.voltage.toFixed(1)} V` : "—" },
            ].map((node, i, arr) => (
              <div className="rs-scada-node-wrap" key={node.tag}>
                <div className={`rs-scada-node ${plantModeLabel === "ATTACK" ? "attack" : ""}`}>
                  <strong>{node.name}</strong>
                  <span className="rs-mono">{node.tag}</span>
                  <small>{node.note}</small>
                </div>
                {i < arr.length - 1 && <span className="rs-scada-arrow">→</span>}
              </div>
            ))}
          </div>

          <div className="rs-mini-telemetry">
            <div className="rs-mini-card">
              <span>Live Temperature</span>
              <strong>
                {telemetry ? `${telemetry.temperature.toFixed(2)} °C` : "—"}
              </strong>
              <small>Normal 70–80 °C</small>
            </div>
            <div className="rs-mini-card">
              <span>Live Pressure</span>
              <strong>
                {telemetry ? `${telemetry.pressure.toFixed(2)} PSI` : "—"}
              </strong>
              <small>Normal 100–120 PSI</small>
            </div>
            <div className="rs-mini-card">
              <span>Live Voltage</span>
              <strong>
                {telemetry ? `${telemetry.voltage.toFixed(2)} V` : "—"}
              </strong>
              <small>Normal 410–420 V</small>
            </div>
          </div>
        </PanelCard>

        <PanelCard
          title="Alert Severity Distribution"
          subtitle="Computed from GET /api/alerts/history"
        >
          {alertsError ? (
            <p className="rs-error">{alertsError}</p>
          ) : (
            <SeverityDonutChart counts={severityCounts} />
          )}
        </PanelCard>
      </div>

      {/* Telemetry Trend Graphs */}
      <PanelCard
        title="Live Telemetry Trends"
        subtitle="Session trend built by polling GET /api/telemetry/latest (no historical telemetry API endpoint)"
      >
        {telemetryError && !telemetry ? (
          <p className="rs-error">{telemetryError}</p>
        ) : (
          <div className="rs-chart-grid">
            <LineTrendChart
              title="Temperature"
              unit="°C"
              color="#38bdf8"
              points={tempHistory}
              normalBand={[SIMULATOR_RANGES.temperature.normalMin, SIMULATOR_RANGES.temperature.normalMax]}
              attackThreshold={SIMULATOR_RANGES.temperature.attackMin}
            />
            <LineTrendChart
              title="Pressure"
              unit="PSI"
              color="#a78bfa"
              points={pressHistory}
              normalBand={[SIMULATOR_RANGES.pressure.normalMin, SIMULATOR_RANGES.pressure.normalMax]}
              attackThreshold={SIMULATOR_RANGES.pressure.attackMin}
            />
            <LineTrendChart
              title="Voltage"
              unit="V"
              color="#4ade80"
              points={voltHistory}
              normalBand={[SIMULATOR_RANGES.voltage.normalMin, SIMULATOR_RANGES.voltage.normalMax]}
              attackThreshold={SIMULATOR_RANGES.voltage.attackMin}
            />
          </div>
        )}
      </PanelCard>

      {/* Recent Alerts + System / API Health */}
      <div className="rs-grid-2-wide">
        <PanelCard
          title="Recent Security Alerts"
          subtitle="Latest records from GET /api/alerts/history"
          right={
            <button className="rs-link-btn" onClick={() => onNavigate("Security Alerts")}>
              Open full alerts table →
            </button>
          }
        >
          {alertsError ? (
            <p className="rs-error">{alertsError}</p>
          ) : recentAlerts.length === 0 ? (
            <p className="rs-muted">No alerts recorded in alerts.jsonl.</p>
          ) : (
            <div className="rs-table-wrap">
              <table className="rs-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Threat Type</th>
                    <th>Source</th>
                    <th>Severity</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {recentAlerts.map((alert) => (
                    <tr key={alert.alert_id}>
                      <td className="rs-nowrap">
                        {formatShortTime(alert.timestamp, preferences.timezone)}
                      </td>
                      <td className="rs-cap">{alert.event_type.replaceAll("_", " ")}</td>
                      <td>{alert.device_id ?? alert.source_ip ?? "—"}</td>
                      <td>
                        <span className={`severity-badge ${alert.severity.toLowerCase()}`}>
                          {alert.severity}
                        </span>
                      </td>
                      <td>{alert.status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </PanelCard>

        <PanelCard
          title="System &amp; API Health"
          subtitle="Live endpoint reachability and subprocess state"
        >
          <div className="rs-health-list">
            <div className="rs-health-row">
              <span>FastAPI Backend (/)</span>
              <StatusPill
                label={apiOnline ? "Healthy" : apiOnline === false ? "Unreachable" : "Checking"}
                tone={apiOnline ? "ok" : apiOnline === false ? "err" : "neutral"}
              />
            </div>
            <div className="rs-health-row">
              <span>Telemetry File (/api/telemetry/latest)</span>
              <StatusPill
                label={telemetry ? "Available" : "Unavailable"}
                tone={telemetry ? "ok" : "err"}
              />
            </div>
            <div className="rs-health-row">
              <span>Alert Store (/api/alerts/history)</span>
              <StatusPill
                label={!alertsError ? `${alerts.length} alerts` : "Error"}
                tone={!alertsError ? "ok" : "err"}
              />
            </div>
            <div className="rs-health-row">
              <span>Case Manager (/api/cases)</span>
              <StatusPill
                label={!casesError ? `${cases.length} cases` : "Error"}
                tone={!casesError ? "ok" : "err"}
              />
            </div>
            <div className="rs-health-row">
              <span>PLC / SCADA Sim</span>
              <StatusPill
                label={systemStatus?.simulation?.plc_server === "running" ? "Running" : "Stopped"}
                tone={systemStatus?.simulation?.plc_server === "running" ? "ok" : "warn"}
              />
            </div>
            <div className="rs-health-row">
              <span>Detection Pipeline</span>
              <StatusPill
                label={detectionRunning ? "Running" : "Stopped"}
                tone={detectionRunning ? "ok" : "warn"}
              />
            </div>
          </div>
          <p className="rs-note">
            Note: No dedicated SQL database health endpoint exists; alerts use JSONL files and cases use atomic JSON files under <code>incident_cases/</code>.
          </p>
        </PanelCard>
      </div>

      <ConfirmDialog
        open={confirmStopOpen}
        title="Stop Simulation & Detection?"
        description="This sends POST /api/system/stop to terminate all running simulator subprocesses (PLC server, sensor publisher, SCADA client, attack simulator) and the detection pipeline."
        confirmLabel="Stop System"
        danger
        busy={actionBusy}
        onConfirm={handleStopSystem}
        onCancel={() => setConfirmStopOpen(false)}
      />
    </div>
  );
}
