import { useCallback, useEffect, useRef, useState } from "react";
import {
  api,
  countRunningSimProcesses,
  formatDateTime,
  type SystemStatusResponse,
  type TelemetryReading,
} from "../lib/api";
import type { FrontendPreferences } from "../lib/preferences";
import {
  ConfirmDialog,
  KpiTile,
  PanelCard,
  StatusPill,
} from "../components/UiPrimitives";

type AuditEntry = {
  id: number;
  time: string;
  actor: string;
  action: string;
  detail: string;
  tone: "ok" | "warn" | "err" | "info";
};

const SIM_COMPONENTS = [
  {
    key: "plc_server",
    name: "PLC / Modbus Server",
    module: "Simulator.industrial_network.plc_server",
    detail: "Simulated Modbus TCP server on 127.0.0.1:5020",
  },
  {
    key: "sensor_publisher",
    name: "Sensor Publisher",
    module: "Simulator.industrial_network.sensor_publisher",
    detail: "Publishes simulated temperature, pressure, and voltage (NORMAL/ATTACK)",
  },
  {
    key: "scada_client",
    name: "SCADA Client",
    module: "Simulator.industrial_network.scada_client",
    detail: "Reads simulated PLC holding registers every 5 seconds",
  },
  {
    key: "attack_simulator",
    name: "Attack Simulator",
    module: "Simulator.attack_simulator",
    detail: "Writes synthetic security events to security_events.jsonl",
  },
];

export function SystemControlPage({
  preferences,
}: {
  preferences: FrontendPreferences;
}) {
  const [status, setStatus] = useState<SystemStatusResponse | null>(null);
  const [telemetry, setTelemetry] = useState<TelemetryReading | null>(null);
  const [apiOnline, setApiOnline] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirmStopOpen, setConfirmStopOpen] = useState(false);
  const [error, setError] = useState("");
  const [auditLog, setAuditLog] = useState<AuditEntry[]>([]);
  const initLoggedRef = useRef(false);

  const appendLog = useCallback(
    (action: string, detail: string, tone: AuditEntry["tone"] = "info", actor = "Operator UI") => {
      setAuditLog((prev) => [
        {
          id: Date.now() + Math.floor(Math.random() * 1000),
          time: new Date().toISOString(),
          actor,
          action,
          detail,
          tone,
        },
        ...prev.slice(0, 49),
      ]);
    },
    []
  );

  const refresh = useCallback(async () => {
    const [healthRes, statusRes, telRes] = await Promise.allSettled([
      api.health(),
      api.getSystemStatus(),
      api.getLatestTelemetry(),
    ]);

    setApiOnline(healthRes.status === "fulfilled");

    if (statusRes.status === "fulfilled") {
      setStatus(statusRes.value);
      setError("");
    } else {
      setError("Unable to reach GET /api/system/status.");
    }

    if (telRes.status === "fulfilled") {
      setTelemetry(telRes.value);
    }
  }, []);

  useEffect(() => {
    refresh();
    if (!initLoggedRef.current) {
      initLoggedRef.current = true;
      appendLog("SESSION_INITIALIZED", "Connected to System Control panel (polling /api/system/status).", "info", "System");
    }
    const timer = window.setInterval(refresh, preferences.refreshIntervalMs);
    return () => window.clearInterval(timer);
  }, [refresh, appendLog, preferences.refreshIntervalMs]);

  async function handleStart() {
    setBusy(true);
    setError("");
    try {
      const res = await api.startSystem();
      appendLog("SYSTEM_START", res.message || "POST /api/system/start succeeded.", "ok");
      await refresh();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to start simulation.";
      setError(msg);
      appendLog("SYSTEM_START_FAILED", msg, "err");
    } finally {
      setBusy(false);
    }
  }

  async function handleStopConfirmed() {
    setBusy(true);
    setError("");
    try {
      const res = await api.stopSystem();
      appendLog("SYSTEM_STOP", res.message || "POST /api/system/stop succeeded.", "warn");
      setConfirmStopOpen(false);
      await refresh();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to stop simulation.";
      setError(msg);
      appendLog("SYSTEM_STOP_FAILED", msg, "err");
    } finally {
      setBusy(false);
    }
  }

  const simCounts = countRunningSimProcesses(status);
  const simAvailable = status?.available !== false;
  const detectionRunning = status?.detection?.status === "running";
  const detectionLabel =
    status?.detection?.status === "unavailable"
      ? "UNAVAILABLE"
      : detectionRunning
      ? "RUNNING"
      : "STOPPED";
  const allHealthy = Boolean(apiOnline) && simAvailable && simCounts.running === simCounts.expectedTotal && detectionRunning;

  return (
    <div className="rs-page">
      <div className="rs-topbar">
        <div>
          <p className="rs-subtitle">
            Control simulated OT/ICS subprocesses via FastAPI (<code>/api/system/start</code> &amp; <code>/api/system/stop</code>)
          </p>
          <span className="rs-tiny">
            Safety notice: This controls a <strong>simulated lab environment only</strong> — it does not connect to or command any real industrial plant.
          </span>
        </div>
        <StatusPill
          label={
            !apiOnline
              ? "Backend Offline"
              : !simAvailable
              ? "Simulator Unavailable (Simulation Only)"
              : allHealthy
              ? "Full Sim Pipeline Active"
              : "Standby / Partial"
          }
          tone={allHealthy ? "ok" : apiOnline ? "warn" : "err"}
        />
      </div>

      {!simAvailable && status?.message && (
        <p className="rs-note" style={{ marginBottom: "1rem" }}>
          <strong>Simulation-Only Notice:</strong> {status.message}
        </p>
      )}
      {error && <p className="rs-error">{error}</p>}

      {/* Status KPIs */}
      <div className="rs-kpi-grid rs-kpi-grid-5">
        <KpiTile
          label="System Status"
          value={apiOnline ? "ONLINE" : apiOnline === false ? "OFFLINE" : "CHECKING"}
          sublabel="FastAPI control plane"
          tone={apiOnline ? "ok" : apiOnline === false ? "err" : "neutral"}
        />
        <KpiTile
          label="Simulation Status"
          value={!simAvailable ? "UNAVAILABLE" : simCounts.running > 0 ? `${simCounts.running}/${simCounts.expectedTotal} UP` : "STOPPED"}
          sublabel="Simulator subprocesses"
          tone={!simAvailable ? "warn" : simCounts.running === simCounts.expectedTotal ? "ok" : simCounts.running > 0 ? "warn" : "neutral"}
        />
        <KpiTile
          label="Telemetry Status"
          value={telemetry ? "AVAILABLE" : "UNAVAILABLE"}
          sublabel={telemetry ? telemetry.device_id : "No live simulator feed"}
          tone={telemetry ? "ok" : "warn"}
        />
        <KpiTile
          label="Detection Engine"
          value={detectionLabel}
          sublabel={detectionRunning && status?.detection?.pid ? `PID ${status.detection.pid}` : "RF + Autoencoder"}
          tone={detectionRunning ? "ok" : "warn"}
        />
        <KpiTile
          label="Plant Operating Mode"
          value={telemetry?.mode ? telemetry.mode.toUpperCase() : "UNKNOWN"}
          sublabel="Reported by sensor_publisher"
          tone={telemetry?.mode === "ATTACK" ? "err" : telemetry ? "ok" : "neutral"}
        />
      </div>

      {/* Simulation Controls */}
      <PanelCard
        title="Simulation Control"
        subtitle="Start or stop all simulator subprocesses and the detection pipeline together"
        right={<StatusPill label="SIMULATION ONLY" tone="info" />}
      >
        <div className="rs-control-bar">
          <div className="rs-action-row">
            <button
              className="rs-btn rs-btn-primary"
              onClick={handleStart}
              disabled={busy || apiOnline === false || !simAvailable}
            >
              {busy ? "Processing..." : "Start Simulation"}
            </button>
            <button
              className="rs-btn rs-btn-danger"
              onClick={() => setConfirmStopOpen(true)}
              disabled={busy || apiOnline === false || !simAvailable}
            >
              Stop Simulation
            </button>
            <button className="rs-btn" onClick={refresh} disabled={busy}>
              Refresh Status
            </button>
          </div>
          <p className="rs-note">
            Note: The backend currently starts/stops the simulation and detection pipeline as one group (`POST /api/system/start` and `/stop`). Individual subprocess restart endpoints do not exist.
          </p>
        </div>

        {/* Data Pipeline Health Strip */}
        <div className="rs-pipeline-strip">
          {[
            { label: "PLC Server", state: status?.simulation?.plc_server },
            { label: "Sensor Publisher", state: status?.simulation?.sensor_publisher },
            { label: "SCADA Client", state: status?.simulation?.scada_client },
            { label: "Attack Simulator", state: status?.simulation?.attack_simulator },
            { label: "Detection Pipeline", state: status?.detection?.status },
          ].map((stage, i, arr) => {
            const isOk = stage.state === "running";
            const stateText = stage.state === "unavailable" ? "UNAVAILABLE" : isOk ? "RUNNING" : "STOPPED";
            return (
              <div className="rs-pipeline-node-wrap" key={stage.label}>
                <div className={`rs-pipeline-node ${isOk ? "ok" : ""}`}>
                  <span>{stage.label}</span>
                  <strong>{stateText}</strong>
                </div>
                {i < arr.length - 1 && <span className="rs-scada-arrow">→</span>}
              </div>
            );
          })}
        </div>
      </PanelCard>

      {/* Equipment / Subprocess Status + Live Telemetry */}
      <div className="rs-grid-2">
        <PanelCard
          title="Simulated Equipment & Subprocesses"
          subtitle="Live process map from GET /api/system/status"
        >
          <div className="rs-table-wrap">
            <table className="rs-table">
              <thead>
                <tr>
                  <th>Component</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {SIM_COMPONENTS.map((comp) => {
                  const state = status?.simulation?.[comp.key] ?? "stopped";
                  const running = state === "running";
                  return (
                    <tr key={comp.key}>
                      <td>
                        <strong>{comp.name}</strong>
                        <div className="rs-tiny">{comp.detail}</div>
                        <div className="rs-tiny rs-mono">{comp.module}</div>
                      </td>
                      <td>
                        <StatusPill
                          label={state === "unavailable" ? "Unavailable" : running ? "Running" : "Stopped"}
                          tone={running ? "ok" : "warn"}
                        />
                      </td>
                    </tr>
                  );
                })}
                <tr>
                  <td>
                    <strong>Detection Pipeline Runner</strong>
                    <div className="rs-tiny">
                      Random Forest + Autoencoder + Unified Alert Manager
                    </div>
                    <div className="rs-tiny rs-mono">detection.pipeline_runner</div>
                  </td>
                  <td>
                    <StatusPill
                      label={detectionRunning ? `Running${status?.detection?.pid ? ` (${status.detection.pid})` : ""}` : "Stopped"}
                      tone={detectionRunning ? "ok" : "warn"}
                    />
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </PanelCard>

        <PanelCard
          title="Live Telemetry Snapshot"
          subtitle="Latest sample from GET /api/telemetry/latest"
        >
          {telemetry ? (
            <div className="rs-detail-grid">
              <div className="rs-mini-card">
                <span>Temperature</span>
                <strong>{telemetry.temperature.toFixed(2)} °C</strong>
              </div>
              <div className="rs-mini-card">
                <span>Pressure</span>
                <strong>{telemetry.pressure.toFixed(2)} PSI</strong>
              </div>
              <div className="rs-mini-card">
                <span>Voltage</span>
                <strong>{telemetry.voltage.toFixed(2)} V</strong>
              </div>
              <div className="rs-mini-card">
                <span>Mode / Device</span>
                <strong>
                  {telemetry.mode} · {telemetry.device_id}
                </strong>
              </div>
            </div>
          ) : (
            <p className="rs-muted">No telemetry reading available.</p>
          )}
          {telemetry && (
            <p className="rs-tiny" style={{ marginTop: 12 }}>
              Event ID: <code>{telemetry.event_id}</code> · Timestamp:{" "}
              {formatDateTime(telemetry.timestamp, preferences.timezone)}
            </p>
          )}
        </PanelCard>
      </div>

      {/* System Activity / Audit Log */}
      <PanelCard
        title="System Activity / Audit Log"
        subtitle="Session-only log of control actions performed in this browser tab (not persisted on backend)"
        right={
          <button className="rs-btn" onClick={() => setAuditLog([])} disabled={auditLog.length === 0}>
            Clear Session Log
          </button>
        }
      >
        {auditLog.length === 0 ? (
          <p className="rs-muted">No activity recorded in this session.</p>
        ) : (
          <div className="rs-table-wrap rs-scroll-y">
            <table className="rs-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {auditLog.map((entry) => (
                  <tr key={entry.id}>
                    <td className="rs-nowrap">
                      {formatDateTime(entry.time, preferences.timezone)}
                    </td>
                    <td>{entry.actor}</td>
                    <td>
                      <StatusPill label={entry.action} tone={entry.tone} />
                    </td>
                    <td>{entry.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </PanelCard>

      <ConfirmDialog
        open={confirmStopOpen}
        title="Confirm Stop Simulation"
        description="Are you sure you want to stop the simulated PLC/Modbus server, sensor publisher, SCADA client, attack simulator, and detection pipeline? This executes POST /api/system/stop."
        confirmLabel="Yes, Stop Simulation"
        danger
        busy={busy}
        onConfirm={handleStopConfirmed}
        onCancel={() => setConfirmStopOpen(false)}
      />
    </div>
  );
}
