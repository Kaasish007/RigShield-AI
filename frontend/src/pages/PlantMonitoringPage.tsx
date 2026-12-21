import { useCallback, useEffect, useState } from "react";
import {
  api,
  formatDateTime,
  formatShortTime,
  SIMULATOR_RANGES,
  type AlertItem,
  type SystemStatusResponse,
  type TelemetryReading,
} from "../lib/api";
import type { FrontendPreferences } from "../lib/preferences";
import { LineTrendChart, type TrendPoint } from "../components/Charts";
import { KpiTile, PanelCard, StatusPill } from "../components/UiPrimitives";

const MAX_POINTS = 30;

function bandStatus(
  value: number,
  normalMax: number,
  attackMin: number
): { label: string; tone: "ok" | "warn" | "err" } {
  if (value >= attackMin) return { label: "Attack Band", tone: "err" };
  if (value > normalMax) return { label: "Elevated", tone: "warn" };
  return { label: "Normal", tone: "ok" };
}

export function PlantMonitoringPage({
  preferences,
}: {
  preferences: FrontendPreferences;
}) {
  const [telemetry, setTelemetry] = useState<TelemetryReading | null>(null);
  const [telemetryError, setTelemetryError] = useState("");
  const [systemStatus, setSystemStatus] = useState<SystemStatusResponse | null>(null);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [alertsError, setAlertsError] = useState("");

  const [tempHistory, setTempHistory] = useState<TrendPoint[]>([]);
  const [pressHistory, setPressHistory] = useState<TrendPoint[]>([]);
  const [voltHistory, setVoltHistory] = useState<TrendPoint[]>([]);

  const loadPlantData = useCallback(async () => {
    const [telRes, statusRes, alertsRes] = await Promise.allSettled([
      api.getLatestTelemetry(),
      api.getSystemStatus(),
      api.getAlertHistory(),
    ]);

    if (telRes.status === "fulfilled") {
      const r = telRes.value;
      setTelemetry(r);
      setTelemetryError("");
      const label = formatShortTime(r.timestamp, preferences.timezone);

      const push = (prev: TrendPoint[], val: number) => {
        if (prev.length > 0 && prev[prev.length - 1].label === label && prev[prev.length - 1].value === val) {
          return prev;
        }
        return [...prev.slice(-(MAX_POINTS - 1)), { label, value: val }];
      };

      setTempHistory((p) => push(p, r.temperature));
      setPressHistory((p) => push(p, r.pressure));
      setVoltHistory((p) => push(p, r.voltage));
    } else {
      setTelemetryError(
        telRes.reason instanceof Error ? telRes.reason.message : "Telemetry unavailable"
      );
    }

    if (statusRes.status === "fulfilled") {
      setSystemStatus(statusRes.value);
    }

    if (alertsRes.status === "fulfilled") {
      setAlerts(alertsRes.value.alerts ?? []);
      setAlertsError("");
    } else {
      setAlertsError("Unable to load plant/telemetry alerts.");
    }
  }, [preferences.timezone]);

  useEffect(() => {
    loadPlantData();
    const timer = window.setInterval(loadPlantData, preferences.refreshIntervalMs);
    return () => window.clearInterval(timer);
  }, [loadPlantData, preferences.refreshIntervalMs]);

  const plcRunning = systemStatus?.simulation?.plc_server === "running";
  const publisherRunning = systemStatus?.simulation?.sensor_publisher === "running";
  const detectionRunning = systemStatus?.detection?.status === "running";
  const openAlerts = alerts.filter((a) => a.status.toUpperCase() === "OPEN").length;
  const plantAlerts = [...alerts]
    .filter((a) => a.detection_source === "TELEMETRY" || a.device_id === "PLC_01")
    .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
    .slice(0, 10);

  const tempState = telemetry
    ? bandStatus(telemetry.temperature, SIMULATOR_RANGES.temperature.normalMax, SIMULATOR_RANGES.temperature.attackMin)
    : null;
  const pressState = telemetry
    ? bandStatus(telemetry.pressure, SIMULATOR_RANGES.pressure.normalMax, SIMULATOR_RANGES.pressure.attackMin)
    : null;
  const voltState = telemetry
    ? bandStatus(telemetry.voltage, SIMULATOR_RANGES.voltage.normalMax, SIMULATOR_RANGES.voltage.attackMin)
    : null;

  const isAttackMode = telemetry?.mode?.toUpperCase() === "ATTACK";

  const equipmentRows = [
    {
      name: "Feed Tank",
      id: "TANK-01",
      role: "Raw input buffer (simulated schematic)",
      status: plcRunning ? "Active (Sim)" : "Standby (Sim)",
      tone: plcRunning ? ("ok" as const) : ("neutral" as const),
      metric: "No dedicated sensor endpoint",
    },
    {
      name: "Pump",
      id: "PUMP-01",
      role: "Feed transfer pump (simulated schematic)",
      status: plcRunning ? "Active (Sim)" : "Standby (Sim)",
      tone: plcRunning ? ("ok" as const) : ("neutral" as const),
      metric: "No dedicated sensor endpoint",
    },
    {
      name: "Reactor",
      id: "REACTOR-01",
      role: "Primary thermal stage linked to PLC_01 temp",
      status: tempState ? tempState.label : "Standby (Sim)",
      tone: tempState ? tempState.tone : ("neutral" as const),
      metric: telemetry ? `${telemetry.temperature.toFixed(2)} °C` : "—",
    },
    {
      name: "Heat Exchanger",
      id: "HX-01",
      role: "Thermal regulation linked to PLC_01 pressure",
      status: pressState ? pressState.label : "Standby (Sim)",
      tone: pressState ? pressState.tone : ("neutral" as const),
      metric: telemetry ? `${telemetry.pressure.toFixed(2)} PSI` : "—",
    },
    {
      name: "Storage Tank",
      id: "TANK-02",
      role: "Output vessel & electrical feed (PLC_01 voltage)",
      status: voltState ? voltState.label : "Standby (Sim)",
      tone: voltState ? voltState.tone : ("neutral" as const),
      metric: telemetry ? `${telemetry.voltage.toFixed(2)} V` : "—",
    },
    {
      name: "Simulated PLC",
      id: telemetry?.device_id ?? "PLC_01",
      role: "Modbus TCP server (127.0.0.1:5020)",
      status: plcRunning ? "Running" : "Stopped",
      tone: plcRunning ? ("ok" as const) : ("warn" as const),
      metric: telemetry ? `Last packet ${formatShortTime(telemetry.timestamp, preferences.timezone)}` : "No packet",
    },
  ];

  return (
    <div className="rs-page">
      <div className="rs-topbar">
        <div>
          <p className="rs-subtitle">
            Simulated OT/ICS Process Monitoring · Live telemetry from{" "}
            <code>/api/telemetry/latest</code>
          </p>
          <span className="rs-tiny">
            No real physical PLC is connected. Equipment diagram models the simulated{" "}
            <code>PLC_01</code> Modbus TCP lab.
          </span>
        </div>
        <div className="rs-pill-row">
          <StatusPill label="SIMULATED ENVIRONMENT" tone="info" />
          <button className="rs-btn" onClick={loadPlantData}>
            Refresh
          </button>
        </div>
      </div>

      {/* Status KPIs */}
      <div className="rs-kpi-grid rs-kpi-grid-5">
        <KpiTile
          label="Operating Mode"
          value={telemetry?.mode ? telemetry.mode.toUpperCase() : "UNKNOWN"}
          sublabel={telemetry ? `Event ${telemetry.event_id.slice(0, 8)}` : "No reading"}
          tone={isAttackMode ? "err" : telemetry ? "ok" : "neutral"}
        />
        <KpiTile
          label="PLC Sim Connection"
          value={plcRunning ? "CONNECTED" : "STOPPED"}
          sublabel="127.0.0.1:5020 (Modbus TCP sim)"
          tone={plcRunning ? "ok" : "warn"}
        />
        <KpiTile
          label="Telemetry Stream"
          value={publisherRunning ? "STREAMING" : telemetry ? "STATIC" : "OFFLINE"}
          sublabel={
            telemetry
              ? `Updated ${formatShortTime(telemetry.timestamp, preferences.timezone)}`
              : telemetryError || "Unavailable"
          }
          tone={publisherRunning ? "ok" : telemetry ? "info" : "err"}
        />
        <KpiTile
          label="Detection Engine"
          value={detectionRunning ? "ACTIVE" : "STOPPED"}
          sublabel="RF + Autoencoder pipeline"
          tone={detectionRunning ? "ok" : "warn"}
        />
        <KpiTile
          label="Active Alerts"
          value={alertsError ? "N/A" : String(openAlerts)}
          sublabel={`${plantAlerts.length} recent plant/PLC events`}
          tone={openAlerts > 0 ? "err" : "ok"}
        />
      </div>

      {/* Interactive SVG Process Flow Diagram */}
      <PanelCard
        title="Industrial Process Flow Diagram (Simulated)"
        subtitle="Feed Tank → Pump → Reactor → Heat Exchanger → Storage Tank"
        right={
          <StatusPill
            label={isAttackMode ? "Attack Mode Telemetry" : plcRunning ? "Simulation Active" : "Idle / Last Snapshot"}
            tone={isAttackMode ? "err" : plcRunning ? "ok" : "neutral"}
          />
        }
      >
        <div className="rs-diagram-wrap">
          <svg
            viewBox="0 0 980 230"
            className="rs-diagram-svg"
            role="img"
            aria-label="Simulated industrial process flow diagram"
          >
            {/* Piping */}
            <g stroke={isAttackMode ? "#f87171" : "#38bdf8"} strokeWidth="4" fill="none" opacity="0.75">
              <line x1="150" y1="105" x2="215" y2="105" />
              <line x1="345" y1="105" x2="410" y2="105" />
              <line x1="560" y1="105" x2="625" y2="105" />
              <line x1="775" y1="105" x2="830" y2="105" />
            </g>
            {/* Directional arrows */}
            {[195, 390, 605, 812].map((x) => (
              <polygon
                key={x}
                points={`${x},97 ${x + 12},105 ${x},113`}
                fill={isAttackMode ? "#f87171" : "#38bdf8"}
              />
            ))}

            {/* 1. Feed Tank */}
            <g transform="translate(20, 42)">
              <rect width="130" height="126" rx="12" fill="#17243a" stroke="#334155" strokeWidth="2" />
              <rect x="26" y="18" width="78" height="58" rx="6" fill="#0b1120" stroke="#38bdf8" strokeWidth="2" />
              <rect x="28" y="42" width="74" height="32" rx="4" fill="#38bdf8" opacity="0.35" />
              <text x="65" y="96" textAnchor="middle" fill="#e2e8f0" fontSize="13" fontWeight="bold">Feed Tank</text>
              <text x="65" y="113" textAnchor="middle" fill="#94a3b8" fontSize="10">TANK-01 (Sim)</text>
            </g>

            {/* 2. Pump */}
            <g transform="translate(215, 42)">
              <rect width="130" height="126" rx="12" fill="#17243a" stroke="#334155" strokeWidth="2" />
              <circle cx="65" cy="48" r="26" fill="#0b1120" stroke="#8b5cf6" strokeWidth="2.5" />
              <polygon points="58,34 80,48 58,62" fill="#a78bfa" />
              <text x="65" y="96" textAnchor="middle" fill="#e2e8f0" fontSize="13" fontWeight="bold">Pump</text>
              <text x="65" y="113" textAnchor="middle" fill="#94a3b8" fontSize="10">PUMP-01 (Sim)</text>
            </g>

            {/* 3. Reactor */}
            <g transform="translate(410, 42)">
              <rect
                width="150"
                height="126"
                rx="12"
                fill="#17243a"
                stroke={tempState?.tone === "err" ? "#f87171" : "#334155"}
                strokeWidth="2"
              />
              <rect x="38" y="16" width="74" height="58" rx="10" fill="#0b1120" stroke={tempState?.tone === "err" ? "#f87171" : "#4ade80"} strokeWidth="2" />
              <text x="75" y="50" textAnchor="middle" fill="#e2e8f0" fontSize="12" fontWeight="bold">
                {telemetry ? `${telemetry.temperature.toFixed(1)}°C` : "—"}
              </text>
              <text x="75" y="96" textAnchor="middle" fill="#e2e8f0" fontSize="13" fontWeight="bold">Reactor</text>
              <text x="75" y="113" textAnchor="middle" fill="#94a3b8" fontSize="10">REACTOR-01 (Sim)</text>
            </g>

            {/* 4. Heat Exchanger */}
            <g transform="translate(625, 42)">
              <rect
                width="150"
                height="126"
                rx="12"
                fill="#17243a"
                stroke={pressState?.tone === "err" ? "#f87171" : "#334155"}
                strokeWidth="2"
              />
              <rect x="26" y="22" width="98" height="48" rx="6" fill="#0b1120" stroke="#a78bfa" strokeWidth="2" />
              <path d="M36 46 L52 34 L68 58 L84 34 L100 58 L114 46" fill="none" stroke="#a78bfa" strokeWidth="2" />
              <text x="75" y="96" textAnchor="middle" fill="#e2e8f0" fontSize="13" fontWeight="bold">Heat Exchanger</text>
              <text x="75" y="113" textAnchor="middle" fill="#94a3b8" fontSize="10">
                HX-01 · {telemetry ? `${telemetry.pressure.toFixed(1)} PSI` : "—"}
              </text>
            </g>

            {/* 5. Storage Tank */}
            <g transform="translate(830, 42)">
              <rect
                width="130"
                height="126"
                rx="12"
                fill="#17243a"
                stroke={voltState?.tone === "err" ? "#f87171" : "#334155"}
                strokeWidth="2"
              />
              <rect x="26" y="18" width="78" height="58" rx="6" fill="#0b1120" stroke="#4ade80" strokeWidth="2" />
              <rect x="28" y="34" width="74" height="40" rx="4" fill="#4ade80" opacity="0.28" />
              <text x="65" y="96" textAnchor="middle" fill="#e2e8f0" fontSize="13" fontWeight="bold">Storage Tank</text>
              <text x="65" y="113" textAnchor="middle" fill="#94a3b8" fontSize="10">
                TANK-02 · {telemetry ? `${telemetry.voltage.toFixed(1)} V` : "—"}
              </text>
            </g>

            {/* Bottom PLC bus bar */}
            <line x1="485" y1="168" x2="485" y2="196" stroke="#8b5cf6" strokeWidth="2" strokeDasharray="4 4" />
            <rect x="335" y="192" width="300" height="28" rx="6" fill="#1e1b4b" stroke="#8b5cf6" />
            <text x="485" y="210" textAnchor="middle" fill="#c4b5fd" fontSize="11" fontWeight="bold">
              Simulated Modbus TCP Bus · {telemetry?.device_id ?? "PLC_01"} (127.0.0.1:5020)
            </text>
          </svg>
        </div>
      </PanelCard>

      {/* Live Telemetry Cards */}
      <div className="rs-kpi-grid rs-kpi-grid-3">
        <div className="rs-telemetry-card">
          <div className="rs-panel-head">
            <span>Temperature</span>
            {tempState && <StatusPill label={tempState.label} tone={tempState.tone} />}
          </div>
          <h2>{telemetry ? `${telemetry.temperature.toFixed(2)} °C` : "—"}</h2>
          <p className="rs-tiny">
            Normal band: {SIMULATOR_RANGES.temperature.normalMin}–{SIMULATOR_RANGES.temperature.normalMax} °C ·
            Attack band: {SIMULATOR_RANGES.temperature.attackMin}–{SIMULATOR_RANGES.temperature.attackMax} °C
          </p>
        </div>
        <div className="rs-telemetry-card">
          <div className="rs-panel-head">
            <span>Pressure</span>
            {pressState && <StatusPill label={pressState.label} tone={pressState.tone} />}
          </div>
          <h2>{telemetry ? `${telemetry.pressure.toFixed(2)} PSI` : "—"}</h2>
          <p className="rs-tiny">
            Normal band: {SIMULATOR_RANGES.pressure.normalMin}–{SIMULATOR_RANGES.pressure.normalMax} PSI ·
            Attack band: {SIMULATOR_RANGES.pressure.attackMin}–{SIMULATOR_RANGES.pressure.attackMax} PSI
          </p>
        </div>
        <div className="rs-telemetry-card">
          <div className="rs-panel-head">
            <span>Voltage</span>
            {voltState && <StatusPill label={voltState.label} tone={voltState.tone} />}
          </div>
          <h2>{telemetry ? `${telemetry.voltage.toFixed(2)} V` : "—"}</h2>
          <p className="rs-tiny">
            Normal band: {SIMULATOR_RANGES.voltage.normalMin}–{SIMULATOR_RANGES.voltage.normalMax} V ·
            Attack band: {SIMULATOR_RANGES.voltage.attackMin}–{SIMULATOR_RANGES.voltage.attackMax} V
          </p>
        </div>
      </div>

      {telemetryError && <p className="rs-error">{telemetryError}</p>}

      {/* Trend Graphs */}
      <PanelCard
        title="Telemetry Trend Graphs"
        subtitle="Live session series collected from /api/telemetry/latest"
      >
        <div className="rs-chart-grid">
          <LineTrendChart
            title="Temperature Trend"
            unit="°C"
            color="#38bdf8"
            points={tempHistory}
            normalBand={[SIMULATOR_RANGES.temperature.normalMin, SIMULATOR_RANGES.temperature.normalMax]}
            attackThreshold={SIMULATOR_RANGES.temperature.attackMin}
          />
          <LineTrendChart
            title="Pressure Trend"
            unit="PSI"
            color="#a78bfa"
            points={pressHistory}
            normalBand={[SIMULATOR_RANGES.pressure.normalMin, SIMULATOR_RANGES.pressure.normalMax]}
            attackThreshold={SIMULATOR_RANGES.pressure.attackMin}
          />
          <LineTrendChart
            title="Voltage Trend"
            unit="V"
            color="#4ade80"
            points={voltHistory}
            normalBand={[SIMULATOR_RANGES.voltage.normalMin, SIMULATOR_RANGES.voltage.normalMax]}
            attackThreshold={SIMULATOR_RANGES.voltage.attackMin}
          />
        </div>
      </PanelCard>

      {/* Equipment Status Table + Recent Plant Events */}
      <div className="rs-grid-2">
        <PanelCard
          title="Equipment Status Table (Simulated)"
          subtitle="Derived from simulator process state & PLC_01 telemetry — not physical devices"
        >
          <div className="rs-table-wrap">
            <table className="rs-table">
              <thead>
                <tr>
                  <th>Component</th>
                  <th>Tag</th>
                  <th>Status</th>
                  <th>Latest Reading</th>
                </tr>
              </thead>
              <tbody>
                {equipmentRows.map((row) => (
                  <tr key={row.id}>
                    <td>
                      <strong>{row.name}</strong>
                      <div className="rs-tiny">{row.role}</div>
                    </td>
                    <td className="rs-mono">{row.id}</td>
                    <td>
                      <StatusPill label={row.status} tone={row.tone} />
                    </td>
                    <td>{row.metric}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </PanelCard>

        <PanelCard
          title="Recent Plant Events"
          subtitle="Real TELEMETRY / PLC_01 alerts from GET /api/alerts/history"
        >
          {alertsError ? (
            <p className="rs-error">{alertsError}</p>
          ) : plantAlerts.length === 0 ? (
            <p className="rs-muted">No telemetry/PLC anomaly events recorded.</p>
          ) : (
            <div className="rs-table-wrap">
              <table className="rs-table">
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Event</th>
                    <th>Device</th>
                    <th>Error / Threshold</th>
                  </tr>
                </thead>
                <tbody>
                  {plantAlerts.map((alert) => (
                    <tr key={alert.alert_id}>
                      <td className="rs-nowrap">
                        {formatDateTime(alert.timestamp, preferences.timezone)}
                      </td>
                      <td className="rs-cap">{alert.event_type.replaceAll("_", " ")}</td>
                      <td className="rs-mono">{alert.device_id ?? "—"}</td>
                      <td className="rs-mono">
                        {alert.reconstruction_error !== null && alert.reconstruction_error !== undefined
                          ? `${alert.reconstruction_error.toFixed(2)} / ${alert.threshold?.toFixed(2) ?? "—"}`
                          : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </PanelCard>
      </div>
    </div>
  );
}
