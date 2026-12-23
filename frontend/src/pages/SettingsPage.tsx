import { useCallback, useEffect, useState } from "react";
import {
  api,
  API_BASE_URL,
  type SystemStatusResponse,
} from "../lib/api";
import {
  DEFAULT_PREFERENCES,
  type FrontendPreferences,
} from "../lib/preferences";
import { PanelCard, StatusPill } from "../components/UiPrimitives";

type SettingsTab =
  | "General"
  | "Detection Configuration"
  | "Alert Management"
  | "AI & Investigation"
  | "OT/ICS Configuration"
  | "Response Policies"
  | "Data & Logs"
  | "System Health";

const TABS: SettingsTab[] = [
  "General",
  "Detection Configuration",
  "Alert Management",
  "AI & Investigation",
  "OT/ICS Configuration",
  "Response Policies",
  "Data & Logs",
  "System Health",
];

type HealthProbe = {
  backendOk: boolean | null;
  systemStatus: SystemStatusResponse | null;
  alertsCount: number | null;
  casesCount: number | null;
  telemetryOk: boolean | null;
};

export function SettingsPage({
  preferences,
  onUpdatePreferences,
}: {
  preferences: FrontendPreferences;
  onUpdatePreferences: (next: FrontendPreferences) => void;
}) {
  const [activeTab, setActiveTab] = useState<SettingsTab>("General");
  const [draft, setDraft] = useState<FrontendPreferences>(preferences);
  const [savedNotice, setSavedNotice] = useState("");
  const [probe, setProbe] = useState<HealthProbe>({
    backendOk: null,
    systemStatus: null,
    alertsCount: null,
    casesCount: null,
    telemetryOk: null,
  });

  useEffect(() => {
    setDraft(preferences);
  }, [preferences]);

  const runHealthProbe = useCallback(async () => {
    const [h, s, a, c, t] = await Promise.allSettled([
      api.health(),
      api.getSystemStatus(),
      api.getAlertHistory(),
      api.getCases("ALL"),
      api.getLatestTelemetry(),
    ]);

    setProbe({
      backendOk: h.status === "fulfilled",
      systemStatus: s.status === "fulfilled" ? s.value : null,
      alertsCount: a.status === "fulfilled" ? a.value.total_alerts : null,
      casesCount: c.status === "fulfilled" ? c.value.total_cases : null,
      telemetryOk: t.status === "fulfilled",
    });
  }, []);

  useEffect(() => {
    runHealthProbe();
  }, [runHealthProbe]);

  function handleSavePrefs() {
    onUpdatePreferences({
      ...draft,
      systemName: draft.systemName.trim() || DEFAULT_PREFERENCES.systemName,
    });
    setSavedNotice("Saved to browser localStorage (frontend preference only).");
    window.setTimeout(() => setSavedNotice(""), 3500);
  }

  function handleResetPrefs() {
    setDraft(DEFAULT_PREFERENCES);
    onUpdatePreferences(DEFAULT_PREFERENCES);
    setSavedNotice("Reset frontend preferences to defaults.");
    window.setTimeout(() => setSavedNotice(""), 3500);
  }

  const detectionRunning = probe.systemStatus?.detection?.status === "running";
  const plcRunning = probe.systemStatus?.simulation?.plc_server === "running";

  return (
    <div className="rs-page">
      <div className="rs-topbar">
        <div>
          <p className="rs-subtitle">
            Platform preferences and live read-only status of backend-managed configuration
          </p>
          <span className="rs-tiny">
            Backend configuration endpoints do not exist — only General UI preferences are saved locally in this browser.
          </span>
        </div>
        <button className="rs-btn" onClick={runHealthProbe}>
          Re-check System Health
        </button>
      </div>

      <div className="rs-settings-layout">
        {/* Secondary Settings Sidebar */}
        <aside className="rs-settings-nav">
          {TABS.map((tab) => (
            <button
              key={tab}
              className={`rs-settings-tab ${activeTab === tab ? "active" : ""}`}
              onClick={() => setActiveTab(tab)}
            >
              {tab}
            </button>
          ))}
        </aside>

        {/* Main Settings Body + Quick Status */}
        <div className="rs-settings-main">
          {activeTab === "General" && (
            <PanelCard
              title="General Settings"
              subtitle="Frontend preferences stored in browser localStorage (does not alter backend files)"
              right={<StatusPill label="FRONTEND PREFERENCES" tone="info" />}
            >
              <div className="rs-form-grid">
                <label className="rs-field">
                  <span>System Display Name</span>
                  <input
                    type="text"
                    value={draft.systemName}
                    onChange={(e) => setDraft({ ...draft, systemName: e.target.value })}
                    maxLength={60}
                  />
                </label>

                <label className="rs-field">
                  <span>System Mode (Read-only)</span>
                  <input type="text" value="Simulated OT/ICS Lab" disabled />
                </label>

                <label className="rs-field">
                  <span>Display Timezone</span>
                  <select
                    value={draft.timezone}
                    onChange={(e) => setDraft({ ...draft, timezone: e.target.value })}
                  >
                    <option value="local">Browser Local Time</option>
                    <option value="UTC">UTC</option>
                    <option value="Asia/Kolkata">Asia/Kolkata (IST)</option>
                    <option value="America/New_York">America/New_York (ET)</option>
                    <option value="Europe/London">Europe/London (UK)</option>
                  </select>
                </label>

                <label className="rs-field">
                  <span>Theme Preference</span>
                  <select
                    value={draft.theme}
                    onChange={(e) =>
                      setDraft({ ...draft, theme: e.target.value === "light" ? "light" : "dark" })
                    }
                  >
                    <option value="dark">Dark Navy (Default)</option>
                    <option value="light">Light Mode</option>
                  </select>
                </label>

                <label className="rs-field">
                  <span>Dashboard Refresh Interval</span>
                  <select
                    value={String(draft.refreshIntervalMs)}
                    onChange={(e) =>
                      setDraft({ ...draft, refreshIntervalMs: Number(e.target.value) })
                    }
                  >
                    <option value="3000">Every 3 seconds</option>
                    <option value="5000">Every 5 seconds (Default)</option>
                    <option value="10000">Every 10 seconds</option>
                    <option value="15000">Every 15 seconds</option>
                    <option value="30000">Every 30 seconds</option>
                  </select>
                </label>
              </div>

              <div className="rs-action-row" style={{ marginTop: 18 }}>
                <button className="rs-btn rs-btn-primary" onClick={handleSavePrefs}>
                  Save Frontend Preferences
                </button>
                <button className="rs-btn" onClick={handleResetPrefs}>
                  Reset Defaults
                </button>
                {savedNotice && <StatusPill label={savedNotice} tone="ok" />}
              </div>
            </PanelCard>
          )}

          {activeTab === "Detection Configuration" && (
            <PanelCard
              title="Detection Configuration"
              subtitle="Read-only view of backend detection pipeline (managed in Python source files)"
              right={<StatusPill label="READ-ONLY" tone="neutral" />}
            >
              <div className="rs-kv-list">
                <div><span>Pipeline Runner</span><code>detection.pipeline_runner</code></div>
                <div><span>Poll Interval</span><span>5 seconds (<code>POLL_INTERVAL = 5</code>)</span></div>
                <div><span>Security Model</span><code>detection/models/intrusion_model.pkl</code> (Random Forest)</div>
                <div><span>Telemetry Model</span><code>detection/models/process_autoencoder.pkl</code> (Autoencoder)</div>
                <div><span>Telemetry Threshold</span><span><code>1.000544</code> (95th percentile normal validation error)</span></div>
                <div><span>Runtime Config API</span><span className="rs-muted">Not implemented in backend</span></div>
              </div>
            </PanelCard>
          )}

          {activeTab === "Alert Management" && (
            <PanelCard
              title="Alert Management"
              subtitle="Read-only view of alert manager storage and severity mapping"
              right={<StatusPill label="READ-ONLY" tone="neutral" />}
            >
              <div className="rs-kv-list">
                <div><span>Alert Store</span><code>data/simulated_logs/alerts.jsonl</code></div>
                <div><span>Current Alert Count</span><span>{probe.alertsCount ?? "Unavailable"}</span></div>
                <div><span>HIGH Events</span><span><code>unauthorized_device_connection</code>, <code>suspicious_modbus_write</code></span></div>
                <div><span>MEDIUM Events</span><span><code>unusual_communication_frequency</code>, <code>process_anomaly</code></span></div>
                <div><span>Alert Acknowledge API</span><span className="rs-muted">Not implemented in backend</span></div>
              </div>
            </PanelCard>
          )}

          {activeTab === "AI & Investigation" && (
            <PanelCard
              title="AI & Investigation Configuration"
              subtitle="Environment-configured backend modules (read-only from frontend)"
              right={<StatusPill label="READ-ONLY" tone="neutral" />}
            >
              <div className="rs-kv-list">
                <div><span>Orchestrator</span><code>intelligence.orchestration.graph.build_graph()</code></div>
                <div><span>RAG Vector Store</span><code>knowledge_base/chroma_db</code> (MITRE: 104, NIST: 982)</div>
                <div><span>Embedding Model</span><code>all-MiniLM-L6-v2</code> (CPU, cached on E:)</div>
                <div><span>Ollama Endpoint Env</span><code>OLLAMA_URL</code> (default <code>http://localhost:11434/api/chat</code>)</div>
                <div><span>Ollama Model Env</span><code>OLLAMA_MODEL</code> (default <code>qwen2.5:1.5b</code>)</div>
                <div><span>Case Manager Storage</span><code>incident_cases/active</code> &amp; <code>closed</code></div>
                <div><span>Persisted Cases</span><span>{probe.casesCount ?? "Unavailable"}</span></div>
              </div>
            </PanelCard>
          )}

          {activeTab === "OT/ICS Configuration" && (
            <PanelCard
              title="OT/ICS Configuration"
              subtitle="Simulated Modbus TCP lab settings (no physical industrial hardware)"
              right={<StatusPill label="SIMULATED" tone="info" />}
            >
              <div className="rs-kv-list">
                <div><span>Protocol</span><span>Modbus TCP (PyModbus async server)</span></div>
                <div><span>Bind Address</span><code>127.0.0.1:5020</code></div>
                <div><span>Simulated Device ID</span><code>PLC_01</code></div>
                <div><span>Normal Ranges</span><span>Temp 70–80 °C · Pressure 100–120 PSI · Voltage 410–420 V</span></div>
                <div><span>Attack Sim Ranges</span><span>Temp 110–150 °C · Pressure 150–180 PSI · Voltage 440–460 V</span></div>
              </div>
            </PanelCard>
          )}

          {activeTab === "Response Policies" && (
            <PanelCard
              title="Response Policies"
              subtitle="Safety guardrails enforced by Risk Engine, Response Rule Engine, and LangGraph"
              right={<StatusPill label="SAFETY LOCKED" tone="ok" />}
            >
              <div className="rs-kv-list">
                <div><span>Human Review Required</span><StatusPill label="ALWAYS TRUE" tone="ok" /></div>
                <div><span>Autonomous PLC Action</span><StatusPill label="DISABLED (FALSE)" tone="err" /></div>
                <div><span>Action Catalogue</span><code>intelligence/agents/response_action_catalogue.py</code></div>
                <div><span>Policy Edit API</span><span className="rs-muted">Not implemented (intentionally code-controlled)</span></div>
              </div>
            </PanelCard>
          )}

          {activeTab === "Data & Logs" && (
            <PanelCard
              title="Data & Logs"
              subtitle="Active local file paths used by the simulator, detectors, and case manager"
              right={<StatusPill label="LOCAL FILES" tone="neutral" />}
            >
              <div className="rs-kv-list">
                <div><span>Process Telemetry</span><code>data/simulated_logs/process_telemetry.jsonl</code></div>
                <div><span>Security Events</span><code>data/simulated_logs/security_events.jsonl</code></div>
                <div><span>Unified Alerts</span><code>data/simulated_logs/alerts.jsonl</code></div>
                <div><span>Detection Results</span><code>data/simulated_logs/detection_results.jsonl</code></div>
                <div><span>Telemetry Detections</span><code>data/simulated_logs/telemetry_detection_results.jsonl</code></div>
                <div><span>Persisted Cases</span><code>incident_cases/active/*.json</code></div>
              </div>
            </PanelCard>
          )}

          {activeTab === "System Health" && (
            <PanelCard
              title="System Health"
              subtitle="Live reachability probe against FastAPI backend"
              right={<StatusPill label={probe.backendOk ? "API REACHABLE" : "API ERROR"} tone={probe.backendOk ? "ok" : "err"} />}
            >
              <div className="rs-kv-list">
                <div><span>Backend Base URL</span><code>{API_BASE_URL}</code></div>
                <div><span>GET /</span><StatusPill label={probe.backendOk ? "200 OK" : "Unreachable"} tone={probe.backendOk ? "ok" : "err"} /></div>
                <div><span>GET /api/system/status</span><StatusPill label={probe.systemStatus ? "200 OK" : "Unavailable"} tone={probe.systemStatus ? "ok" : "err"} /></div>
                <div><span>GET /api/telemetry/latest</span><StatusPill label={probe.telemetryOk ? "200 OK" : "Unavailable"} tone={probe.telemetryOk ? "ok" : "err"} /></div>
                <div><span>GET /api/alerts/history</span><StatusPill label={probe.alertsCount !== null ? `${probe.alertsCount} alerts` : "Unavailable"} tone={probe.alertsCount !== null ? "ok" : "err"} /></div>
                <div><span>GET /api/cases</span><StatusPill label={probe.casesCount !== null ? `${probe.casesCount} cases` : "Unavailable"} tone={probe.casesCount !== null ? "ok" : "err"} /></div>
              </div>
            </PanelCard>
          )}

          {/* Quick Status Card (visible across all Settings tabs) */}
          <PanelCard
            title="Quick Status"
            subtitle="Honest component availability derived from existing APIs"
          >
            <div className="rs-health-grid">
              <div className="rs-health-row">
                <span>FastAPI Backend</span>
                <StatusPill label={probe.backendOk ? "Online" : probe.backendOk === false ? "Offline" : "Checking"} tone={probe.backendOk ? "ok" : probe.backendOk === false ? "err" : "neutral"} />
              </div>
              <div className="rs-health-row">
                <span>Detection Engine</span>
                <StatusPill label={detectionRunning ? "Running" : "Stopped"} tone={detectionRunning ? "ok" : "warn"} />
              </div>
              <div className="rs-health-row">
                <span>PLC / Modbus Simulation</span>
                <StatusPill label={plcRunning ? "Running" : "Stopped"} tone={plcRunning ? "ok" : "warn"} />
              </div>
              <div className="rs-health-row">
                <span>RAG Pipeline (ChromaDB)</span>
                <StatusPill label="Integrated (no health API)" tone="info" />
              </div>
              <div className="rs-health-row">
                <span>Risk Engine</span>
                <StatusPill label="Integrated (no health API)" tone="info" />
              </div>
              <div className="rs-health-row">
                <span>Ollama LLM</span>
                <StatusPill label="No dedicated status API" tone="warn" />
              </div>
            </div>
            <p className="rs-note">
              Run an investigation on the Investigations page to see live RAG, Risk Engine, and Ollama LLM execution status.
            </p>
          </PanelCard>
        </div>
      </div>
    </div>
  );
}
