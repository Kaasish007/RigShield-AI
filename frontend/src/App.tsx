import { useState, useEffect, useRef } from "react";
import "./App.css";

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

function TelemetryPanel() {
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

function PlantOverview() {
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

// Draws any JSON value from the backend without assuming its shape.
function ValueView({ value }: { value: unknown }) {
  if (value === null || value === undefined || value === "") {
    return <span className="sa-muted">Not available</span>;
  }

  if (
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean"
  ) {
    return <span>{String(value)}</span>;
  }

  if (Array.isArray(value)) {
    return (
      <ul className="sa-list">
        {value.map((item, index) => (
          <li key={index}>
            <ValueView value={item} />
          </li>
        ))}
      </ul>
    );
  }

  return <pre className="sa-pre">{JSON.stringify(value, null, 2)}</pre>;
}

function findKey(data: Record<string, unknown>, pattern: RegExp) {
  return Object.keys(data).find((key) => pattern.test(key));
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
  const [investigation, setInvestigation] = useState<Record<
    string,
    unknown
  > | null>(null);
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

      let result: unknown = await response.json();

      if (typeof result !== "object" || result === null) {
        result = { result };
      }

      let record = result as Record<string, unknown>;

      // If the backend gave us an investigation id, load the stored result.
      const investigationId =
        typeof record.investigation_id === "string"
          ? record.investigation_id
          : typeof record.id === "string"
          ? record.id
          : null;

      if (investigationId) {
        try {
          const stored = await fetch(
            `http://127.0.0.1:8000/api/investigations/${encodeURIComponent(
              investigationId
            )}`
          );

          if (stored.ok) {
            const storedResult = await stored.json();

            if (storedResult && typeof storedResult === "object") {
              record = storedResult as Record<string, unknown>;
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

  const mitreKey = investigation
    ? findKey(investigation, /mitre|attack|technique|tactic/i)
    : undefined;
  const actionsKey = investigation
    ? findKey(investigation, /recommend/i)
    : undefined;

  const otherInvestigationKeys = investigation
    ? Object.keys(investigation).filter(
        (key) => key !== mitreKey && key !== actionsKey
      )
    : [];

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
        {mitreKey && investigation ? (
          <ValueView value={investigation[mitreKey]} />
        ) : (
          <p className="sa-muted">
            Not available. Alert records do not include a MITRE mapping
            {investigation
              ? ", and the investigation result did not contain one."
              : ". Run an investigation to check whether one is produced."}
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
        {actionsKey && investigation ? (
          <ValueView value={investigation[actionsKey]} />
        ) : (
          <p className="sa-muted">
            Not available. Alert records do not include recommended actions
            {investigation
              ? ", and the investigation result did not contain any."
              : ". Run an investigation to check whether any are produced."}
          </p>
        )}
      </div>

      {investigationError && (
        <p className="sa-error">{investigationError}</p>
      )}

      {investigation && (
        <div className="sa-block">
          <h4>Investigation Result</h4>

          {otherInvestigationKeys.length === 0 ? (
            <p className="sa-muted">The investigation returned no fields.</p>
          ) : (
            <dl className="sa-investigation">
              {otherInvestigationKeys.map((key) => (
                <div key={key}>
                  <dt>{key.replaceAll("_", " ")}</dt>
                  <dd>
                    <ValueView value={investigation[key]} />
                  </dd>
                </div>
              ))}
            </dl>
          )}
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

function CurrentSecurityAlerts() {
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


function PagePlaceholder({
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

  useEffect(() => {
    async function fetchAlerts() {
      try {
        const response = await fetch(
          "http://127.0.0.1:8000/api/alerts/history"
        );

        if (!response.ok) {
          throw new Error("Failed to fetch alerts");
        }

        const result = await response.json();

        setAlerts(result.alerts);

        if (result.alerts.length > 0) {
          setSelectedId(result.alerts[0].alert_id);
        }
      } catch {
        setError("Unable to load alerts for investigation.");
      } finally {
        setLoading(false);
      }
    }

    fetchAlerts();
  }, []);

  const selectedAlert = alerts.find(
    (alert) => alert.alert_id === selectedId
  );

  return (
    <section className="investigation-page">
      <div className="section-header">
        <div>
          <h2>Incident Investigation</h2>
          <p>Select a security alert to examine its evidence.</p>
        </div>
      </div>

      {loading && <p>Loading alerts...</p>}

      {error && <p className="alert-error">{error}</p>}

      {!loading && !error && alerts.length === 0 && (
        <p>No alerts available for investigation.</p>
      )}

      {!loading && !error && alerts.length > 0 && (
        <>
          <div className="investigation-selector">
            <label htmlFor="alert-select">
              Select Security Alert
            </label>

            <select
              id="alert-select"
              value={selectedId}
              onChange={(event) =>
                setSelectedId(event.target.value)
              }
            >
              {alerts.map((alert) => (
                <option
                  key={alert.alert_id}
                  value={alert.alert_id}
                >
                  {alert.event_type} | {alert.severity} |{" "}
                  {alert.source_ip ?? alert.device_id ?? "no source"}
                </option>
              ))}
            </select>
          </div>

          {selectedAlert && (
            <div className="investigation-details">
              <h3>Alert Evidence</h3>

              <div className="investigation-grid">
                <div className="evidence-card">
                  <p>Event Type</p>
                  <h4>{selectedAlert.event_type}</h4>
                </div>

                <div className="evidence-card">
                  <p>Severity</p>
                  <h4>{selectedAlert.severity}</h4>
                </div>

                <div className="evidence-card">
                  <p>Source IP</p>
                  <h4>{selectedAlert.source_ip ?? "Not available"}</h4>
                </div>

                <div className="evidence-card">
                  <p>Confidence</p>
                  <h4>{formatConfidence(selectedAlert.confidence)}</h4>
                </div>

                <div className="evidence-card">
                  <p>Alert Status</p>
                  <h4>{selectedAlert.status}</h4>
                </div>

                <div className="evidence-card">
                  <p>Event ID</p>
                  <h4>{selectedAlert.event_id}</h4>
                </div>
              </div>

              <div className="evidence-description">
                <h3>Detection Description</h3>
                <p>{selectedAlert.description}</p>
              </div>

              <div className="evidence-description">
                <h3>Event Timestamp</h3>
                <p>{selectedAlert.timestamp}</p>
              </div>

              <div className="telemetry-notice">
                <span className="notice-dot"></span>
                Investigation workflow integration pending.
                This view displays alert evidence only.
              </div>
            </div>
          )}
        </>
      )}
    </section>
  );
}


// Dashboard cards that show real alert counts from the backend.
function AlertMetricCards() {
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
    <div className="app-container">
      {/* Sidebar */}
      <aside className="sidebar">
        <div className="logo">
          <h2>
            RigShield <span>AI</span>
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
          <>
            <div className="metrics-grid">
              <MetricCard
                title="System Status"
                value="ONLINE"
                description="Simulation service"
                color="#4ade80"
              />

              <AlertMetricCards />

              <MetricCard
                title="Plant Health"
                value="Monitoring"
                description="Simulated plant telemetry"
                color="#38bdf8"
              />
            </div>

            <CurrentSecurityAlerts />
            <TelemetryPanel />
            <PlantOverview />
          </>
        )}

        {/* Plant Monitoring Page */}
        {activePage === "Plant Monitoring" && (
          <>
            <TelemetryPanel />
            <PlantOverview />
          </>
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
          <PagePlaceholder
            title="Security Reports"
            description="View investigation summaries and cybersecurity reports."
          />
        )}

        {/* System Control Page */}
        {activePage === "System Control" && (
          <PagePlaceholder
            title="System Control"
            description="Monitor and manage RigShield simulation services."
          />
        )}

        {/* Settings Page */}
        {activePage === "Settings" && (
          <PagePlaceholder
            title="Platform Settings"
            description="Configure dashboard preferences and monitoring options."
          />
        )}
      </main>
    </div>
  );
}

export default App;