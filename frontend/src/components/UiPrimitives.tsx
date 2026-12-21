import type { ReactNode } from "react";

export type PillTone = "ok" | "warn" | "err" | "info" | "neutral";

export function StatusPill({
  label,
  tone,
}: {
  label: string;
  tone: PillTone;
}) {
  return (
    <span className={`rs-pill rs-pill-${tone}`}>
      <span className="rs-pill-dot" />
      {label}
    </span>
  );
}

export function PanelCard({
  title,
  subtitle,
  right,
  children,
  className = "",
}: {
  title: string;
  subtitle?: string;
  right?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`rs-panel ${className}`}>
      <div className="rs-panel-head">
        <div>
          <h3>{title}</h3>
          {subtitle && <p>{subtitle}</p>}
        </div>
        {right && <div className="rs-panel-right">{right}</div>}
      </div>
      {children}
    </section>
  );
}

export function KpiTile({
  label,
  value,
  sublabel,
  tone = "info",
}: {
  label: string;
  value: string;
  sublabel: string;
  tone?: PillTone;
}) {
  return (
    <div className={`rs-kpi rs-kpi-${tone}`}>
      <p className="rs-kpi-label">{label}</p>
      <div className="rs-kpi-value">{value}</div>
      <p className="rs-kpi-sub">{sublabel}</p>
    </div>
  );
}

export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel,
  danger = false,
  busy = false,
  onConfirm,
  onCancel,
}: {
  open: boolean;
  title: string;
  description: string;
  confirmLabel: string;
  danger?: boolean;
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  if (!open) return null;

  return (
    <div className="rs-modal-backdrop" role="dialog" aria-modal="true">
      <div className="rs-modal">
        <h3>{title}</h3>
        <p>{description}</p>
        <div className="rs-modal-actions">
          <button
            className="rs-btn"
            onClick={onCancel}
            disabled={busy}
          >
            Cancel
          </button>
          <button
            className={`rs-btn ${danger ? "rs-btn-danger" : "rs-btn-primary"}`}
            onClick={onConfirm}
            disabled={busy}
          >
            {busy ? "Working..." : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
