export type TrendPoint = {
  label: string;
  value: number;
};

export function LineTrendChart({
  title,
  unit,
  color,
  points,
  normalBand,
  attackThreshold,
  height = 170,
}: {
  title: string;
  unit: string;
  color: string;
  points: TrendPoint[];
  normalBand?: [number, number];
  attackThreshold?: number;
  height?: number;
}) {
  const width = 460;
  const padLeft = 48;
  const padRight = 14;
  const padTop = 16;
  const padBottom = 28;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  if (points.length === 0) {
    return (
      <div className="rs-chart-card">
        <div className="rs-chart-head">
          <h4>{title}</h4>
          <span className="rs-muted">No samples yet</span>
        </div>
        <div className="rs-chart-empty">
          Waiting for telemetry samples from <code>/api/telemetry/latest</code>
        </div>
      </div>
    );
  }

  const values = points.map((p) => p.value);
  const rawMin = Math.min(
    ...values,
    normalBand ? normalBand[0] : values[0]
  );
  const rawMax = Math.max(
    ...values,
    normalBand ? normalBand[1] : values[0],
    attackThreshold ?? values[0]
  );
  const padding = Math.max((rawMax - rawMin) * 0.12, 2);
  const minVal = rawMin - padding;
  const maxVal = rawMax + padding;
  const range = Math.max(maxVal - minVal, 1);

  const xFor = (i: number) =>
    points.length === 1
      ? padLeft + plotW / 2
      : padLeft + (i / (points.length - 1)) * plotW;

  const yFor = (v: number) => padTop + (1 - (v - minVal) / range) * plotH;

  const linePath = points
    .map((p, i) => `${i === 0 ? "M" : "L"}${xFor(i).toFixed(1)},${yFor(p.value).toFixed(1)}`)
    .join(" ");

  const areaPath =
    points.length > 1
      ? `${linePath} L${xFor(points.length - 1).toFixed(1)},${(padTop + plotH).toFixed(1)} L${xFor(0).toFixed(1)},${(padTop + plotH).toFixed(1)} Z`
      : "";

  const latest = points[points.length - 1];
  const gradientId = `rs-grad-${title.replace(/[^a-zA-Z0-9]/g, "")}`;
  const yTicks = [maxVal, (maxVal + minVal) / 2, minVal];

  return (
    <div className="rs-chart-card">
      <div className="rs-chart-head">
        <h4>{title}</h4>
        <span className="rs-chart-latest" style={{ color }}>
          {latest.value.toFixed(2)} {unit}
        </span>
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="rs-chart-svg"
        role="img"
        aria-label={`${title} trend chart`}
      >
        <defs>
          <linearGradient id={gradientId} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={color} stopOpacity="0.32" />
            <stop offset="100%" stopColor={color} stopOpacity="0.02" />
          </linearGradient>
        </defs>

        {normalBand && (
          <rect
            x={padLeft}
            y={yFor(normalBand[1])}
            width={plotW}
            height={Math.max(yFor(normalBand[0]) - yFor(normalBand[1]), 1)}
            fill="#4ade80"
            opacity="0.08"
          />
        )}

        {attackThreshold !== undefined && (
          <line
            x1={padLeft}
            y1={yFor(attackThreshold)}
            x2={padLeft + plotW}
            y2={yFor(attackThreshold)}
            stroke="#f87171"
            strokeDasharray="4 4"
            strokeWidth="1"
            opacity="0.7"
          />
        )}

        {yTicks.map((tick, idx) => (
          <g key={idx}>
            <line
              x1={padLeft}
              y1={yFor(tick)}
              x2={padLeft + plotW}
              y2={yFor(tick)}
              stroke="#273244"
              strokeWidth="1"
            />
            <text
              x={padLeft - 6}
              y={yFor(tick) + 4}
              textAnchor="end"
              fill="#64748b"
              fontSize="10"
            >
              {tick.toFixed(0)}
            </text>
          </g>
        ))}

        {areaPath && <path d={areaPath} fill={`url(#${gradientId})`} />}
        <path d={linePath} fill="none" stroke={color} strokeWidth="2.2" />

        {points.map((p, i) => (
          <circle
            key={`${p.label}-${i}`}
            cx={xFor(i)}
            cy={yFor(p.value)}
            r={i === points.length - 1 ? 4 : 2.2}
            fill={i === points.length - 1 ? "#ffffff" : color}
            stroke={color}
            strokeWidth={i === points.length - 1 ? 2 : 0}
          />
        ))}

        <text
          x={padLeft}
          y={height - 6}
          textAnchor="start"
          fill="#64748b"
          fontSize="10"
        >
          {points[0].label}
        </text>
        {points.length > 1 && (
          <text
            x={padLeft + plotW}
            y={height - 6}
            textAnchor="end"
            fill="#64748b"
            fontSize="10"
          >
            {latest.label}
          </text>
        )}
      </svg>

      <div className="rs-chart-foot">
        <span>{points.length} sample(s) in current session</span>
        {attackThreshold !== undefined && (
          <span className="rs-legend-danger">Attack band ≥ {attackThreshold} {unit}</span>
        )}
      </div>
    </div>
  );
}

export function SeverityDonutChart({
  counts,
}: {
  counts: { critical: number; high: number; medium: number; low: number };
}) {
  const total = counts.critical + counts.high + counts.medium + counts.low;
  const segments = [
    { label: "Critical", value: counts.critical, color: "#ef4444" },
    { label: "High", value: counts.high, color: "#f87171" },
    { label: "Medium", value: counts.medium, color: "#fbbf24" },
    { label: "Low", value: counts.low, color: "#4ade80" },
  ].filter((s) => s.value > 0);

  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  let offset = 0;

  return (
    <div className="rs-donut-wrap">
      <svg viewBox="0 0 140 140" className="rs-donut-svg" role="img" aria-label="Alert severity distribution">
        <circle
          cx="70"
          cy="70"
          r={radius}
          fill="none"
          stroke="#1e293b"
          strokeWidth="18"
        />
        {total > 0 &&
          segments.map((seg) => {
            const len = (seg.value / total) * circumference;
            const currentOffset = offset;
            offset += len;
            return (
              <circle
                key={seg.label}
                cx="70"
                cy="70"
                r={radius}
                fill="none"
                stroke={seg.color}
                strokeWidth="18"
                strokeDasharray={`${len} ${circumference - len}`}
                strokeDashoffset={-currentOffset}
                transform="rotate(-90 70 70)"
              />
            );
          })}
        <text x="70" y="67" textAnchor="middle" className="rs-donut-total">
          {total}
        </text>
        <text x="70" y="84" textAnchor="middle" className="rs-donut-sub">
          ALERTS
        </text>
      </svg>

      <div className="rs-donut-legend">
        {[
          { label: "High", value: counts.high + counts.critical, color: "#f87171" },
          { label: "Medium", value: counts.medium, color: "#fbbf24" },
          { label: "Low", value: counts.low, color: "#4ade80" },
        ].map((item) => {
          const pct = total > 0 ? Math.round((item.value / total) * 100) : 0;
          return (
            <div className="rs-legend-row" key={item.label}>
              <span className="rs-legend-dot" style={{ background: item.color }} />
              <span className="rs-legend-label">{item.label}</span>
              <strong className="rs-legend-val">{item.value}</strong>
              <span className="rs-legend-pct">{pct}%</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
