import React from "react";
import type { Severity } from "../types";

interface SeverityChartProps {
  distribution: Record<Severity, number>;
}

const SEVERITY_META: Array<{ key: Severity; color: string }> = [
  { key: "Critical", color: "#ef4444" },
  { key: "High", color: "#f97316" },
  { key: "Medium", color: "#eab308" },
  { key: "Low", color: "#3b82f6" },
  { key: "Informational", color: "#64748b" },
];

export const SeverityChart: React.FC<SeverityChartProps> = ({ distribution }) => {
  const total = SEVERITY_META.reduce((acc, item) => acc + (distribution[item.key] || 0), 0);
  const radius = 56;
  const circumference = 2 * Math.PI * radius;

  let cumulativeOffset = 0;

  return (
    <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 24 }}>
      <div style={{ position: "relative", width: 148, height: 148, flexShrink: 0 }}>
        <svg viewBox="0 0 148 148" width="148" height="148">
          <circle
            cx="74"
            cy="74"
            r={radius}
            fill="transparent"
            stroke="rgba(148,163,184,0.12)"
            strokeWidth="16"
          />
          {total > 0 &&
            SEVERITY_META.map((item) => {
              const count = distribution[item.key] || 0;
              if (count === 0) return null;
              const segLen = (count / total) * circumference;
              const dashArray = `${segLen} ${circumference - segLen}`;
              const dashOffset = -cumulativeOffset;
              cumulativeOffset += segLen;

              return (
                <circle
                  key={item.key}
                  cx="74"
                  cy="74"
                  r={radius}
                  fill="transparent"
                  stroke={item.color}
                  strokeWidth="16"
                  strokeDasharray={dashArray}
                  strokeDashoffset={dashOffset}
                  transform="rotate(-90 74 74)"
                  strokeLinecap="butt"
                />
              );
            })}
        </svg>
        <div
          style={{
            position: "absolute",
            inset: 0,
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            justifyContent: "center",
          }}
        >
          <span style={{ fontSize: "1.45rem", fontWeight: 700 }}>{total}</span>
          <span style={{ fontSize: "0.7rem", color: "var(--text-muted)" }}>FINDINGS</span>
        </div>
      </div>

      <div style={{ flex: 1, minWidth: 200, display: "flex", flexDirection: "column", gap: 10 }}>
        {SEVERITY_META.map((item) => {
          const count = distribution[item.key] || 0;
          const pct = total > 0 ? Math.round((count / total) * 100) : 0;
          return (
            <div key={item.key}>
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  fontSize: "0.8rem",
                  marginBottom: 4,
                }}
              >
                <span style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <span
                    style={{
                      width: 9,
                      height: 9,
                      borderRadius: 3,
                      background: item.color,
                      display: "inline-block",
                    }}
                  />
                  {item.key}
                </span>
                <span className="mono" style={{ color: "var(--text-secondary)" }}>
                  {count} ({pct}%)
                </span>
              </div>
              <div
                style={{
                  height: 6,
                  borderRadius: 999,
                  background: "rgba(148,163,184,0.1)",
                  overflow: "hidden",
                }}
              >
                <div
                  style={{
                    width: `${pct}%`,
                    height: "100%",
                    background: item.color,
                    transition: "width 0.3s ease",
                  }}
                />
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
