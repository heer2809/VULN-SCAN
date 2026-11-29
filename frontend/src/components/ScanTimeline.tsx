import React from "react";
import { Activity, CheckCircle2, Clock, AlertTriangle } from "lucide-react";
import type { Scan } from "../types";

interface ScanTimelineProps {
  scan: Scan | null;
  onGenerateReport: (scanId: string) => void;
  onViewFindings: (scanId: string) => void;
  generatingReport: boolean;
}

export const ScanTimeline: React.FC<ScanTimelineProps> = ({
  scan,
  onGenerateReport,
  onViewFindings,
  generatingReport,
}) => {
  if (!scan) {
    return (
      <div style={{ color: "var(--text-muted)", fontSize: "0.88rem", padding: "28px 0", textAlign: "center" }}>
        Launch a new assessment or select a scan from history to inspect its live progress and timeline.
      </div>
    );
  }

  const isRunning = scan.status === "queued" || scan.status === "running";

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
        <div>
          <div className="mono" style={{ fontSize: "0.9rem", fontWeight: 600, color: "var(--cyan)" }}>
            {scan.normalized_url}
          </div>
          <div style={{ fontSize: "0.76rem", color: "var(--text-muted)", marginTop: 2 }}>
            Scan ID: <span className="mono">{scan.id.slice(0, 8)}</span> · Stage: {scan.current_stage}
          </div>
        </div>
        <span className={`pill-badge ${isRunning ? "cyan" : "purple"}`}>
          {isRunning ? <Activity size={13} /> : <CheckCircle2 size={13} />}
          {scan.status.toUpperCase()} ({scan.progress}%)
        </span>
      </div>

      <div className="progress-track">
        <div className="progress-fill" style={{ width: `${scan.progress}%` }} />
      </div>

      <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 14 }}>
        {Object.entries(scan.module_statuses || {}).map(([mod, info]) => {
          const st = info?.status || "queued";
          const color =
            st === "completed"
              ? "var(--success)"
              : st === "unavailable"
              ? "var(--medium)"
              : st === "failed"
              ? "var(--critical)"
              : "var(--cyan)";
          return (
            <span
              key={mod}
              className="pill-badge mono"
              style={{ borderColor: color, color }}
            >
              {mod.toUpperCase()}: {st}
            </span>
          );
        })}
      </div>

      <div className="timeline">
        {(scan.events || []).map((ev) => (
          <div key={ev.id} className={`timeline-item ${ev.status}`}>
            <div style={{ marginTop: 2 }}>
              {ev.status === "warning" || ev.status === "error" ? (
                <AlertTriangle size={14} color={ev.status === "error" ? "#ef4444" : "#eab308"} />
              ) : (
                <Clock size={14} color="var(--cyan)" />
              )}
            </div>
            <div style={{ flex: 1 }}>
              <div style={{ display: "flex", justifyContent: "space-between", fontSize: "0.73rem", color: "var(--text-muted)" }}>
                <span className="mono">{ev.stage.toUpperCase()}</span>
                <span>{new Date(ev.timestamp).toLocaleTimeString()}</span>
              </div>
              <div style={{ marginTop: 2, color: "var(--text-primary)" }}>{ev.message}</div>
            </div>
          </div>
        ))}
      </div>

      {!isRunning && (
        <div style={{ display: "flex", gap: 10, marginTop: 14, justifyContent: "flex-end" }}>
          <button className="btn-secondary" onClick={() => onViewFindings(scan.id)}>
            Inspect {scan.summary_stats?.total_findings ?? 0} Finding(s)
          </button>
          <button
            className="btn-primary"
            onClick={() => onGenerateReport(scan.id)}
            disabled={generatingReport}
          >
            {generatingReport ? "Generating PDF..." : "Export PDF Report"}
          </button>
        </div>
      )}
    </div>
  );
};
