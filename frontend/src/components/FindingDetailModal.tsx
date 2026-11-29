import React from "react";
import { ExternalLink, X } from "lucide-react";
import type { Finding } from "../types";

interface FindingDetailModalProps {
  finding: Finding | null;
  onClose: () => void;
}

export const FindingDetailModal: React.FC<FindingDetailModalProps> = ({
  finding,
  onClose,
}) => {
  if (!finding) return null;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="detail-drawer" onClick={(e) => e.stopPropagation()}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 12 }}>
          <div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginBottom: 8 }}>
              <span className={`severity-badge sev-${finding.severity}`}>{finding.severity}</span>
              <span className={`conf-badge conf-${finding.confidence}`}>{finding.confidence}</span>
              {finding.cvss_score !== null && (
                <span className="pill-badge cyan mono">CVSS v3.1: {finding.cvss_score}</span>
              )}
              <span className="pill-badge mono">{finding.scanner_source.toUpperCase()}</span>
            </div>
            <h2 style={{ margin: 0, fontSize: "1.2rem" }}>{finding.title}</h2>
            <div style={{ fontSize: "0.8rem", color: "var(--text-muted)", marginTop: 4 }}>
              {finding.owasp_category} · Rule: <span className="mono">{finding.rule_id}</span>
            </div>
          </div>
          <button className="btn-secondary" onClick={onClose} aria-label="Close detail drawer">
            <X size={16} />
          </button>
        </div>

        <div className="remediation-card">
          <h4>Affected Asset &amp; CVSS Vector</h4>
          <p className="mono" style={{ color: "var(--text-primary)" }}>
            {finding.affected_asset}
          </p>
          {finding.cvss_vector && (
            <p className="mono" style={{ fontSize: "0.76rem", marginTop: 4, color: "var(--cyan)" }}>
              {finding.cvss_vector}
            </p>
          )}
        </div>

        <div>
          <div style={{ fontSize: "0.78rem", color: "var(--text-muted)", marginBottom: 6, textTransform: "uppercase" }}>
            Observed Evidence
          </div>
          <div className="evidence-box">{finding.evidence}</div>
        </div>

        <div className="remediation-card">
          <h4>Vulnerability Description</h4>
          <p>{finding.description}</p>
        </div>

        <div className="remediation-card">
          <h4>Why It Matters</h4>
          <p>{finding.why_it_matters}</p>
        </div>

        <div className="remediation-card">
          <h4>Possible Impact</h4>
          <p>{finding.possible_impact}</p>
        </div>

        <div className="remediation-card" style={{ borderColor: "var(--border-cyan)" }}>
          <h4 style={{ color: "var(--cyan)" }}>Recommended Fix</h4>
          <pre>{finding.recommended_fix}</pre>
        </div>

        {finding.references.length > 0 && (
          <div className="remediation-card">
            <h4>Reference Links</h4>
            <div style={{ display: "flex", flexDirection: "column", gap: 6, marginTop: 6 }}>
              {finding.references.map((ref) => (
                <a
                  key={ref}
                  href={ref}
                  target="_blank"
                  rel="noreferrer"
                  style={{
                    color: "var(--cyan)",
                    fontSize: "0.82rem",
                    display: "inline-flex",
                    alignItems: "center",
                    gap: 6,
                    wordBreak: "break-all",
                  }}
                >
                  <ExternalLink size={13} />
                  {ref}
                </a>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
