import React, { useState } from "react";
import { Play, ShieldAlert } from "lucide-react";
import type { ScanProfile } from "../types";

interface ScanFormProps {
  onLaunch: (payload: {
    target: string;
    authorized_confirmed: boolean;
    scan_profile: ScanProfile;
    modules: string[];
  }) => Promise<void>;
  submitting: boolean;
}

const ALL_MODULES = [
  { id: "nmap", label: "Port Discovery (Nmap)" },
  { id: "headers", label: "HTTP Security Headers" },
  { id: "tls", label: "SSL/TLS Config" },
  { id: "config", label: "Web Config Checks" },
  { id: "zap", label: "OWASP ZAP" },
];

const PROFILE_DEFAULTS: Record<ScanProfile, string[]> = {
  quick: ["headers", "config"],
  standard: ["nmap", "headers", "tls", "config"],
  deep: ["nmap", "headers", "tls", "config", "zap"],
};

export const ScanForm: React.FC<ScanFormProps> = ({ onLaunch, submitting }) => {
  const [target, setTarget] = useState("http://127.0.0.1:8000");
  const [profile, setProfile] = useState<ScanProfile>("standard");
  const [modules, setModules] = useState<string[]>(PROFILE_DEFAULTS.standard);
  const [authorized, setAuthorized] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleProfileChange = (next: ScanProfile) => {
    setProfile(next);
    setModules(PROFILE_DEFAULTS[next]);
  };

  const toggleModule = (modId: string) => {
    setModules((prev) =>
      prev.includes(modId) ? prev.filter((m) => m !== modId) : [...prev, modId]
    );
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!target.trim()) {
      setError("Please enter an authorized target URL, hostname, or IP address.");
      return;
    }
    if (!authorized) {
      setError("You must explicitly confirm authorization before starting a scan.");
      return;
    }
    if (modules.length === 0) {
      setError("Select at least one scanning module.");
      return;
    }
    try {
      await onLaunch({
        target: target.trim(),
        authorized_confirmed: authorized,
        scan_profile: profile,
        modules,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start scan.");
    }
  };

  return (
    <form onSubmit={handleSubmit}>
      {error && <div className="error-banner">{error}</div>}

      <div className="input-group">
        <label className="input-label" htmlFor="target-input">
          Target URL / Hostname / Lab IP
        </label>
        <input
          id="target-input"
          className="text-input mono"
          type="text"
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder="https://localhost:8443 or http://127.0.0.1:8080"
        />
      </div>

      <div className="input-group">
        <span className="input-label">Assessment Profile</span>
        <div className="profile-grid">
          {(
            [
              ["quick", "Quick", "Headers & Config"],
              ["standard", "Standard", "Ports, TLS, Headers, Config"],
              ["deep", "Deep (+ZAP)", "All modules incl. OWASP ZAP"],
            ] as const
          ).map(([id, name, desc]) => (
            <button
              key={id}
              type="button"
              className={`profile-btn ${profile === id ? "active" : ""}`}
              onClick={() => handleProfileChange(id)}
            >
              <strong>{name}</strong>
              <span>{desc}</span>
            </button>
          ))}
        </div>
      </div>

      <div className="input-group">
        <span className="input-label">Active Scanner Modules</span>
        <div className="module-chips">
          {ALL_MODULES.map((mod) => {
            const selected = modules.includes(mod.id);
            return (
              <button
                key={mod.id}
                type="button"
                className={`module-chip ${selected ? "selected" : ""}`}
                onClick={() => toggleModule(mod.id)}
              >
                {mod.label}
              </button>
            );
          })}
        </div>
      </div>

      <label className="auth-check">
        <input
          type="checkbox"
          checked={authorized}
          onChange={(e) => setAuthorized(e.target.checked)}
          style={{ marginTop: 2 }}
        />
        <span>
          <strong style={{ color: "var(--cyan)" }}>Authorization Attestation:</strong> I confirm
          this target is owned by me or explicitly authorized for non-destructive security testing.
        </span>
      </label>

      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
        <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: "0.76rem", color: "var(--text-muted)" }}>
          <ShieldAlert size={14} color="var(--purple)" />
          Safe, time-limited, non-destructive checks only
        </span>
        <button className="btn-primary" type="submit" disabled={submitting || !authorized}>
          <Play size={16} />
          {submitting ? "Starting Scan..." : "Launch Security Scan"}
        </button>
      </div>
    </form>
  );
};
