import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  Download,
  FileText,
  History,
  LayoutDashboard,
  RefreshCw,
  Shield,
  ShieldCheck,
  Trash2,
  AlertOctagon,
  BrainCircuit,
} from "lucide-react";
import { api } from "./api";
import { FindingDetailModal } from "./components/FindingDetailModal";
import { ScanForm } from "./components/ScanForm";
import { ScanTimeline } from "./components/ScanTimeline";
import { SeverityChart } from "./components/SeverityChart";
import type {
  DashboardStats,
  Finding,
  PayloadAnalysis,
  PayloadMLStatus,
  ReportRecord,
  Scan,
  ScanProfile,
  ToolsStatus,
} from "./types";

type NavTab = "overview" | "findings" | "ml" | "history";

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<NavTab>("overview");
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [tools, setTools] = useState<ToolsStatus>({});
  const [scans, setScans] = useState<Scan[]>([]);
  const [activeScan, setActiveScan] = useState<Scan | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [reports, setReports] = useState<ReportRecord[]>([]);

  const [selectedScanFilter, setSelectedScanFilter] = useState<string>("all");
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [confidenceFilter, setConfidenceFilter] = useState<string>("all");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);

  const [submittingScan, setSubmittingScan] = useState(false);
  const [generatingReportId, setGeneratingReportId] = useState<string | null>(null);
  const [deletingReportId, setDeletingReportId] = useState<string | null>(null);
  const [bannerError, setBannerError] = useState<string | null>(null);
  const [payloadMLStatus, setPayloadMLStatus] = useState<PayloadMLStatus | null>(null);
  const [payloadInput, setPayloadInput] = useState("");
  const [payloadResult, setPayloadResult] = useState<PayloadAnalysis | null>(null);
  const [payloadAnalyzing, setPayloadAnalyzing] = useState(false);

  const loadCoreData = useCallback(async () => {
    try {
      const [statsRes, scansRes, reportsRes, toolsRes, payloadMLRes] = await Promise.all([
        api.getStats(),
        api.listScans(50),
        api.listReports(),
        api.getToolsStatus(),
        api.getPayloadMLStatus(),
      ]);
      setStats(statsRes);
      setScans(scansRes);
      setReports(reportsRes);
      setTools(toolsRes);
      setPayloadMLStatus(payloadMLRes);
      setBannerError(null);

      if (!activeScan && scansRes.length > 0) {
        const detail = await api.getScan(scansRes[0].id);
        setActiveScan(detail);
      }
    } catch (err) {
      setBannerError(
        err instanceof Error
          ? `Backend unreachable: ${err.message}`
          : "Unable to connect to VULN-SCAN API."
      );
    }
  }, [activeScan]);

  const loadFindings = useCallback(async () => {
    try {
      const data =
        selectedScanFilter === "all"
          ? await api.listAllFindings(200)
          : await api.getScanFindings(selectedScanFilter);
      setFindings(data);
    } catch (err) {
      console.error(err);
    }
  }, [selectedScanFilter]);

  useEffect(() => {
    loadCoreData();
  }, [loadCoreData]);

  useEffect(() => {
    loadFindings();
  }, [loadFindings]);

  // Poll active scan progress while queued or running
  useEffect(() => {
    if (!activeScan || (activeScan.status !== "queued" && activeScan.status !== "running")) {
      return;
    }
    const timer = window.setInterval(async () => {
      try {
        const updated = await api.getScan(activeScan.id);
        setActiveScan(updated);
        if (updated.status === "completed" || updated.status === "failed") {
          await loadCoreData();
          await loadFindings();
        }
      } catch {
        // ignore transient poll error
      }
    }, 1200);
    return () => window.clearInterval(timer);
  }, [activeScan, loadCoreData, loadFindings]);

  const handleLaunchScan = async (payload: {
    target: string;
    authorized_confirmed: boolean;
    scan_profile: ScanProfile;
    modules: string[];
  }) => {
    setSubmittingScan(true);
    try {
      const created = await api.createScan(payload);
      const detail = await api.getScan(created.id);
      setActiveScan(detail);
      setSelectedScanFilter(created.id);
      await loadCoreData();
    } finally {
      setSubmittingScan(false);
    }
  };

  const handleAnalyzePayload = async () => {
    if (!payloadInput.trim()) return;
    setPayloadAnalyzing(true);
    try {
      setPayloadResult(await api.analyzePayload(payloadInput));
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Payload analysis failed.");
    } finally {
      setPayloadAnalyzing(false);
    }
  };

  const handleGenerateReport = async (scanId: string) => {
    setGeneratingReportId(scanId);
    try {
      const report = await api.generateReport(scanId);
      await loadCoreData();
      window.open(api.getReportDownloadUrl(report.id), "_blank", "noopener,noreferrer");
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Failed to generate report.");
    } finally {
      setGeneratingReportId(null);
    }
  };

  const handleDeleteScan = async (scanId: string) => {
    try {
      await api.deleteScan(scanId);
      if (activeScan?.id === scanId) setActiveScan(null);
      if (selectedScanFilter === scanId) setSelectedScanFilter("all");
      await loadCoreData();
      await loadFindings();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Failed to delete scan.");
    }
  };

  const handleDeleteReport = async (reportId: string) => {
    setDeletingReportId(reportId);
    try {
      await api.deleteReport(reportId);
      await loadCoreData();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Failed to delete report.");
    } finally {
      setDeletingReportId(null);
    }
  };

  const filteredFindings = useMemo(() => {
    return findings.filter((item) => {
      if (severityFilter !== "all" && item.severity !== severityFilter) return false;
      if (confidenceFilter !== "all" && item.confidence !== confidenceFilter) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        const hay = `${item.title} ${item.affected_asset} ${item.owasp_category} ${item.scanner_source}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, severityFilter, confidenceFilter, searchQuery]);

  const criticalHighCount =
    (stats?.severity_distribution.Critical || 0) + (stats?.severity_distribution.High || 0);

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <Shield size={22} />
          </div>
          <div>
            <div className="brand-title">VULN-SCAN</div>
            <div className="brand-sub">Assessment Console</div>
          </div>
        </div>

        <nav className="nav-list">
          <button
            className={`nav-btn ${activeTab === "overview" ? "active" : ""}`}
            onClick={() => setActiveTab("overview")}
          >
            <LayoutDashboard size={17} />
            Dashboard &amp; New Scan
          </button>
          <button
            className={`nav-btn ${activeTab === "findings" ? "active" : ""}`}
            onClick={() => setActiveTab("findings")}
          >
            <AlertOctagon size={17} />
            Findings &amp; Remediation
          </button>
          <button
            className={`nav-btn ${activeTab === "ml" ? "active" : ""}`}
            onClick={() => setActiveTab("ml")}
          >
            <BrainCircuit size={17} />
            ML Payload Intelligence
          </button>
          <button
            className={`nav-btn ${activeTab === "history" ? "active" : ""}`}
            onClick={() => setActiveTab("history")}
          >
            <History size={17} />
            Scan History &amp; Reports
          </button>
        </nav>

        <div className="tool-status-box">
          <div className="tool-status-title">Scanner Engines</div>
          {(["nmap", "zap", "headers", "tls", "config"] as const).map((toolKey) => {
            const info = tools[toolKey];
            const ok = info?.available;
            return (
              <div className="tool-row" key={toolKey} title={info?.message || ""}>
                <span className="mono">{toolKey.toUpperCase()}</span>
                <span className="status-dot" style={{ color: ok ? "var(--success)" : "var(--medium)" }}>
                  <span className={`dot ${ok ? "ok" : "warn"}`} />
                  {ok ? "Ready" : toolKey === "nmap" ? "Socket Fallback" : "Standby"}
                </span>
              </div>
            );
          })}
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="page-heading">
            <h1>
              {activeTab === "overview"
                ? "Security Assessment Command Center"
                : activeTab === "findings"
                ? "Vulnerability Findings & Remediation"
                : activeTab === "ml"
                ? "ML Payload Intelligence"
                : "Scan History & PDF Security Reports"}
            </h1>
            <p>
              Authorized automated vulnerability scanning, CVSS v3.1 risk analysis, and remediation reporting
            </p>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <span className="pill-badge cyan">
              <ShieldCheck size={14} />
              Non-Destructive Mode
            </span>
            <button className="btn-secondary" onClick={loadCoreData}>
              <RefreshCw size={14} />
              Refresh
            </button>
          </div>
        </header>

        {bannerError && <div className="error-banner">{bannerError}</div>}

        <section className="stats-grid">
          <div className="stat-card">
            <div className="stat-label">
              <span>Total Scans</span>
              <Activity size={15} color="var(--cyan)" />
            </div>
            <div className="stat-value">{stats?.total_scans ?? 0}</div>
            <div className="stat-sub">{stats?.active_scans ?? 0} active right now</div>
          </div>

          <div className="stat-card">
            <div className="stat-label">
              <span>Total Findings</span>
              <Shield size={15} color="var(--purple)" />
            </div>
            <div className="stat-value">{stats?.total_findings ?? 0}</div>
            <div className="stat-sub">
              {stats?.confidence_distribution.Confirmed ?? 0} confirmed ·{" "}
              {stats?.confidence_distribution.Potential ?? 0} potential
            </div>
          </div>

          <div className="stat-card">
            <div className="stat-label">
              <span>Critical &amp; High</span>
              <AlertOctagon size={15} color="var(--critical)" />
            </div>
            <div className="stat-value" style={{ color: criticalHighCount > 0 ? "#fb923c" : "var(--text-primary)" }}>
              {criticalHighCount}
            </div>
            <div className="stat-sub">
              {stats?.severity_distribution.Critical ?? 0} critical ·{" "}
              {stats?.severity_distribution.High ?? 0} high
            </div>
          </div>

          <div className="stat-card">
            <div className="stat-label">
              <span>PDF Reports</span>
              <FileText size={15} color="var(--cyan)" />
            </div>
            <div className="stat-value">{stats?.total_reports ?? 0}</div>
            <div className="stat-sub">Executive &amp; technical exports</div>
          </div>
        </section>

        {activeTab === "overview" && (
          <>
            <section className="grid-2">
              <div className="panel">
                <div className="panel-header">
                  <h2 className="panel-title">New Authorized Security Scan</h2>
                  <span className="pill-badge purple">Isolated Worker</span>
                </div>
                <ScanForm onLaunch={handleLaunchScan} submitting={submittingScan} />
              </div>

              <div className="panel">
                <div className="panel-header">
                  <h2 className="panel-title">Live Scan Progress &amp; Timeline</h2>
                  {activeScan && (
                    <span className="pill-badge mono">{activeScan.scan_profile.toUpperCase()}</span>
                  )}
                </div>
                <ScanTimeline
                  scan={activeScan}
                  generatingReport={generatingReportId === activeScan?.id}
                  onGenerateReport={handleGenerateReport}
                  onViewFindings={(id) => {
                    setSelectedScanFilter(id);
                    setActiveTab("findings");
                  }}
                />
              </div>
            </section>

            <section className="grid-2">
              <div className="panel">
                <div className="panel-header">
                  <h2 className="panel-title">Severity Distribution</h2>
                  <span className="pill-badge">CVSS v3.1 Categorized</span>
                </div>
                <SeverityChart
                  distribution={
                    stats?.severity_distribution || {
                      Critical: 0,
                      High: 0,
                      Medium: 0,
                      Low: 0,
                      Informational: 0,
                    }
                  }
                />
              </div>

              <div className="panel">
                <div className="panel-header">
                  <h2 className="panel-title">Top OWASP Categories</h2>
                  <span className="pill-badge cyan">Evidence-Verified</span>
                </div>
                {stats?.top_owasp_categories?.length ? (
                  <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                    {stats.top_owasp_categories.map((cat) => (
                      <div
                        key={cat.category}
                        style={{
                          display: "flex",
                          justifyContent: "space-between",
                          alignItems: "center",
                          padding: "10px 12px",
                          borderRadius: 10,
                          background: "#070b16",
                          border: "1px solid var(--border-subtle)",
                        }}
                      >
                        <span style={{ fontSize: "0.84rem" }}>{cat.category}</span>
                        <span className="pill-badge purple mono">{cat.count}</span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div style={{ color: "var(--text-muted)", fontSize: "0.86rem", padding: "24px 0" }}>
                    Run an assessment to populate OWASP category metrics.
                  </div>
                )}
              </div>
            </section>
          </>
        )}

        {activeTab === "findings" && (
          <section className="panel">
            <div className="panel-header">
              <h2 className="panel-title">Detected Findings ({filteredFindings.length})</h2>
              <span className="pill-badge">Click any finding for evidence &amp; remediation</span>
            </div>

            <div className="filters-row">
              <input
                className="text-input"
                type="text"
                placeholder="Search title, asset, OWASP category..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
              <select
                className="select-input"
                value={selectedScanFilter}
                onChange={(e) => setSelectedScanFilter(e.target.value)}
              >
                <option value="all">All Scans</option>
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.normalized_url} ({s.id.slice(0, 8)})
                  </option>
                ))}
              </select>
              <select
                className="select-input"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
              >
                <option value="all">All Severities</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
                <option value="Informational">Informational</option>
              </select>
              <select
                className="select-input"
                value={confidenceFilter}
                onChange={(e) => setConfidenceFilter(e.target.value)}
              >
                <option value="all">All Confidence</option>
                <option value="Confirmed">Confirmed</option>
                <option value="Potential">Potential</option>
                <option value="Informational">Informational</option>
              </select>
            </div>

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Finding</th>
                    <th>Confidence</th>
                    <th>CVSS</th>
                    <th>Source</th>
                    <th>Affected Asset</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredFindings.length === 0 ? (
                    <tr>
                      <td colSpan={6} style={{ textAlign: "center", color: "var(--text-muted)", padding: 28 }}>
                        No findings match the current filter.
                      </td>
                    </tr>
                  ) : (
                    filteredFindings.map((f) => (
                      <tr
                        key={f.id}
                        className="clickable"
                        onClick={() => setSelectedFinding(f)}
                      >
                        <td>
                          <span className={`severity-badge sev-${f.severity}`}>{f.severity}</span>
                        </td>
                        <td>
                          <div style={{ fontWeight: 600 }}>{f.title}</div>
                          <div style={{ fontSize: "0.75rem", color: "var(--text-muted)" }}>
                            {f.owasp_category}
                          </div>
                        </td>
                        <td>
                          <span className={`conf-badge conf-${f.confidence}`}>{f.confidence}</span>
                        </td>
                        <td className="mono">{f.cvss_score !== null ? f.cvss_score.toFixed(1) : "—"}</td>
                        <td className="mono" style={{ fontSize: "0.78rem" }}>
                          {f.scanner_source}
                        </td>
                        <td className="mono" style={{ fontSize: "0.78rem", color: "var(--cyan)" }}>
                          {f.affected_asset}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {activeTab === "ml" && (
          <div className="grid-2">
            <section className="panel">
              <div className="panel-header">
                <h2 className="panel-title">Analyze HTTP Parameter Payload</h2>
                <span className={`pill-badge ${payloadMLStatus?.available ? "cyan" : ""}`}>
                  {payloadMLStatus?.available ? "Model Ready" : "Model Unavailable"}
                </span>
              </div>
              <p className="panel-copy">
                Test a parameter value locally against the trained HTTP payload dataset. No request leaves this application.
              </p>
              <textarea
                className="payload-input mono"
                value={payloadInput}
                onChange={(event) => setPayloadInput(event.target.value)}
                placeholder="Example: &#039; OR 1=1 --"
                maxLength={20000}
              />
              <button
                className="btn-primary"
                onClick={handleAnalyzePayload}
                disabled={payloadAnalyzing || !payloadInput.trim() || !payloadMLStatus?.available}
              >
                <BrainCircuit size={16} />
                {payloadAnalyzing ? "Analyzing..." : "Run ML Classification"}
              </button>
            </section>

            <section className="panel">
              <div className="panel-header">
                <h2 className="panel-title">Classification Result</h2>
                {payloadResult && (
                  <span className={`risk-badge risk-${payloadResult.risk_level}`}>
                    {payloadResult.risk_level.toUpperCase()} RISK
                  </span>
                )}
              </div>
              {payloadResult ? (
                <div className="ml-result">
                  <div className="ml-score-row">
                    <div>
                      <div className="stat-label">Classification</div>
                      <div className={`ml-classification ${payloadResult.classification}`}>
                        {payloadResult.classification.toUpperCase()}
                      </div>
                    </div>
                    <div>
                      <div className="stat-label">Anomaly Probability</div>
                      <div className="stat-value">{(payloadResult.anomaly_probability * 100).toFixed(1)}%</div>
                    </div>
                  </div>
                  {payloadResult.attack_type !== "norm" && (
                    <div className="attack-callout">
                      <span>Predicted family</span>
                      <strong className="mono">{payloadResult.attack_type}</strong>
                      <span>{(payloadResult.attack_probability * 100).toFixed(1)}% confidence</span>
                    </div>
                  )}
                  <div className="family-bars">
                    {Object.entries(payloadResult.family_probabilities).map(([label, probability]) => (
                      <div className="family-bar" key={label}>
                        <div>
                          <span className="mono">{label}</span>
                          <span>{(probability * 100).toFixed(1)}%</span>
                        </div>
                        <div className="bar-track">
                          <div
                            className="bar-fill"
                            style={{ width: `${Math.max(2, probability * 100)}%` }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="empty-state">
                  <BrainCircuit size={34} />
                  <p>Submit a payload to generate a risk classification and family probabilities.</p>
                </div>
              )}
            </section>

            <section className="panel model-card">
              <div className="panel-header">
                <h2 className="panel-title">Model Provenance</h2>
                <span className="pill-badge purple">Held-out Test Metrics</span>
              </div>
              {payloadMLStatus?.metadata ? (
                <div className="metric-grid">
                  <div><span>Algorithm</span><strong>{payloadMLStatus.metadata.algorithm}</strong></div>
                  <div><span>Training rows</span><strong className="mono">{payloadMLStatus.metadata.train_rows.toLocaleString()}</strong></div>
                  <div><span>Test rows</span><strong className="mono">{payloadMLStatus.metadata.test_rows.toLocaleString()}</strong></div>
                  <div><span>Binary accuracy</span><strong className="mono">{(payloadMLStatus.metadata.binary_accuracy * 100).toFixed(2)}%</strong></div>
                  <div><span>Macro F1</span><strong className="mono">{(payloadMLStatus.metadata.binary_macro_f1 * 100).toFixed(2)}%</strong></div>
                  <div><span>Family accuracy</span><strong className="mono">{(payloadMLStatus.metadata.family_accuracy * 100).toFixed(2)}%</strong></div>
                </div>
              ) : (
                <p className="panel-copy">{payloadMLStatus?.message || "No model metadata available."}</p>
              )}
            </section>
          </div>
        )}

        {activeTab === "history" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 22 }}>
            <section className="panel">
              <div className="panel-header">
                <h2 className="panel-title">Scan History ({scans.length})</h2>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Target</th>
                      <th>Profile</th>
                      <th>Status</th>
                      <th>Findings</th>
                      <th>Risk Index</th>
                      <th>Started (UTC)</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scans.length === 0 ? (
                      <tr>
                        <td colSpan={7} style={{ textAlign: "center", color: "var(--text-muted)", padding: 28 }}>
                          No scans recorded yet.
                        </td>
                      </tr>
                    ) : (
                      scans.map((s) => (
                        <tr key={s.id}>
                          <td>
                            <div className="mono" style={{ fontWeight: 600, color: "var(--cyan)" }}>
                              {s.normalized_url}
                            </div>
                            <div className="mono" style={{ fontSize: "0.72rem", color: "var(--text-muted)" }}>
                              {s.id.slice(0, 8)}
                            </div>
                          </td>
                          <td>{s.scan_profile.toUpperCase()}</td>
                          <td>
                            <span className="pill-badge">{s.status.toUpperCase()}</span>
                          </td>
                          <td className="mono">{s.summary_stats?.total_findings ?? 0}</td>
                          <td className="mono">{s.summary_stats?.risk_index ?? 0}/100</td>
                          <td style={{ fontSize: "0.8rem", color: "var(--text-secondary)" }}>
                            {new Date(s.created_at).toLocaleString()}
                          </td>
                          <td>
                            <div style={{ display: "flex", gap: 8 }}>
                              <button
                                className="btn-secondary"
                                onClick={async () => {
                                  const detail = await api.getScan(s.id);
                                  setActiveScan(detail);
                                  setSelectedScanFilter(s.id);
                                  setActiveTab("findings");
                                }}
                              >
                                Findings
                              </button>
                              <button
                                className="btn-secondary"
                                disabled={s.status === "queued" || s.status === "running" || generatingReportId === s.id}
                                onClick={() => handleGenerateReport(s.id)}
                              >
                                <FileText size={13} />
                                {generatingReportId === s.id ? "..." : "PDF"}
                              </button>
                              <button
                                className="btn-danger"
                                onClick={() => handleDeleteScan(s.id)}
                                title="Delete scan"
                              >
                                <Trash2 size={13} />
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="panel">
              <div className="panel-header">
                <h2 className="panel-title">Generated PDF Reports ({reports.length})</h2>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Report Filename</th>
                      <th>Scan ID</th>
                      <th>Size</th>
                      <th>Generated</th>
                      <th>Download</th>
                    </tr>
                  </thead>
                  <tbody>
                    {reports.length === 0 ? (
                      <tr>
                        <td colSpan={5} style={{ textAlign: "center", color: "var(--text-muted)", padding: 24 }}>
                          No PDF reports generated yet.
                        </td>
                      </tr>
                    ) : (
                      reports.map((rep) => (
                        <tr key={rep.id}>
                          <td className="mono">{rep.filename}</td>
                          <td className="mono" style={{ color: "var(--text-muted)" }}>
                            {rep.scan_id.slice(0, 8)}
                          </td>
                          <td className="mono">{(rep.file_size_bytes / 1024).toFixed(1)} KB</td>
                          <td style={{ fontSize: "0.8rem", color: "var(--text-secondary)" }}>
                            {new Date(rep.generated_at).toLocaleString()}
                          </td>
                          <td>
                            <div style={{ display: "flex", gap: 8 }}>
                              <a
                                className="btn-secondary"
                                href={api.getReportDownloadUrl(rep.id)}
                                target="_blank"
                                rel="noreferrer"
                              >
                                <Download size={14} />
                                Download PDF
                              </a>
                              <button
                                className="btn-danger"
                                disabled={deletingReportId === rep.id}
                                onClick={() => handleDeleteReport(rep.id)}
                                title="Delete report"
                              >
                                <Trash2 size={13} />
                                {deletingReportId === rep.id ? "..." : "Delete"}
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        )}
      </main>

      <FindingDetailModal finding={selectedFinding} onClose={() => setSelectedFinding(null)} />
    </div>
  );
};

export default App;
