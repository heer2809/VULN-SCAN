export type Severity = "Critical" | "High" | "Medium" | "Low" | "Informational";
export type Confidence = "Confirmed" | "Potential" | "Informational";
export type ScanProfile = "quick" | "standard" | "deep";

export interface ScanEvent {
  id: number;
  scan_id: string;
  timestamp: string;
  stage: string;
  status: string;
  message: string;
}

export interface ScanSummaryStats {
  total_findings: number;
  severity_counts: Record<Severity, number>;
  confirmed_count: number;
  potential_count: number;
  max_cvss: number;
  avg_cvss: number;
  risk_index: number;
}

export interface Scan {
  id: string;
  target: string;
  normalized_url: string;
  hostname: string;
  port: number | null;
  scheme: string;
  authorized_confirmed: boolean;
  scan_profile: ScanProfile | string;
  modules_requested: string[];
  module_statuses: Record<string, { status: string; observations_count?: number; note?: string; error?: string }>;
  status: "queued" | "running" | "completed" | "failed";
  progress: number;
  current_stage: string;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  error_message: string | null;
  summary_stats: ScanSummaryStats;
  events?: ScanEvent[];
}

export interface Finding {
  id: string;
  scan_id: string;
  rule_id: string;
  title: string;
  category: string;
  owasp_category: string;
  scanner_source: string;
  confidence: Confidence;
  severity: Severity;
  cvss_score: number | null;
  cvss_vector: string | null;
  affected_asset: string;
  evidence: string;
  description: string;
  why_it_matters: string;
  possible_impact: string;
  recommended_fix: string;
  references: string[];
  discovered_at: string;
}

export interface ReportRecord {
  id: string;
  scan_id: string;
  filename: string;
  file_path: string;
  format: string;
  file_size_bytes: number;
  generated_at: string;
}

export interface DashboardStats {
  total_scans: number;
  active_scans: number;
  completed_scans: number;
  total_findings: number;
  total_reports: number;
  severity_distribution: Record<Severity, number>;
  confidence_distribution: Record<Confidence, number>;
  top_owasp_categories: Array<{ category: string; count: number }>;
}

export interface ToolStatusItem {
  available: boolean;
  version?: string | null;
  message: string;
  url?: string;
  binary?: string | null;
}

export type ToolsStatus = Record<string, ToolStatusItem>;

export interface PayloadMLStatus {
  available: boolean;
  message: string;
  model_path?: string;
  metadata?: {
    algorithm: string;
    train_rows: number;
    test_rows: number;
    binary_accuracy: number;
    binary_macro_f1: number;
    family_accuracy: number;
  };
}

export interface PayloadAnalysis {
  payload_preview: string;
  classification: "anomaly" | "benign";
  anomaly_probability: number;
  attack_type: string;
  attack_probability: number;
  risk_level: "low" | "medium" | "high" | "critical";
  family_probabilities: Record<string, number>;
  model: PayloadMLStatus["metadata"];
}
