import type {
  DashboardStats,
  Finding,
  ReportRecord,
  Scan,
  ScanProfile,
  PayloadAnalysis,
  PayloadMLStatus,
  ToolsStatus,
} from "./types";

const API_BASE = import.meta.env.VITE_API_BASE || "/api";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
    ...init,
  });

  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const body = await res.json();
      if (body?.detail) {
        detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
      }
    } catch {
      // ignore non-JSON body
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export const api = {
  getHealth: () => request<{ status: string; service: string }>("/health"),
  getToolsStatus: () => request<ToolsStatus>("/tools/status"),
  getStats: () => request<DashboardStats>("/stats"),
  listScans: (limit = 50) => request<Scan[]>(`/scans?limit=${limit}`),
  getScan: (scanId: string) => request<Scan>(`/scans/${scanId}`),
  deleteScan: (scanId: string) =>
    request<{ status: string; scan_id: string }>(`/scans/${scanId}`, {
      method: "DELETE",
    }),
  createScan: (payload: {
    target: string;
    authorized_confirmed: boolean;
    scan_profile: ScanProfile;
    modules?: string[];
  }) =>
    request<Scan>("/scans", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getScanFindings: (
    scanId: string,
    filters?: { severity?: string; confidence?: string; scanner_source?: string }
  ) => {
    const params = new URLSearchParams();
    if (filters?.severity) params.set("severity", filters.severity);
    if (filters?.confidence) params.set("confidence", filters.confidence);
    if (filters?.scanner_source) params.set("scanner_source", filters.scanner_source);
    const qs = params.toString() ? `?${params.toString()}` : "";
    return request<Finding[]>(`/scans/${scanId}/findings${qs}`);
  },
  listAllFindings: (limit = 200) => request<Finding[]>(`/findings?limit=${limit}`),
  generateReport: (scanId: string) =>
    request<ReportRecord>(`/scans/${scanId}/report`, {
      method: "POST",
    }),
  listReports: (scanId?: string) =>
    request<ReportRecord[]>(scanId ? `/reports?scan_id=${scanId}` : "/reports"),
  deleteReport: (reportId: string) =>
    request<{ status: string; report_id: string }>(`/reports/${reportId}`, {
      method: "DELETE",
    }),
  getReportDownloadUrl: (reportId: string) => `${API_BASE}/reports/${reportId}/download`,
  getPayloadMLStatus: () => request<PayloadMLStatus>("/ml/status"),
  analyzePayload: (payload: string) =>
    request<PayloadAnalysis>("/ml/analyze", {
      method: "POST",
      body: JSON.stringify({ payload }),
    }),
};
