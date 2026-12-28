import React, { useState, useEffect, useCallback } from "react";
import { Search, Circle, ChevronLeft, ChevronRight, Check, Eye, X, Globe, Loader2 } from "lucide-react";

const API_BASE = "http://localhost:8000";
const PAGE_SIZE = 25;

const SEVERITIES = [
  { key: "critical", label: "Critical", color: "#FF4D6D" },
  { key: "high", label: "High", color: "#FBBF24" },
  { key: "medium", label: "Medium", color: "#3B9CFF" },
  { key: "low", label: "Low", color: "#5B6B7F" },
];

const STATUSES = [
  { key: "open", label: "Open", color: "#FF4D6D" },
  { key: "investigating", label: "Investigating", color: "#FBBF24" },
  { key: "resolved", label: "Resolved", color: "#3ECF8E" },
  { key: "false_positive", label: "False Positive", color: "#5B6B7F" },
];

const sevColor = (k) => SEVERITIES.find((s) => s.key === k)?.color || "#5B6B7F";
const sevLabel = (k) => SEVERITIES.find((s) => s.key === k)?.label || k;
const statusMeta = (k) => STATUSES.find((s) => s.key === k) || STATUSES[0];

export default function AlertsPage({ token, onLogout }) {
  const [alerts, setAlerts] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(0);
  const [severityFilter, setSeverityFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [updatingId, setUpdatingId] = useState(null);
  const [repModal, setRepModal] = useState(null); // { ip, loading, result } | null

  const authedFetch = useCallback(
    async (path, options = {}) => {
      const res = await fetch(`${API_BASE}${path}`, {
        ...options,
        headers: { Authorization: `Bearer ${token}`, ...(options.headers || {}) },
      });
      if (res.status === 401) {
        onLogout?.();
        throw new Error("Session expired");
      }
      if (!res.ok) throw new Error(`Request failed: ${res.status}`);
      return res.json();
    },
    [token, onLogout]
  );

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams({
        limit: PAGE_SIZE,
        offset: page * PAGE_SIZE,
      });
      if (severityFilter !== "all") params.set("severity", severityFilter);
      if (statusFilter !== "all") params.set("status_filter", statusFilter);
      if (search) params.set("search", search);

      const data = await authedFetch(`/api/alerts?${params.toString()}`);
      setAlerts(data.alerts);
      setTotal(data.total);
      setError(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [authedFetch, page, severityFilter, statusFilter, search]);

  useEffect(() => {
    loadAlerts();
    const iv = setInterval(loadAlerts, 8000);
    return () => clearInterval(iv);
  }, [loadAlerts]);

  useEffect(() => {
    setPage(0);
  }, [severityFilter, statusFilter, search]);

  const changeStatus = async (alertId, newStatus) => {
    setUpdatingId(alertId);
    try {
      await authedFetch(`/api/alerts/${alertId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: newStatus }),
      });
      await loadAlerts();
    } catch (err) {
      setError(err.message);
    } finally {
      setUpdatingId(null);
    }
  };

  const checkReputation = async (alert) => {
    setRepModal({ ip: alert.source_ip, loading: true, result: null });
    try {
      const result = await authedFetch(`/api/alerts/${alert.id}/reputation`);
      setRepModal({ ip: alert.source_ip, loading: false, result });
    } catch (err) {
      setRepModal({ ip: alert.source_ip, loading: false, result: { ok: false, error: err.message } });
    }
  };

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="p-5 sm:p-6 space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold" style={{ color: "#D6DEE6" }}>Alerts</h2>
          <p className="text-xs mt-0.5" style={{ color: "#5B6B7F" }}>{total} total alert{total !== 1 ? "s" : ""}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-2 rounded-lg px-2.5 py-1.5" style={{ background: "#0E1522", border: "1px solid #1A2230" }}>
            <Search size={13} style={{ color: "#5B6B7F" }} />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search host, IP, message..."
              className="bg-transparent outline-none text-xs w-44"
              style={{ color: "#D6DEE6" }}
            />
          </div>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="text-xs rounded-lg px-2 py-1.5 outline-none mono"
            style={{ background: "#0E1522", border: "1px solid #1A2230", color: "#D6DEE6" }}
          >
            <option value="all">All severities</option>
            {SEVERITIES.map((s) => <option key={s.key} value={s.key}>{s.label}</option>)}
          </select>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="text-xs rounded-lg px-2 py-1.5 outline-none mono"
            style={{ background: "#0E1522", border: "1px solid #1A2230", color: "#D6DEE6" }}
          >
            <option value="all">All statuses</option>
            {STATUSES.map((s) => <option key={s.key} value={s.key}>{s.label}</option>)}
          </select>
        </div>
      </div>

      {error && (
        <div className="text-xs mono px-3 py-2 rounded-lg" style={{ background: "#2A0E14", color: "#FF4D6D" }}>
          {error}
        </div>
      )}

      <div className="rounded-xl border overflow-hidden" style={{ background: "#0D1218", borderColor: "#1A2230" }}>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b" style={{ borderColor: "#1A2230" }}>
                {["Severity", "Message", "Host", "Source IP", "Status", "Created", "Actions"].map((h) => (
                  <th key={h} className="text-left px-4 py-3 font-medium" style={{ color: "#5B6B7F" }}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {!loading && alerts.length === 0 && (
                <tr>
                  <td colSpan={7} className="text-center py-8" style={{ color: "#4B5A68" }}>
                    No alerts match these filters
                  </td>
                </tr>
              )}
              {alerts.map((a) => {
                const sm = statusMeta(a.status);
                return (
                  <tr key={a.id} className="border-b" style={{ borderColor: "#12181F" }}>
                    <td className="px-4 py-3">
                      <span className="mono px-1.5 py-0.5 rounded inline-flex items-center gap-1.5"
                        style={{ color: sevColor(a.severity), background: sevColor(a.severity) + "1A", fontSize: 10 }}>
                        <Circle size={6} fill={sevColor(a.severity)} stroke="none" />
                        {sevLabel(a.severity)}
                      </span>
                    </td>
                    <td className="px-4 py-3 max-w-[320px] truncate" style={{ color: "#D6DEE6" }}>{a.message}</td>
                    <td className="px-4 py-3 mono" style={{ color: "#8A99A8" }}>{a.hostname || "—"}</td>
                    <td className="px-4 py-3 mono" style={{ color: "#8A99A8" }}>{a.source_ip || "—"}</td>
                    <td className="px-4 py-3">
                      <span className="mono px-1.5 py-0.5 rounded" style={{ color: sm.color, background: sm.color + "1A", fontSize: 10 }}>
                        {sm.label}
                      </span>
                    </td>
                    <td className="px-4 py-3 mono" style={{ color: "#5B6B7F" }}>
                      {new Date(a.created_at).toLocaleString("en-US", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-1.5">
                        {a.source_ip && (
                          <button
                            onClick={() => checkReputation(a)}
                            title="Check attacker IP reputation"
                            className="p-1.5 rounded hover:opacity-80 transition-opacity"
                            style={{ background: "#0E1522", border: "1px solid #1A2230", color: "#3B9CFF" }}
                          >
                            <Globe size={12} />
                          </button>
                        )}
                        {a.status !== "investigating" && a.status !== "resolved" && (
                          <button
                            disabled={updatingId === a.id}
                            onClick={() => changeStatus(a.id, "investigating")}
                            title="Mark as investigating"
                            className="p-1.5 rounded hover:opacity-80 transition-opacity"
                            style={{ background: "#0E1522", border: "1px solid #1A2230", color: "#FBBF24" }}
                          >
                            <Eye size={12} />
                          </button>
                        )}
                        {a.status !== "resolved" && (
                          <button
                            disabled={updatingId === a.id}
                            onClick={() => changeStatus(a.id, "resolved")}
                            title="Mark as resolved"
                            className="p-1.5 rounded hover:opacity-80 transition-opacity"
                            style={{ background: "#0E1522", border: "1px solid #1A2230", color: "#3ECF8E" }}
                          >
                            <Check size={12} />
                          </button>
                        )}
                        {a.status !== "false_positive" && (
                          <button
                            disabled={updatingId === a.id}
                            onClick={() => changeStatus(a.id, "false_positive")}
                            title="Mark as false positive"
                            className="p-1.5 rounded hover:opacity-80 transition-opacity"
                            style={{ background: "#0E1522", border: "1px solid #1A2230", color: "#5B6B7F" }}
                          >
                            <X size={12} />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        <div className="flex items-center justify-between px-4 py-3 border-t" style={{ borderColor: "#1A2230" }}>
          <span className="text-[11px] mono" style={{ color: "#5B6B7F" }}>
            Page {page + 1} of {totalPages}
          </span>
          <div className="flex items-center gap-2">
            <button
              disabled={page === 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              className="p-1.5 rounded disabled:opacity-30"
              style={{ background: "#0E1522", border: "1px solid #1A2230", color: "#D6DEE6" }}
            >
              <ChevronRight size={13} />
            </button>
            <button
              disabled={page >= totalPages - 1}
              onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
              className="p-1.5 rounded disabled:opacity-30"
              style={{ background: "#0E1522", border: "1px solid #1A2230", color: "#D6DEE6" }}
            >
              <ChevronLeft size={13} />
            </button>
          </div>
        </div>
      </div>

      {repModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4" style={{ background: "rgba(5,8,16,0.75)" }}>
          <div className="w-full max-w-sm rounded-2xl border overflow-hidden" style={{ background: "#0D1218", borderColor: "#1A2230" }}>
            <div className="flex items-center justify-between px-5 py-4 border-b" style={{ borderColor: "#1A2230" }}>
              <div className="flex items-center gap-2">
                <Globe size={14} style={{ color: "#3B9CFF" }} />
                <h3 className="text-sm font-medium" style={{ color: "#D6DEE6" }}>IP Reputation</h3>
              </div>
              <button onClick={() => setRepModal(null)} style={{ color: "#5B6B7F" }}><X size={16} /></button>
            </div>
            <div className="p-5 text-xs">
              <p className="mono mb-4" style={{ color: "#5B6B7F" }}>{repModal.ip}</p>

              {repModal.loading && (
                <div className="flex flex-col items-center gap-3 py-8" style={{ color: "#5B6B7F" }}>
                  <Loader2 size={20} className="animate-spin" />
                  <span className="mono">Checking AbuseIPDB...</span>
                </div>
              )}

              {!repModal.loading && repModal.result && !repModal.result.ok && (
                <div className="px-3 py-2 rounded-lg mono" style={{ background: "#2A0E14", color: "#FF4D6D" }}>
                  {repModal.result.error}
                </div>
              )}

              {!repModal.loading && repModal.result?.ok && repModal.result.skipped && (
                <div style={{ color: "#5B6B7F" }}>{repModal.result.reason}</div>
              )}

              {!repModal.loading && repModal.result?.ok && !repModal.result.skipped && (
                <div className="space-y-3">
                  <div className="flex items-center justify-between">
                    <span style={{ color: "#5B6B7F" }}>Abuse confidence score</span>
                    <span className="mono font-semibold" style={{
                      color: (repModal.result.abuse_score || 0) >= 50 ? "#FF4D6D" : (repModal.result.abuse_score || 0) >= 10 ? "#FBBF24" : "#3ECF8E",
                    }}>
                      {repModal.result.abuse_score ?? 0}%
                    </span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span style={{ color: "#5B6B7F" }}>Total reports (90d)</span>
                    <span className="mono" style={{ color: "#D6DEE6" }}>{repModal.result.total_reports ?? "—"}</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span style={{ color: "#5B6B7F" }}>Country</span>
                    <span className="mono" style={{ color: "#D6DEE6" }}>{repModal.result.country || "—"}</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span style={{ color: "#5B6B7F" }}>ISP</span>
                    <span className="mono" style={{ color: "#D6DEE6" }}>{repModal.result.isp || "—"}</span>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
