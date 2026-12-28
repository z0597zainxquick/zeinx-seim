import React, { useState, useEffect, useCallback } from "react";
import { Server, Play, X, ShieldAlert, Globe, Loader2, Circle, Wifi } from "lucide-react";

const API_BASE = "http://localhost:8000";

const tierColor = (tier) => ({
  critical: "#FF4D6D", high: "#FBBF24", medium: "#3B9CFF", low: "#3ECF8E",
}[tier] || "#5B6B7F");

export default function AssetsPage({ token, onLogout }) {
  const [hosts, setHosts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [modalHost, setModalHost] = useState(null); // host object or null
  const [assessing, setAssessing] = useState(false);
  const [assessment, setAssessment] = useState(null);
  const [activeTab, setActiveTab] = useState("vulns"); // 'vulns' | 'reputation'
  const [discovering, setDiscovering] = useState(false);
  const [discoverMsg, setDiscoverMsg] = useState(null);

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
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.detail || `Request failed: ${res.status}`);
      }
      return res.json();
    },
    [token, onLogout]
  );

  const loadHosts = useCallback(async () => {
    setLoading(true);
    try {
      const data = await authedFetch("/api/hosts");
      setHosts(data);
      setError(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [authedFetch]);

  useEffect(() => {
    loadHosts();
  }, [loadHosts]);

  const openAssessment = async (host) => {
    setModalHost(host);
    setAssessment(null);
    setActiveTab("vulns");
    setAssessing(true);
    try {
      const result = await authedFetch(`/api/hosts/${host.id}/assess`, { method: "POST" });
      setAssessment(result);
      loadHosts();
    } catch (err) {
      setAssessment({ error: err.message });
    } finally {
      setAssessing(false);
    }
  };

  const closeModal = () => {
    setModalHost(null);
    setAssessment(null);
  };

  const scanNetwork = async () => {
    setDiscovering(true);
    setDiscoverMsg(null);
    try {
      const result = await authedFetch("/api/network/discover", { method: "POST" });
      setDiscoverMsg(`Found ${result.discovered} device(s) on ${result.cidr} — ${result.added} added, ${result.updated} updated.`);
      loadHosts();
    } catch (err) {
      setDiscoverMsg(err.message);
    } finally {
      setDiscovering(false);
    }
  };

  return (
    <div className="p-5 sm:p-6 space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold" style={{ color: "#D6DEE6" }}>Assets</h2>
          <p className="text-xs mt-0.5" style={{ color: "#5B6B7F" }}>{hosts.length} monitored host{hosts.length !== 1 ? "s" : ""}</p>
        </div>
        <button
          onClick={scanNetwork}
          disabled={discovering}
          className="flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs mono self-start disabled:opacity-50"
          style={{ background: "#0E1522", border: "1px solid #1A2230", color: "#3B9CFF" }}
        >
          {discovering ? <Loader2 size={13} className="animate-spin" /> : <Wifi size={13} />}
          {discovering ? "Scanning network..." : "Scan Network"}
        </button>
      </div>

      {discoverMsg && (
        <div className="text-xs mono px-3 py-2 rounded-lg" style={{ background: "#0A1F17", color: "#3ECF8E" }}>
          {discoverMsg}
        </div>
      )}

      {error && (
        <div className="text-xs mono px-3 py-2 rounded-lg" style={{ background: "#2A0E14", color: "#FF4D6D" }}>
          {error}
        </div>
      )}

      <div className="rounded-xl border overflow-hidden" style={{ background: "#0D1218", borderColor: "#1A2230" }}>
        <table className="w-full text-xs">
          <thead>
            <tr className="border-b" style={{ borderColor: "#1A2230" }}>
              {["Host", "IP Address", "OS", "Status", "Risk", "Last Seen", ""].map((h) => (
                <th key={h} className="text-left px-4 py-3 font-medium" style={{ color: "#5B6B7F" }}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {!loading && hosts.length === 0 && (
              <tr><td colSpan={6} className="text-center py-8" style={{ color: "#4B5A68" }}>No hosts on file yet</td></tr>
            )}
            {hosts.map((h) => (
              <tr key={h.id} className="border-b" style={{ borderColor: "#12181F" }}>
                <td className="px-4 py-3 flex items-center gap-2" style={{ color: "#D6DEE6" }}>
                  <Server size={13} style={{ color: "#3B9CFF" }} />
                  {h.hostname}
                </td>
                <td className="px-4 py-3 mono" style={{ color: "#8A99A8" }}>{h.ip_address || "—"}</td>
                <td className="px-4 py-3 mono" style={{ color: "#8A99A8" }}>{h.os_type}</td>
                <td className="px-4 py-3">
                  <span className="mono px-1.5 py-0.5 rounded inline-flex items-center gap-1.5" style={{
                    color: h.status === "active" ? "#3ECF8E" : "#5B6B7F",
                    background: (h.status === "active" ? "#3ECF8E" : "#5B6B7F") + "1A",
                    fontSize: 10,
                  }}>
                    <Circle size={6} fill="currentColor" stroke="none" />
                    {h.status}
                  </span>
                </td>
                <td className="px-4 py-3">
                  {h.latest_risk_score != null ? (
                    <span className="mono px-1.5 py-0.5 rounded" style={{
                      color: tierColor(h.latest_risk_score >= 80 ? "critical" : h.latest_risk_score >= 60 ? "high" : h.latest_risk_score >= 30 ? "medium" : "low"),
                      background: tierColor(h.latest_risk_score >= 80 ? "critical" : h.latest_risk_score >= 60 ? "high" : h.latest_risk_score >= 30 ? "medium" : "low") + "1A",
                      fontSize: 10,
                    }}>
                      {h.latest_risk_score}/100
                    </span>
                  ) : (
                    <span className="text-[11px]" style={{ color: "#4B5A68" }}>not assessed</span>
                  )}
                </td>
                <td className="px-4 py-3 mono" style={{ color: "#5B6B7F" }}>
                  {h.last_seen_at ? new Date(h.last_seen_at).toLocaleString("en-US", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "never"}
                </td>
                <td className="px-4 py-3">
                  <button
                    onClick={() => openAssessment(h)}
                    disabled={!h.ip_address}
                    className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-[11px] mono disabled:opacity-30"
                    style={{ background: "#0E1522", border: "1px solid #1A2230", color: "#3B9CFF" }}
                  >
                    <Play size={11} /> Run Security Assessment
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* ---------------------------------------------------------- modal --- */}
      {modalHost && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4" style={{ background: "rgba(5,8,16,0.75)" }}>
          <div className="w-full max-w-2xl rounded-2xl border overflow-hidden" style={{ background: "#0D1218", borderColor: "#1A2230" }}>
            <div className="flex items-center justify-between px-5 py-4 border-b" style={{ borderColor: "#1A2230" }}>
              <div>
                <h3 className="text-sm font-medium" style={{ color: "#D6DEE6" }}>Security Assessment — {modalHost.hostname}</h3>
                <p className="text-[11px] mono mt-0.5" style={{ color: "#5B6B7F" }}>{modalHost.ip_address}</p>
              </div>
              <button onClick={closeModal} style={{ color: "#5B6B7F" }}><X size={18} /></button>
            </div>

            {/* tabs */}
            <div className="flex border-b" style={{ borderColor: "#1A2230" }}>
              {[
                { key: "vulns", label: "Vulnerabilities", icon: ShieldAlert },
                { key: "reputation", label: "IP Reputation", icon: Globe },
              ].map((t) => (
                <button
                  key={t.key}
                  onClick={() => setActiveTab(t.key)}
                  className="flex items-center gap-2 px-4 py-2.5 text-xs"
                  style={{
                    color: activeTab === t.key ? "#3B9CFF" : "#5B6B7F",
                    borderBottom: activeTab === t.key ? "2px solid #3B9CFF" : "2px solid transparent",
                  }}
                >
                  <t.icon size={13} /> {t.label}
                </button>
              ))}
            </div>

            <div className="p-5 min-h-[240px] max-h-[420px] overflow-y-auto">
              {assessing && (
                <div className="flex flex-col items-center justify-center gap-3 py-16" style={{ color: "#5B6B7F" }}>
                  <Loader2 size={22} className="animate-spin" />
                  <span className="text-xs mono">Scanning {modalHost.ip_address}...</span>
                </div>
              )}

              {!assessing && assessment && !assessment.error && (
                <div className="flex items-center justify-between px-3 py-2.5 rounded-lg mb-4" style={{ background: "#0A0E17", border: "1px solid #1A2230" }}>
                  <span className="text-xs" style={{ color: "#5B6B7F" }}>Overall risk score</span>
                  <span className="mono text-sm font-semibold" style={{ color: tierColor(assessment.risk?.tier) }}>
                    {assessment.risk?.score}/100 · {assessment.risk?.tier}
                  </span>
                </div>
              )}

              {!assessing && assessment?.error && (
                <div className="text-xs mono px-3 py-2 rounded-lg" style={{ background: "#2A0E14", color: "#FF4D6D" }}>
                  {assessment.error}
                </div>
              )}

              {!assessing && assessment && !assessment.error && activeTab === "vulns" && (
                <VulnTab result={assessment.port_scan} />
              )}
              {!assessing && assessment && !assessment.error && activeTab === "reputation" && (
                <ReputationTab result={assessment.reputation} />
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function VulnTab({ result }) {
  if (!result?.ok) {
    return (
      <div className="text-xs mono px-3 py-2 rounded-lg" style={{ background: "#2A0E14", color: "#FF4D6D" }}>
        {result?.error || "Scan did not return a result."}
      </div>
    );
  }
  if (result.open_ports.length === 0) {
    return <div className="text-xs" style={{ color: "#5B6B7F" }}>No open ports found in the fast scan (top ~100 ports).</div>;
  }
  return (
    <table className="w-full text-xs">
      <thead>
        <tr style={{ color: "#5B6B7F" }}>
          <th className="text-left pb-2">Port</th>
          <th className="text-left pb-2">Protocol</th>
          <th className="text-left pb-2">State</th>
          <th className="text-left pb-2">Service</th>
        </tr>
      </thead>
      <tbody>
        {result.open_ports.map((p, i) => (
          <tr key={i} className="border-t" style={{ borderColor: "#12181F" }}>
            <td className="py-2 mono" style={{ color: "#D6DEE6" }}>{p.port}</td>
            <td className="py-2 mono" style={{ color: "#8A99A8" }}>{p.protocol}</td>
            <td className="py-2 mono" style={{ color: p.state === "open" ? "#FBBF24" : "#5B6B7F" }}>{p.state}</td>
            <td className="py-2 mono" style={{ color: "#8A99A8" }}>{p.service}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function ReputationTab({ result }) {
  if (!result?.ok) {
    return (
      <div className="text-xs mono px-3 py-2 rounded-lg" style={{ background: "#2A0E14", color: "#FF4D6D" }}>
        {result?.error || "Reputation lookup did not return a result."}
      </div>
    );
  }
  if (result.skipped) {
    return <div className="text-xs" style={{ color: "#5B6B7F" }}>{result.reason}</div>;
  }
  const score = result.abuse_score ?? 0;
  const scoreColor = score >= 50 ? "#FF4D6D" : score >= 10 ? "#FBBF24" : "#3ECF8E";
  return (
    <div className="space-y-3 text-xs">
      <div className="flex items-center justify-between">
        <span style={{ color: "#5B6B7F" }}>Abuse confidence score</span>
        <span className="mono font-semibold" style={{ color: scoreColor }}>{score}%</span>
      </div>
      <div className="flex items-center justify-between">
        <span style={{ color: "#5B6B7F" }}>Total reports (last 90 days)</span>
        <span className="mono" style={{ color: "#D6DEE6" }}>{result.total_reports ?? "—"}</span>
      </div>
      <div className="flex items-center justify-between">
        <span style={{ color: "#5B6B7F" }}>Country</span>
        <span className="mono" style={{ color: "#D6DEE6" }}>{result.country || "—"}</span>
      </div>
      <div className="flex items-center justify-between">
        <span style={{ color: "#5B6B7F" }}>ISP</span>
        <span className="mono" style={{ color: "#D6DEE6" }}>{result.isp || "—"}</span>
      </div>
    </div>
  );
}
