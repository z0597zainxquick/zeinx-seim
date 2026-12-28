import React, { useState, useEffect, useMemo, useCallback } from "react";
import {
  AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer,
  RadialBarChart, RadialBar, PolarAngleAxis, CartesianGrid,
} from "recharts";
import {
  ShieldAlert, Server, Activity, Terminal, Search, Bell,
  ChevronLeft, Circle, Wifi, HardDrive, Users, Clock, LogOut,
} from "lucide-react";
import AlertsPage from "./AlertsPage";
import AssetsPage from "./AssetsPage";
import RulesPage from "./RulesPage";
import UsersPage from "./UsersPage";
import LogSourcesPage from "./LogSourcesPage";

const API_BASE = "http://localhost:8000";
const POLL_INTERVAL_MS = 5000;

const SEVERITIES = [
  { key: "critical", label: "Critical", color: "#FF4D6D" },
  { key: "high", label: "High", color: "#FBBF24" },
  { key: "medium", label: "Medium", color: "#3B9CFF" },
  { key: "low", label: "Low", color: "#5B6B7F" },
];

const sevColor = (k) => SEVERITIES.find((s) => s.key === k)?.color || "#5B6B7F";
const sevLabel = (k) => SEVERITIES.find((s) => s.key === k)?.label || k;

const NAV_ITEMS = [
  { key: "overview", icon: Activity, label: "Overview" },
  { key: "alerts", icon: ShieldAlert, label: "Alerts" },
  { key: "assets", icon: Server, label: "Assets" },
  { key: "rules", icon: Terminal, label: "Detection Rules" },
  { key: "users", icon: Users, label: "Users" },
  { key: "sources", icon: HardDrive, label: "Log Sources" },
];

export default function SiemDashboard({ token, onLogout }) {
  const [page, setPage] = useState("overview");
  const [alerts, setAlerts] = useState([]);
  const [stats, setStats] = useState({ severity_counts: {}, timeline: [], top_hosts: [] });
  const [pulse, setPulse] = useState(false);
  const [filter, setFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [connectionError, setConnectionError] = useState(null);

  const authedFetch = useCallback(
    async (path) => {
      const res = await fetch(`${API_BASE}${path}`, {
        headers: { Authorization: `Bearer ${token}` },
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

  const loadData = useCallback(async () => {
    try {
      const severityParam = filter !== "all" ? `?severity=${filter}` : "";
      const [alertsData, statsData] = await Promise.all([
        authedFetch(`/api/alerts/recent${severityParam}`),
        authedFetch(`/api/stats/overview`),
      ]);
      setAlerts((prev) => {
        if (prev.length && alertsData.length && prev[0]?.id !== alertsData[0]?.id) {
          setPulse(true);
          setTimeout(() => setPulse(false), 600);
        }
        return alertsData;
      });
      setStats(statsData);
      setConnectionError(null);
    } catch (err) {
      setConnectionError(err.message === "Failed to fetch" ? "Can't reach the ZEINX API" : err.message);
    }
  }, [authedFetch, filter]);

  useEffect(() => {
    if (page !== "overview") return;
    loadData();
    const iv = setInterval(loadData, POLL_INTERVAL_MS);
    return () => clearInterval(iv);
  }, [loadData, page]);

  const counts = {
    critical: stats.severity_counts?.critical || 0,
    high: stats.severity_counts?.high || 0,
    medium: stats.severity_counts?.medium || 0,
    low: stats.severity_counts?.low || 0,
  };

  const radial = SEVERITIES.map((s) => ({ name: s.label, value: counts[s.key], fill: s.color }));

  const filtered = useMemo(() => {
    if (!query) return alerts;
    const q = query.toLowerCase();
    return alerts.filter((a) =>
      `${a.hostname || ""} ${a.message || ""} ${a.source_ip || ""}`.toLowerCase().includes(q)
    );
  }, [alerts, query]);

  const topHosts = stats.top_hosts || [];
  const maxHostCount = topHosts.length ? topHosts[0].n : 1;

  return (
    <div className="min-h-screen w-full" style={{ background: "#050810", color: "#C9D6DD", fontFamily: "'Inter', sans-serif" }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;700&display=swap');
        .mono { font-family: 'JetBrains Mono', monospace; }
        .scanline { position: relative; overflow: hidden; }
        .scanline::after {
          content: '';
          position: absolute; inset: 0;
          background: linear-gradient(180deg, transparent 0%, rgba(59,156,255,0.05) 50%, transparent 100%);
          animation: scan 4s linear infinite;
        }
        @keyframes scan { 0% { transform: translateY(-100%); } 100% { transform: translateY(100%); } }
        @keyframes pulseGlow { 0%,100% { box-shadow: 0 0 0 0 rgba(59,156,255,0.5); } 50% { box-shadow: 0 0 0 6px rgba(59,156,255,0); } }
        .pulse-dot { animation: pulseGlow 1.5s ease-out; }
        .ekg-path { stroke-dasharray: 800; stroke-dashoffset: 800; animation: draw 3s linear infinite; }
        @keyframes draw { to { stroke-dashoffset: 0; } }
        ::-webkit-scrollbar { width: 6px; height: 6px; }
        ::-webkit-scrollbar-thumb { background: #1A2230; border-radius: 3px; }
      `}</style>

      <div className="border-b" style={{ borderColor: "#1A2230", background: "#080B14" }}>
        <div className="flex items-center justify-between px-6 py-3">
          <div className="flex items-center gap-3">
            <svg width="30" height="30" viewBox="0 0 100 100">
              <defs>
                <linearGradient id="shieldGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#E9EEF3" />
                  <stop offset="100%" stopColor="#8A97A6" />
                </linearGradient>
              </defs>
              <path d="M50 4 L92 20 L92 48 C92 74 74 90 50 98 C26 90 8 74 8 48 L8 20 Z"
                fill="none" stroke="url(#shieldGrad)" strokeWidth="4" />
              <path d="M50 12 L84 25 L84 48 C84 68 70 81 50 88 C30 81 16 68 16 48 L16 25 Z"
                fill="none" stroke="#3B9CFF" strokeWidth="1.2" opacity="0.7" />
              <text x="50" y="63" textAnchor="middle" fontFamily="'JetBrains Mono', monospace"
                fontWeight="700" fontSize="42" fill="#E9EEF3">Z</text>
            </svg>
            <div className="leading-tight">
              <div className="mono text-sm tracking-widest font-semibold" style={{ color: "#D6DEE6" }}>
                ZEIN<span style={{ color: "#3B9CFF" }}>X</span> <span style={{ color: "#3B9CFF" }}>CYBER</span>
              </div>
              <div className="text-[9px] tracking-[0.2em]" style={{ color: "#5B6B7F" }}>MONITOR · DETECT · PROTECT</div>
            </div>
          </div>
          <svg width="220" height="28" viewBox="0 0 220 28" className="hidden sm:block">
            <path className="ekg-path" d="M0,14 L40,14 L48,4 L56,24 L64,14 L90,14 L98,8 L106,20 L114,14 L220,14"
              fill="none" stroke="#3B9CFF" strokeWidth="1.5" />
          </svg>
          <div className="flex items-center gap-4 mono text-xs" style={{ color: "#5B6B7F" }}>
            <span className="flex items-center gap-1" style={{ color: connectionError ? "#FF4D6D" : "#5B6B7F" }}>
              <Wifi size={13} /> {connectionError ? "Offline" : "Online"}
            </span>
            <span className="flex items-center gap-1"><Clock size={13} /> {new Date().toLocaleDateString("en-US")}</span>
            <Bell size={15} style={{ color: "#D6DEE6" }} />
            <button onClick={onLogout} className="flex items-center gap-1 hover:text-white transition-colors" style={{ color: "#5B6B7F" }}>
              <LogOut size={14} />
            </button>
          </div>
        </div>
      </div>

      {connectionError && page === "overview" && (
        <div className="px-6 py-2 text-xs mono text-center" style={{ background: "#2A0E14", color: "#FF4D6D" }}>
          {connectionError} — retrying every {POLL_INTERVAL_MS / 1000}s
        </div>
      )}

      <div className="flex">
        <aside className="w-56 shrink-0 border-r hidden md:flex flex-col py-6 px-3 gap-1" style={{ borderColor: "#1A2230" }}>
          {NAV_ITEMS.map((item) => (
            <button
              key={item.key}
              onClick={() => setPage(item.key)}
              className="flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm text-left transition-colors"
              style={{
                background: page === item.key ? "#0E1522" : "transparent",
                color: page === item.key ? "#3B9CFF" : "#8A99A8",
                borderLeft: page === item.key ? "2px solid #3B9CFF" : "2px solid transparent",
              }}
            >
              <item.icon size={16} />
              {item.label}
            </button>
          ))}
        </aside>

        {page === "alerts" ? (
          <div className="flex-1">
            <AlertsPage token={token} onLogout={onLogout} />
          </div>
        ) : page === "assets" ? (
          <div className="flex-1">
            <AssetsPage token={token} onLogout={onLogout} />
          </div>
        ) : page === "rules" ? (
          <div className="flex-1">
            <RulesPage token={token} onLogout={onLogout} />
          </div>
        ) : page === "users" ? (
          <div className="flex-1">
            <UsersPage token={token} onLogout={onLogout} />
          </div>
        ) : page === "sources" ? (
          <div className="flex-1">
            <LogSourcesPage token={token} onLogout={onLogout} />
          </div>
        ) : page !== "overview" ? (
          <div className="flex-1 p-6 flex items-center justify-center">
            <span className="text-sm" style={{ color: "#5B6B7F" }}>This section is coming soon.</span>
          </div>
        ) : (
        <main className="flex-1 p-5 sm:p-6 space-y-5 max-w-[1400px]">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            {SEVERITIES.map((s) => (
              <div key={s.key} className="rounded-xl p-4 border" style={{ background: "#0D1218", borderColor: "#1A2230" }}>
                <div className="flex items-center justify-between mb-2">
                  <span className="text-xs" style={{ color: "#5B6B7F" }}>{s.label}</span>
                  <Circle size={8} fill={s.color} stroke="none" />
                </div>
                <div className="mono text-2xl font-semibold" style={{ color: s.color }}>{counts[s.key]}</div>
                <div className="text-[11px] mt-1" style={{ color: "#4B5A68" }}>Open alerts</div>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            <div className="lg:col-span-2 rounded-xl p-5 border scanline" style={{ background: "#0D1218", borderColor: "#1A2230" }}>
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-sm font-medium" style={{ color: "#D6DEE6" }}>Events & Threats Over Time</h3>
                <span className="mono text-[11px]" style={{ color: "#5B6B7F" }}>Last 30 min</span>
              </div>
              <ResponsiveContainer width="100%" height={220}>
                <AreaChart data={stats.timeline || []}>
                  <defs>
                    <linearGradient id="ev" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#3B9CFF" stopOpacity={0.35} />
                      <stop offset="100%" stopColor="#3B9CFF" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="th" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#FF4D6D" stopOpacity={0.4} />
                      <stop offset="100%" stopColor="#FF4D6D" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1A2230" vertical={false} />
                  <XAxis dataKey="t" tick={{ fill: "#5B6B7F", fontSize: 10 }} axisLine={{ stroke: "#1A2230" }} tickLine={false} />
                  <YAxis tick={{ fill: "#5B6B7F", fontSize: 10 }} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={{ background: "#0E1522", border: "1px solid #1A2230", borderRadius: 8, fontSize: 12 }} labelStyle={{ color: "#D6DEE6" }} />
                  <Area type="monotone" dataKey="events" stroke="#3B9CFF" fill="url(#ev)" strokeWidth={2} name="Events" />
                  <Area type="monotone" dataKey="threats" stroke="#FF4D6D" fill="url(#th)" strokeWidth={2} name="Threats" />
                </AreaChart>
              </ResponsiveContainer>
            </div>

            <div className="rounded-xl p-5 border" style={{ background: "#0D1218", borderColor: "#1A2230" }}>
              <h3 className="text-sm font-medium mb-1" style={{ color: "#D6DEE6" }}>Severity Breakdown</h3>
              <ResponsiveContainer width="100%" height={200}>
                <RadialBarChart innerRadius="30%" outerRadius="100%" data={radial} startAngle={90} endAngle={-270}>
                  <PolarAngleAxis type="number" domain={[0, Math.max(4, ...radial.map((r) => r.value))]} angleAxisId={0} tick={false} />
                  <RadialBar background={{ fill: "#131C24" }} dataKey="value" cornerRadius={4} />
                </RadialBarChart>
              </ResponsiveContainer>
              <div className="space-y-1.5 -mt-2">
                {SEVERITIES.map((s) => (
                  <div key={s.key} className="flex items-center justify-between text-xs">
                    <span className="flex items-center gap-2" style={{ color: "#8A99A8" }}>
                      <Circle size={7} fill={s.color} stroke="none" /> {s.label}
                    </span>
                    <span className="mono" style={{ color: s.color }}>{counts[s.key]}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            <div className="lg:col-span-2 rounded-xl border overflow-hidden" style={{ background: "#0D1218", borderColor: "#1A2230" }}>
              <div className="p-4 border-b flex flex-col sm:flex-row gap-3 sm:items-center sm:justify-between" style={{ borderColor: "#1A2230" }}>
                <h3 className="text-sm font-medium" style={{ color: "#D6DEE6" }}>Live Alert Stream</h3>
                <div className="flex items-center gap-2">
                  <div className="flex items-center gap-2 rounded-lg px-2.5 py-1.5" style={{ background: "#0E1522", border: "1px solid #1A2230" }}>
                    <Search size={13} style={{ color: "#5B6B7F" }} />
                    <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search host or message..."
                      className="bg-transparent outline-none text-xs w-36" style={{ color: "#D6DEE6" }} />
                  </div>
                  <select value={filter} onChange={(e) => setFilter(e.target.value)}
                    className="text-xs rounded-lg px-2 py-1.5 outline-none mono"
                    style={{ background: "#0E1522", border: "1px solid #1A2230", color: "#D6DEE6" }}>
                    <option value="all">All</option>
                    {SEVERITIES.map((s) => <option key={s.key} value={s.key}>{s.label}</option>)}
                  </select>
                </div>
              </div>
              <div className="max-h-[340px] overflow-y-auto">
                {filtered.length === 0 && (
                  <div className="p-6 text-center text-xs" style={{ color: "#4B5A68" }}>
                    {connectionError ? "No connection to the backend yet" : "No alerts yet — waiting for detections"}
                  </div>
                )}
                {filtered.map((a) => (
                  <div key={a.id} className="flex items-center gap-3 px-4 py-2.5 border-b text-xs" style={{ borderColor: "#12181F" }}>
                    <Circle size={7} fill={sevColor(a.severity)} stroke="none" className="shrink-0" />
                    <span className="mono w-16 shrink-0" style={{ color: "#4B5A68" }}>
                      {new Date(a.created_at).toLocaleTimeString("en-US", { hour: "2-digit", minute: "2-digit", second: "2-digit" })}
                    </span>
                    <span className="mono shrink-0 px-1.5 py-0.5 rounded" style={{ color: sevColor(a.severity), background: sevColor(a.severity) + "1A", fontSize: 10 }}>
                      {sevLabel(a.severity)}
                    </span>
                    <span className="flex-1 truncate" style={{ color: "#D6DEE6" }}>{a.message}</span>
                    <span className="mono shrink-0 hidden sm:inline" style={{ color: "#5B6B7F" }}>{a.hostname || "—"}</span>
                    <ChevronLeft size={13} style={{ color: "#3A4650" }} className="shrink-0" />
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-xl p-5 border" style={{ background: "#0D1218", borderColor: "#1A2230" }}>
              <h3 className="text-sm font-medium mb-4" style={{ color: "#D6DEE6" }}>Top Alerting Hosts</h3>
              <div className="space-y-3">
                {topHosts.length === 0 && (
                  <div className="text-xs" style={{ color: "#4B5A68" }}>No alerts in the last 24h</div>
                )}
                {topHosts.map((h, i) => (
                  <div key={h.hostname} className="flex items-center gap-3">
                    <span className="mono text-[11px] w-4" style={{ color: "#4B5A68" }}>{i + 1}</span>
                    <div className="flex-1">
                      <div className="flex items-center justify-between text-xs mb-1">
                        <span className="mono truncate" style={{ color: "#D6DEE6" }}>{h.hostname}</span>
                        <span className="mono" style={{ color: "#3B9CFF" }}>{h.n}</span>
                      </div>
                      <div className="h-1 rounded-full" style={{ background: "#131C24" }}>
                        <div className="h-1 rounded-full" style={{ width: `${(h.n / maxHostCount) * 100}%`, background: "#3B9CFF" }} />
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </main>
        )}
      </div>
    </div>
  );
}
