import React, { useState, useEffect, useCallback } from "react";
import { HardDrive, Circle, Wifi, WifiOff } from "lucide-react";

const API_BASE = "http://localhost:8000";
const POLL_INTERVAL_MS = 5000;

const kindColor = (kind) => ({
  File: "#3B9CFF", Network: "#FBBF24", API: "#3ECF8E",
}[kind] || "#5B6B7F");

function timeAgo(seconds) {
  if (seconds == null) return "never";
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  return `${Math.floor(seconds / 3600)}h ago`;
}

export default function LogSourcesPage({ token, onLogout }) {
  const [sources, setSources] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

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

  const loadSources = useCallback(async () => {
    try {
      const data = await authedFetch("/api/log-sources");
      setSources(data);
      setError(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [authedFetch]);

  useEffect(() => {
    loadSources();
    const iv = setInterval(loadSources, POLL_INTERVAL_MS);
    return () => clearInterval(iv);
  }, [loadSources]);

  const activeCount = sources.filter((s) => s.status === "Active").length;

  return (
    <div className="p-5 sm:p-6 space-y-5">
      <div>
        <h2 className="text-lg font-semibold" style={{ color: "#D6DEE6" }}>Log Sources</h2>
        <p className="text-xs mt-0.5" style={{ color: "#5B6B7F" }}>
          {activeCount}/{sources.length} sources active · a source silent for 2+ min triggers a critical alert automatically
        </p>
      </div>

      {error && (
        <div className="text-xs mono px-3 py-2 rounded-lg" style={{ background: "#2A0E14", color: "#FF4D6D" }}>{error}</div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
        {!loading && sources.length === 0 && (
          <div className="col-span-full text-center py-8 text-xs" style={{ color: "#4B5A68" }}>No log sources configured</div>
        )}
        {sources.map((s) => (
          <div key={s.id} className="rounded-xl p-4 border" style={{ background: "#0D1218", borderColor: "#1A2230" }}>
            <div className="flex items-start justify-between mb-3">
              <div className="flex items-center gap-2">
                <HardDrive size={14} style={{ color: kindColor(s.source_kind) }} />
                <span className="text-sm" style={{ color: "#D6DEE6" }}>{s.display_name}</span>
              </div>
              {s.status === "Active" ? (
                <Wifi size={14} style={{ color: "#3ECF8E" }} />
              ) : (
                <WifiOff size={14} style={{ color: "#FF4D6D" }} />
              )}
            </div>

            <div className="flex items-center gap-2 mb-3">
              <span className="mono px-1.5 py-0.5 rounded" style={{
                color: kindColor(s.source_kind), background: kindColor(s.source_kind) + "1A", fontSize: 10,
              }}>
                {s.source_kind}
              </span>
              <span className="mono px-1.5 py-0.5 rounded inline-flex items-center gap-1.5" style={{
                color: s.status === "Active" ? "#3ECF8E" : "#FF4D6D",
                background: (s.status === "Active" ? "#3ECF8E" : "#FF4D6D") + "1A",
                fontSize: 10,
              }}>
                <Circle size={6} fill="currentColor" stroke="none" />
                {s.status}
              </span>
            </div>

            <div className="space-y-1.5 text-xs">
              {s.eps !== null && (
                <div className="flex items-center justify-between">
                  <span style={{ color: "#5B6B7F" }}>Events/sec</span>
                  <span className="mono" style={{ color: "#D6DEE6" }}>{s.eps}</span>
                </div>
              )}
              <div className="flex items-center justify-between">
                <span style={{ color: "#5B6B7F" }}>Last seen</span>
                <span className="mono" style={{ color: "#D6DEE6" }}>{timeAgo(s.seconds_since_last)}</span>
              </div>
              <div className="flex items-center justify-between">
                <span style={{ color: "#5B6B7F" }}>Host</span>
                <span className="mono" style={{ color: "#8A99A8" }}>{s.hostname || "—"}</span>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
