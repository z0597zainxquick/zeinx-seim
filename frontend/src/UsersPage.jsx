import React, { useState, useEffect, useCallback } from "react";
import { User, Shield, Circle } from "lucide-react";

const API_BASE = "http://localhost:8000";
const POLL_INTERVAL_MS = 8000;

const tierColor = (tier) => ({
  critical: "#FF4D6D", high: "#FBBF24", medium: "#3B9CFF", low: "#3ECF8E",
}[tier] || "#5B6B7F");

const privilegeColor = (p) => ({
  Root: "#FF4D6D", Admin: "#FBBF24", Standard: "#3B9CFF",
}[p] || "#5B6B7F");

export default function UsersPage({ token, onLogout }) {
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [expanded, setExpanded] = useState(null); // username | null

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

  const loadUsers = useCallback(async () => {
    try {
      const data = await authedFetch("/api/users/behavior");
      setUsers(data);
      setError(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [authedFetch]);

  useEffect(() => {
    loadUsers();
    const iv = setInterval(loadUsers, POLL_INTERVAL_MS);
    return () => clearInterval(iv);
  }, [loadUsers]);

  return (
    <div className="p-5 sm:p-6 space-y-5">
      <div>
        <h2 className="text-lg font-semibold" style={{ color: "#D6DEE6" }}>Users — Behavior Analytics</h2>
        <p className="text-xs mt-0.5" style={{ color: "#5B6B7F" }}>
          {users.length} observed username{users.length !== 1 ? "s" : ""} · derived from system login activity
        </p>
      </div>

      {error && (
        <div className="text-xs mono px-3 py-2 rounded-lg" style={{ background: "#2A0E14", color: "#FF4D6D" }}>{error}</div>
      )}

      <div className="rounded-xl border overflow-hidden" style={{ background: "#0D1218", borderColor: "#1A2230" }}>
        <table className="w-full text-xs">
          <thead>
            <tr className="border-b" style={{ borderColor: "#1A2230" }}>
              {["Username", "Privilege", "Status", "Last Seen", "Risk Score"].map((h) => (
                <th key={h} className="text-left px-4 py-3 font-medium" style={{ color: "#5B6B7F" }}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {!loading && users.length === 0 && (
              <tr><td colSpan={5} className="text-center py-8" style={{ color: "#4B5A68" }}>No login activity observed yet</td></tr>
            )}
            {users.map((u) => (
              <React.Fragment key={u.username}>
                <tr
                  className="border-b cursor-pointer"
                  style={{ borderColor: "#12181F" }}
                  onClick={() => setExpanded(expanded === u.username ? null : u.username)}
                >
                  <td className="px-4 py-3 flex items-center gap-2" style={{ color: "#D6DEE6" }}>
                    <User size={13} style={{ color: "#3B9CFF" }} />
                    <span className="mono">{u.username}</span>
                  </td>
                  <td className="px-4 py-3">
                    <span className="mono px-1.5 py-0.5 rounded inline-flex items-center gap-1.5" style={{
                      color: privilegeColor(u.privilege), background: privilegeColor(u.privilege) + "1A", fontSize: 10,
                    }}>
                      <Shield size={9} /> {u.privilege}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <span className="mono px-1.5 py-0.5 rounded inline-flex items-center gap-1.5" style={{
                      color: u.status === "Active" ? "#3ECF8E" : "#5B6B7F",
                      background: (u.status === "Active" ? "#3ECF8E" : "#5B6B7F") + "1A",
                      fontSize: 10,
                    }}>
                      <Circle size={6} fill="currentColor" stroke="none" />
                      {u.status}
                    </span>
                  </td>
                  <td className="px-4 py-3 mono" style={{ color: "#5B6B7F" }}>
                    {u.last_seen ? new Date(u.last_seen).toLocaleString("en-US", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "—"}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <div className="w-16 h-1.5 rounded-full" style={{ background: "#131C24" }}>
                        <div className="h-1.5 rounded-full" style={{ width: `${u.risk_score}%`, background: tierColor(u.risk_tier) }} />
                      </div>
                      <span className="mono" style={{ color: tierColor(u.risk_tier) }}>{u.risk_score}</span>
                    </div>
                  </td>
                </tr>
                {expanded === u.username && (
                  <tr style={{ background: "#0A0E17" }}>
                    <td colSpan={5} className="px-4 py-3">
                      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-[11px]">
                        <div>
                          <span style={{ color: "#5B6B7F" }}>Failed logins</span>
                          <div className="mono" style={{ color: "#FF4D6D" }}>{u.failed_logins}</div>
                        </div>
                        <div>
                          <span style={{ color: "#5B6B7F" }}>Successful logins</span>
                          <div className="mono" style={{ color: "#3ECF8E" }}>{u.successful_logins}</div>
                        </div>
                        <div>
                          <span style={{ color: "#5B6B7F" }}>Invalid user attempts</span>
                          <div className="mono" style={{ color: "#FBBF24" }}>{u.invalid_attempts}</div>
                        </div>
                        <div>
                          <span style={{ color: "#5B6B7F" }}>Sudo commands</span>
                          <div className="mono" style={{ color: "#3B9CFF" }}>{u.sudo_commands}</div>
                        </div>
                      </div>
                    </td>
                  </tr>
                )}
              </React.Fragment>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
