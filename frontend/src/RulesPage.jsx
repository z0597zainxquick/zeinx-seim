import React, { useState, useEffect, useCallback } from "react";
import { Terminal, Plus, X, Trash2, Circle } from "lucide-react";

const API_BASE = "http://localhost:8000";

const SEVERITIES = [
  { key: "critical", label: "Critical", color: "#FF4D6D" },
  { key: "high", label: "High", color: "#FBBF24" },
  { key: "medium", label: "Medium", color: "#3B9CFF" },
  { key: "low", label: "Low", color: "#5B6B7F" },
];

const sevColor = (k) => SEVERITIES.find((s) => s.key === k)?.color || "#5B6B7F";

const emptyForm = {
  name: "", description: "", severity: "medium", condition_pattern: "",
  threshold_count: "", threshold_window_seconds: "",
};

export default function RulesPage({ token, onLogout }) {
  const [rules, setRules] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [editing, setEditing] = useState(null); // rule object | 'new' | null
  const [form, setForm] = useState(emptyForm);
  const [saving, setSaving] = useState(false);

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
      return res.status === 204 ? null : res.json();
    },
    [token, onLogout]
  );

  const loadRules = useCallback(async () => {
    setLoading(true);
    try {
      const data = await authedFetch("/api/rules");
      setRules(data);
      setError(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [authedFetch]);

  useEffect(() => { loadRules(); }, [loadRules]);

  const toggleEnabled = async (rule) => {
    try {
      await authedFetch(`/api/rules/${rule.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ is_enabled: !rule.is_enabled }),
      });
      loadRules();
    } catch (err) {
      setError(err.message);
    }
  };

  const openEdit = (rule) => {
    setEditing(rule);
    setForm({
      name: rule.name,
      description: rule.description || "",
      severity: rule.severity,
      condition_pattern: rule.condition_pattern || "",
      threshold_count: rule.threshold_count ?? "",
      threshold_window_seconds: rule.threshold_window_seconds ?? "",
    });
  };

  const openNew = () => {
    setEditing("new");
    setForm(emptyForm);
  };

  const closeModal = () => {
    setEditing(null);
    setForm(emptyForm);
  };

  const saveForm = async () => {
    setSaving(true);
    try {
      const payload = {
        name: form.name,
        description: form.description,
        severity: form.severity,
        condition_pattern: form.condition_pattern,
        threshold_count: form.threshold_count === "" ? null : Number(form.threshold_count),
        threshold_window_seconds: form.threshold_window_seconds === "" ? null : Number(form.threshold_window_seconds),
      };
      if (editing === "new") {
        await authedFetch("/api/rules", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
      } else {
        await authedFetch(`/api/rules/${editing.id}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
      }
      closeModal();
      loadRules();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  const deleteRule = async (rule) => {
    if (!window.confirm(`Delete rule "${rule.name}"? Past alerts it created will keep their record but lose the rule link.`)) return;
    try {
      await authedFetch(`/api/rules/${rule.id}`, { method: "DELETE" });
      loadRules();
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div className="p-5 sm:p-6 space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-lg font-semibold" style={{ color: "#D6DEE6" }}>Detection Rules</h2>
          <p className="text-xs mt-0.5" style={{ color: "#5B6B7F" }}>{rules.length} rule{rules.length !== 1 ? "s" : ""} — changes take effect within one detection cycle (~15s)</p>
        </div>
        <button
          onClick={openNew}
          className="flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs mono"
          style={{ background: "#0E1522", border: "1px solid #1A2230", color: "#3B9CFF" }}
        >
          <Plus size={13} /> New Rule
        </button>
      </div>

      {error && (
        <div className="text-xs mono px-3 py-2 rounded-lg" style={{ background: "#2A0E14", color: "#FF4D6D" }}>{error}</div>
      )}

      <div className="rounded-xl border overflow-hidden" style={{ background: "#0D1218", borderColor: "#1A2230" }}>
        <table className="w-full text-xs">
          <thead>
            <tr className="border-b" style={{ borderColor: "#1A2230" }}>
              {["Rule", "Severity", "Threshold", "Enabled", ""].map((h) => (
                <th key={h} className="text-left px-4 py-3 font-medium" style={{ color: "#5B6B7F" }}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {!loading && rules.length === 0 && (
              <tr><td colSpan={5} className="text-center py-8" style={{ color: "#4B5A68" }}>No rules yet</td></tr>
            )}
            {rules.map((r) => (
              <tr key={r.id} className="border-b" style={{ borderColor: "#12181F" }}>
                <td className="px-4 py-3 cursor-pointer" onClick={() => openEdit(r)}>
                  <div style={{ color: "#D6DEE6" }}>{r.name}</div>
                  {r.description && <div className="text-[11px] mt-0.5" style={{ color: "#5B6B7F" }}>{r.description}</div>}
                </td>
                <td className="px-4 py-3">
                  <span className="mono px-1.5 py-0.5 rounded inline-flex items-center gap-1.5" style={{
                    color: sevColor(r.severity), background: sevColor(r.severity) + "1A", fontSize: 10,
                  }}>
                    <Circle size={6} fill={sevColor(r.severity)} stroke="none" />
                    {r.severity}
                  </span>
                </td>
                <td className="px-4 py-3 mono" style={{ color: "#8A99A8" }}>
                  {r.threshold_count ? `${r.threshold_count} / ${r.threshold_window_seconds}s` : "—"}
                </td>
                <td className="px-4 py-3">
                  <button
                    onClick={() => toggleEnabled(r)}
                    className="relative w-9 h-5 rounded-full transition-colors"
                    style={{ background: r.is_enabled ? "#3B9CFF" : "#1A2230" }}
                  >
                    <span
                      className="absolute top-0.5 w-4 h-4 rounded-full transition-transform"
                      style={{ background: "#D6DEE6", transform: r.is_enabled ? "translateX(18px)" : "translateX(2px)" }}
                    />
                  </button>
                </td>
                <td className="px-4 py-3">
                  <button onClick={() => deleteRule(r)} className="p-1.5 rounded" style={{ background: "#0E1522", border: "1px solid #1A2230", color: "#FF4D6D" }}>
                    <Trash2 size={12} />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {editing && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4" style={{ background: "rgba(5,8,16,0.75)" }}>
          <div className="w-full max-w-md rounded-2xl border overflow-hidden" style={{ background: "#0D1218", borderColor: "#1A2230" }}>
            <div className="flex items-center justify-between px-5 py-4 border-b" style={{ borderColor: "#1A2230" }}>
              <div className="flex items-center gap-2">
                <Terminal size={14} style={{ color: "#3B9CFF" }} />
                <h3 className="text-sm font-medium" style={{ color: "#D6DEE6" }}>
                  {editing === "new" ? "New Rule" : "Edit Rule"}
                </h3>
              </div>
              <button onClick={closeModal} style={{ color: "#5B6B7F" }}><X size={16} /></button>
            </div>

            <div className="p-5 space-y-3 text-xs max-h-[70vh] overflow-y-auto">
              <div>
                <label className="block mb-1" style={{ color: "#5B6B7F" }}>Name</label>
                <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })}
                  className="w-full rounded-lg px-3 py-2 outline-none mono" style={{ background: "#0A0E17", border: "1px solid #1A2230", color: "#D6DEE6" }} />
              </div>
              <div>
                <label className="block mb-1" style={{ color: "#5B6B7F" }}>Description</label>
                <textarea value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} rows={2}
                  className="w-full rounded-lg px-3 py-2 outline-none" style={{ background: "#0A0E17", border: "1px solid #1A2230", color: "#D6DEE6" }} />
              </div>
              <div>
                <label className="block mb-1" style={{ color: "#5B6B7F" }}>Severity</label>
                <select value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}
                  className="w-full rounded-lg px-3 py-2 outline-none mono" style={{ background: "#0A0E17", border: "1px solid #1A2230", color: "#D6DEE6" }}>
                  {SEVERITIES.map((s) => <option key={s.key} value={s.key}>{s.label}</option>)}
                </select>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block mb-1" style={{ color: "#5B6B7F" }}>Threshold count</label>
                  <input type="number" value={form.threshold_count} onChange={(e) => setForm({ ...form, threshold_count: e.target.value })}
                    placeholder="e.g. 5" className="w-full rounded-lg px-3 py-2 outline-none mono" style={{ background: "#0A0E17", border: "1px solid #1A2230", color: "#D6DEE6" }} />
                </div>
                <div>
                  <label className="block mb-1" style={{ color: "#5B6B7F" }}>Window (seconds)</label>
                  <input type="number" value={form.threshold_window_seconds} onChange={(e) => setForm({ ...form, threshold_window_seconds: e.target.value })}
                    placeholder="e.g. 60" className="w-full rounded-lg px-3 py-2 outline-none mono" style={{ background: "#0A0E17", border: "1px solid #1A2230", color: "#D6DEE6" }} />
                </div>
              </div>
              <p className="text-[11px]" style={{ color: "#4B5A68" }}>
                Custom rules: set the condition to event:ssh_failed_login, event:ssh_accepted_login, event:ssh_invalid_user, event:sudo_command, or contains:some text. Count and window are optional (default 1 in 60s).
              </p>
              <div>
                <label className="block mb-1" style={{ color: "#5B6B7F" }}>Condition</label>
                <input placeholder="contains:COMMAND=/usr/bin/su" value={form.condition_pattern} onChange={(e) => setForm({ ...form, condition_pattern: e.target.value })}
                  className="w-full rounded-lg px-3 py-2 outline-none mono" style={{ background: "#0A0E17", border: "1px solid #1A2230", color: "#D6DEE6" }} />
              </div>
            </div>

            <div className="flex items-center justify-end gap-2 px-5 py-4 border-t" style={{ borderColor: "#1A2230" }}>
              <button onClick={closeModal} className="px-3 py-2 rounded-lg text-xs" style={{ color: "#5B6B7F" }}>Cancel</button>
              <button
                onClick={saveForm}
                disabled={saving || !form.name}
                className="px-4 py-2 rounded-lg text-xs font-medium disabled:opacity-50"
                style={{ background: "linear-gradient(90deg, #3B9CFF, #2F80FF)", color: "#050810" }}
              >
                {saving ? "Saving..." : "Save"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
