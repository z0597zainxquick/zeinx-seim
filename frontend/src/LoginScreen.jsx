import React, { useState } from "react";
import { Lock, User, Eye, EyeOff, ShieldCheck } from "lucide-react";

const API_BASE = "http://localhost:8000";

export default function LoginScreen({ onSuccess }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPass, setShowPass] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    if (!username.trim() || !password.trim()) {
      setError("Please enter both username and password.");
      return;
    }
    setLoading(true);
    try {
      const body = new URLSearchParams();
      body.append("username", username.trim());
      body.append("password", password);

      const res = await fetch(`${API_BASE}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body,
      });

      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.detail || "Login failed");
      }

      const data = await res.json();
      onSuccess?.(data.access_token);
    } catch (err) {
      setError(
        err.message === "Failed to fetch"
          ? "Can't reach the ZEINX API — is the backend running on port 8000?"
          : err.message
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      className="min-h-screen w-full flex items-center justify-center px-4"
      style={{ background: "#050810", color: "#C9D6DD", fontFamily: "'Inter', sans-serif" }}
    >
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;700&display=swap');
        .mono { font-family: 'JetBrains Mono', monospace; }
        .login-grid {
          background-image:
            linear-gradient(rgba(59,156,255,0.06) 1px, transparent 1px),
            linear-gradient(90deg, rgba(59,156,255,0.06) 1px, transparent 1px);
          background-size: 34px 34px;
        }
        .glow-ring {
          box-shadow: 0 0 0 1px rgba(59,156,255,0.15), 0 20px 60px -10px rgba(59,156,255,0.25);
        }
        .field:focus-within {
          border-color: #3B9CFF !important;
          box-shadow: 0 0 0 3px rgba(59,156,255,0.15);
        }
        @keyframes floatShield { 0%,100% { transform: translateY(0); } 50% { transform: translateY(-6px); } }
        .shield-float { animation: floatShield 4s ease-in-out infinite; }
      `}</style>

      <div className="absolute inset-0 login-grid pointer-events-none" />
      <div
        className="absolute inset-0 pointer-events-none"
        style={{ background: "radial-gradient(600px circle at 50% 20%, rgba(59,156,255,0.08), transparent 60%)" }}
      />

      <div className="relative w-full max-w-sm">
        <div className="flex flex-col items-center mb-8">
          <svg width="64" height="64" viewBox="0 0 100 100" className="shield-float mb-3">
            <defs>
              <linearGradient id="shieldGradLogin" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#E9EEF3" />
                <stop offset="100%" stopColor="#8A97A6" />
              </linearGradient>
            </defs>
            <path d="M50 4 L92 20 L92 48 C92 74 74 90 50 98 C26 90 8 74 8 48 L8 20 Z"
              fill="#0A0E17" stroke="url(#shieldGradLogin)" strokeWidth="4" />
            <path d="M50 12 L84 25 L84 48 C84 68 70 81 50 88 C30 81 16 68 16 48 L16 25 Z"
              fill="none" stroke="#3B9CFF" strokeWidth="1.2" opacity="0.7" />
            <text x="50" y="63" textAnchor="middle" fontFamily="'JetBrains Mono', monospace"
              fontWeight="700" fontSize="42" fill="#E9EEF3">Z</text>
          </svg>
          <div className="mono text-xl tracking-widest font-semibold">
            ZEIN<span style={{ color: "#3B9CFF" }}>X</span> <span style={{ color: "#3B9CFF" }}>CYBER</span>
          </div>
          <div className="text-[10px] tracking-[0.25em] mt-1" style={{ color: "#5B6B7F" }}>
            MONITOR · DETECT · PROTECT
          </div>
        </div>

        <form
          onSubmit={handleSubmit}
          className="rounded-2xl p-7 glow-ring"
          style={{ background: "#0D1218", border: "1px solid #1A2230" }}
        >
          <div className="flex items-center gap-2 mb-6">
            <ShieldCheck size={16} style={{ color: "#3B9CFF" }} />
            <span className="text-sm font-medium" style={{ color: "#D6DEE6" }}>Secure Console Login</span>
          </div>

          <label className="text-[11px] mb-1.5 block" style={{ color: "#5B6B7F" }}>Username</label>
          <div
            className="field flex items-center gap-2 rounded-lg px-3 py-2.5 mb-4 transition-all"
            style={{ background: "#0A0E17", border: "1px solid #1A2230" }}
          >
            <User size={15} style={{ color: "#5B6B7F" }} />
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="admin"
              autoComplete="username"
              className="bg-transparent outline-none text-sm w-full mono"
              style={{ color: "#D6DEE6" }}
            />
          </div>

          <label className="text-[11px] mb-1.5 block" style={{ color: "#5B6B7F" }}>Password</label>
          <div
            className="field flex items-center gap-2 rounded-lg px-3 py-2.5 mb-2 transition-all"
            style={{ background: "#0A0E17", border: "1px solid #1A2230" }}
          >
            <Lock size={15} style={{ color: "#5B6B7F" }} />
            <input
              type={showPass ? "text" : "password"}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••••"
              autoComplete="current-password"
              className="bg-transparent outline-none text-sm w-full mono"
              style={{ color: "#D6DEE6" }}
            />
            <button
              type="button"
              onClick={() => setShowPass((v) => !v)}
              className="shrink-0"
              style={{ color: "#5B6B7F" }}
              tabIndex={-1}
            >
              {showPass ? <EyeOff size={15} /> : <Eye size={15} />}
            </button>
          </div>

          {error && (
            <div className="text-xs mb-3 mono" style={{ color: "#FF4D6D" }}>{error}</div>
          )}

          <div className="flex items-center justify-between mb-5 mt-3">
            <label className="flex items-center gap-2 text-xs" style={{ color: "#5B6B7F" }}>
              <input type="checkbox" className="accent-[#3B9CFF]" />
              Remember me
            </label>
            <a href="#" className="text-xs hover:underline" style={{ color: "#3B9CFF" }}>Forgot password?</a>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-lg py-2.5 text-sm font-medium transition-opacity"
            style={{
              background: loading ? "#1E3A5F" : "linear-gradient(90deg, #3B9CFF, #2F80FF)",
              color: "#050810",
              opacity: loading ? 0.7 : 1,
            }}
          >
            {loading ? "Authenticating..." : "Sign In"}
          </button>

          <div className="mt-4 pt-4 flex items-center justify-center gap-1.5 text-[10px]" style={{ borderTop: "1px solid #1A2230", color: "#4B5A68" }}>
            <span>Developed by</span>
            <span className="mono font-semibold" style={{ color: "#3B9CFF" }}>ZEINX</span>
          </div>
        </form>

        <div className="text-center mt-5 text-[10px] mono" style={{ color: "#3A4650" }}>
          v1.0.0 · SIEM PLATFORM
        </div>
      </div>
    </div>
  );
}
