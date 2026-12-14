import { useEffect, useState } from "react";
import {
  ShieldCheck,
  Lock,
  Scale,
  Cpu,
  GitBranch,
  FileKey2,
  UserCheck,
} from "lucide-react";
import { api } from "../api.js";

const DEMO_ACCOUNTS = [
  { role: "INVESTIGATOR", name: "Inspector Njume Brian", email: "investigator@cyber.cm" },
  { role: "ANALYST", name: "Forensic Analyst Ndifor", email: "analyst@cyber.cm" },
  { role: "AUDITOR", name: "Judicial Auditor Mbah", email: "auditor@cyber.cm" },
  { role: "ADMIN", name: "Commissaire Admin", email: "admin@cyber.cm" },
];

export function LoginView({ t, lang, setLang, onLogin, onOpenPublicVerifier }) {
  const [email, setEmail] = useState("investigator@cyber.cm");
  const [password, setPassword] = useState("CyberDefense2026!");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [merkleInfo, setMerkleInfo] = useState(null);

  useEffect(() => {
    api
      .getPublicMerkleRoot()
      .then((res) => setMerkleInfo(res))
      .catch(() => {});
  }, []);

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      await onLogin(email, password);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  function pickDemo(acct) {
    setEmail(acct.email);
    setPassword("CyberDefense2026!");
    setError("");
  }

  return (
    <div className="login-shell">
      {/* Left Tactical Cyber-Forensic Hero */}
      <div className="login-hero">
        <div>
          <div className="hero-badge">
            <ShieldCheck size={14} /> {t.standardBadge}
          </div>
          <h1 className="hero-title">{t.loginHeading}</h1>
          <p className="hero-desc">{t.loginSubheading}</p>

          <div className="hero-pillars">
            <div className="pillar-card">
              <strong>
                <FileKey2 size={15} color="#22d3ee" /> AES-256-GCM Vault
              </strong>
              <span>
                Single-pass streaming SHA-256/MD5 intake & authenticated disk encryption.
              </span>
            </div>
            <div className="pillar-card">
              <strong>
                <GitBranch size={15} color="#34d399" /> HMAC-SHA256 Ledger
              </strong>
              <span>
                Append-only PostgreSQL triggers + external-key cryptographic hash chaining.
              </span>
            </div>
            <div className="pillar-card">
              <strong>
                <Cpu size={15} color="#60a5fa" /> SHA-256 Merkle Tree
              </strong>
              <span>
                Global cryptographic root across all exhibits with portable court proofs.
              </span>
            </div>
            <div className="pillar-card">
              <strong>
                <UserCheck size={15} color="#fbbf24" /> Dual-Party Handovers
              </strong>
              <span>
                Recipient countersignature gated by live pre-transfer integrity checks.
              </span>
            </div>
          </div>

          <button
            type="button"
            className="btn btn-secondary"
            style={{
              width: "100%",
              padding: "12px 16px",
              borderColor: "rgba(6, 182, 212, 0.45)",
              color: "#67e8f9",
            }}
            onClick={onOpenPublicVerifier}
          >
            <Scale size={17} /> {t.openPublicVerifier}
          </button>
        </div>

        <div className="telemetry-strip">
          <div>
            ENGINE STATUS: <b>ONLINE • ZERO-TAMPER CRYPTOGRAPHIC MONITOR</b>
          </div>
          <div style={{ marginTop: 4 }}>
            GLOBAL MERKLE ROOT:{" "}
            <span style={{ color: "#67e8f9" }}>
              {merkleInfo?.merkleRoot
                ? `${merkleInfo.merkleRoot.slice(0, 32)}…`
                : "COMPUTING…"}
            </span>{" "}
            ({merkleInfo?.exhibitCount ?? 0} sealed exhibits)
          </div>
        </div>
      </div>

      {/* Right Officer Authentication Card */}
      <div className="login-panel-wrap">
        <div className="login-card">
          <div className="login-brand">
            <div className="brand-mark">
              <span className="brand-icon">
                <ShieldCheck size={22} />
              </span>
              <span>{t.appTitle}</span>
            </div>
            <div className="lang-switch">
              <button
                type="button"
                className={lang === "en" ? "active" : ""}
                onClick={() => setLang("en")}
              >
                EN
              </button>
              <button
                type="button"
                className={lang === "fr" ? "active" : ""}
                onClick={() => setLang("fr")}
              >
                FR
              </button>
            </div>
          </div>

          {error && <div className="banner-error">{error}</div>}

          <form onSubmit={handleSubmit}>
            <div className="field">
              <label>{t.emailLabel}</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="officer@cyber.cm"
              />
            </div>
            <div className="field">
              <label>{t.passwordLabel}</label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
            <button
              type="submit"
              className="btn btn-primary"
              style={{ width: "100%", padding: "11px" }}
              disabled={loading}
            >
              <Lock size={16} />
              {loading ? t.signingIn : t.signInBtn}
            </button>
          </form>

          <div className="demo-profiles">
            <div className="demo-profiles-label">{t.demoQuickFill}</div>
            <div className="demo-grid">
              {DEMO_ACCOUNTS.map((acct) => (
                <button
                  key={acct.role}
                  type="button"
                  className="demo-pill"
                  onClick={() => pickDemo(acct)}
                >
                  <strong>{acct.role}</strong>
                  <span>{acct.name}</span>
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
