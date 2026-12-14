import { useState } from "react";
import { ShieldCheck, Lock } from "lucide-react";

const DEMO_ACCOUNTS = [
  { role: "INVESTIGATOR", name: "Inspector Njume Brian", email: "investigator@cyber.cm" },
  { role: "ANALYST", name: "Forensic Analyst Ndifor", email: "analyst@cyber.cm" },
  { role: "AUDITOR", name: "Judicial Auditor Mbah", email: "auditor@cyber.cm" },
  { role: "ADMIN", name: "Commissaire Admin", email: "admin@cyber.cm" },
];

export function LoginView({ t, lang, setLang, onLogin }) {
  const [email, setEmail] = useState("investigator@cyber.cm");
  const [password, setPassword] = useState("CyberDefense2026!");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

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
      <div className="login-card">
        <div className="login-brand">
          <div className="brand-mark">
            <span className="brand-icon">
              <ShieldCheck size={21} />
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

        <div className="standard-pill">{t.standardBadge}</div>
        <h1>{t.loginHeading}</h1>
        <p className="sub">{t.loginSubheading}</p>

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
  );
}
