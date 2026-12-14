import { useEffect, useState } from "react";
import { Scale, ArrowRight } from "lucide-react";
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
      <section className="login-editorial">
        <div>
          <div className="doc-eyebrow">{t.standardBadge}</div>
          <h1 className="login-title">{t.loginHeading}</h1>
          <p className="login-lead">{t.loginSubheading}</p>

          <dl className="spec-table">
            <div className="spec-row">
              <dt>Disk Vault</dt>
              <dd>Single-pass SHA-256 &amp; MD5 streaming with AES-256-GCM authenticated storage.</dd>
            </div>
            <div className="spec-row">
              <dt>Custody Ledger</dt>
              <dd>Append-only PostgreSQL table enforced by triggers and external-key HMAC-SHA256 chaining.</dd>
            </div>
            <div className="spec-row">
              <dt>Handover Gate</dt>
              <dd>Dual-party countersigned transfers verified against live vault integrity before release.</dd>
            </div>
            <div className="spec-row">
              <dt>Court Proof</dt>
              <dd>SHA-256 Merkle root anchoring, portable JSON proof bundles, and printable PDF certificates.</dd>
            </div>
          </dl>

          <button
            type="button"
            className="btn btn-secondary"
            onClick={onOpenPublicVerifier}
          >
            <Scale size={15} /> {t.openPublicVerifier} <ArrowRight size={14} />
          </button>
        </div>

        <div className="merkle-footer">
          <div>GLOBAL MERKLE ROOT ({merkleInfo?.exhibitCount ?? 0} SEALED EXHIBITS)</div>
          <strong>{merkleInfo?.merkleRoot || "—"}</strong>
        </div>
      </section>

      <section className="login-form-pane">
        <div className="login-form-inner">
          <div className="login-form-header">
            <div className="wordmark">
              <span className="wordmark-dot" />
              {t.appTitle}
            </div>
            <div className="lang-switch" role="group" aria-label="Language">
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

          {error && <div className="error-inline">{error}</div>}

          <form onSubmit={handleSubmit}>
            <div className="field">
              <label htmlFor="login-email">{t.emailLabel}</label>
              <input
                id="login-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="officer@cyber.cm"
              />
            </div>
            <div className="field">
              <label htmlFor="login-password">{t.passwordLabel}</label>
              <input
                id="login-password"
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
            <button
              type="submit"
              className="btn btn-primary"
              style={{ width: "100%" }}
              disabled={loading}
            >
              {loading ? t.signingIn : t.signInBtn}
            </button>
          </form>

          <div className="demo-section">
            <div className="demo-label">{t.demoQuickFill}</div>
            <div className="demo-list">
              {DEMO_ACCOUNTS.map((acct) => (
                <button
                  key={acct.role}
                  type="button"
                  className="demo-item"
                  onClick={() => pickDemo(acct)}
                >
                  <strong>{acct.role}</strong>
                  <span>{acct.name}</span>
                </button>
              ))}
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
