import { useEffect, useRef, useState } from "react";
import { Scale, ArrowRight } from "lucide-react";
import { api } from "../api.js";

const DEMO_ACCOUNTS = [
  { role: "INVESTIGATOR", name: "Inspector Njume Brian", email: "investigator@cyber.cm" },
  { role: "ANALYST", name: "Forensic Analyst Ndifor", email: "analyst@cyber.cm" },
  { role: "AUDITOR", name: "Judicial Auditor Mbah", email: "auditor@cyber.cm" },
  { role: "ADMIN", name: "Commissaire Admin", email: "admin@cyber.cm" },
];

function GoogleMark() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true">
      <path
        fill="#4285F4"
        d="M23.49 12.27c0-.79-.07-1.54-.2-2.27H12v4.51h6.47a5.54 5.54 0 0 1-2.4 3.63v3h3.88c2.27-2.09 3.54-5.17 3.54-8.87Z"
      />
      <path
        fill="#34A853"
        d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.88-3c-1.08.72-2.45 1.16-4.05 1.16-3.12 0-5.77-2.11-6.72-4.96H1.29v3.09A12 12 0 0 0 12 24Z"
      />
      <path
        fill="#FBBC05"
        d="M5.28 14.29A7.2 7.2 0 0 1 4.9 12c0-.79.14-1.56.38-2.29V6.62H1.29a12 12 0 0 0 0 10.76l3.99-3.09Z"
      />
      <path
        fill="#EA4335"
        d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0A12 12 0 0 0 1.29 6.62l3.99 3.09c.95-2.85 3.6-4.96 6.72-4.96Z"
      />
    </svg>
  );
}

export function LoginView({
  t,
  lang,
  setLang,
  onLogin,
  onRegister,
  onGoogleLogin,
  onOpenPublicVerifier,
}) {
  const [mode, setMode] = useState("signin"); // "signin" | "signup"
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("investigator@cyber.cm");
  const [password, setPassword] = useState("CyberDefense2026!");
  const [role, setRole] = useState("INVESTIGATOR");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const [merkleInfo, setMerkleInfo] = useState(null);
  const [authConfig, setAuthConfig] = useState({
    googleClientId: null,
    googleSandboxEnabled: true,
    configReachable: true,
  });
  const [showGoogleModal, setShowGoogleModal] = useState(false);
  const [showCustomGoogle, setShowCustomGoogle] = useState(false);
  const [googleError, setGoogleError] = useState("");
  const [sandboxName, setSandboxName] = useState("NJUME BRIAN EPIE");
  const [sandboxEmail, setSandboxEmail] = useState("briannjume94@gmail.com");

  const gsiContainerRef = useRef(null);

  useEffect(() => {
    api.getPublicMerkleRoot().then(setMerkleInfo).catch(() => {});
    api
      .getAuthConfig()
      .then((cfg) => setAuthConfig({ ...cfg, configReachable: true }))
      .catch(() =>
        setAuthConfig({
          googleClientId: null,
          googleSandboxEnabled: true,
          configReachable: false,
        })
      );
  }, []);

  // Load real Google Identity Services SDK whenever GOOGLE_CLIENT_ID is configured
  useEffect(() => {
    if (!authConfig.googleClientId || !gsiContainerRef.current) return;

    function renderGoogleButton() {
      if (!window.google?.accounts?.id || !gsiContainerRef.current) return;
      gsiContainerRef.current.innerHTML = "";
      window.google.accounts.id.initialize({
        client_id: authConfig.googleClientId,
        callback: async (response) => {
          setError("");
          setLoading(true);
          try {
            await onGoogleLogin({ credential: response.credential });
          } catch (err) {
            setError(err.message);
            setLoading(false);
          }
        },
      });
      window.google.accounts.id.renderButton(gsiContainerRef.current, {
        theme: "outline",
        size: "large",
        width: 356,
        text: mode === "signup" ? "signup_with" : "signin_with",
        shape: "rectangular",
      });
    }

    if (window.google?.accounts?.id) {
      renderGoogleButton();
      return;
    }

    const script = document.createElement("script");
    script.src = "https://accounts.google.com/gsi/client";
    script.async = true;
    script.defer = true;
    script.onload = renderGoogleButton;
    document.head.appendChild(script);
  }, [authConfig.googleClientId, mode, onGoogleLogin]);

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      if (mode === "signin") {
        await onLogin(email, password);
      } else {
        await onRegister({ fullName, email, password, role });
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function signInWithGoogleAccount(accountEmail, accountName) {
    setGoogleError("");
    setError("");
    setLoading(true);
    try {
      await onGoogleLogin({ sandboxEmail: accountEmail, sandboxName: accountName });
      setShowGoogleModal(false);
    } catch (err) {
      if (err.status === 404) {
        setGoogleError(
          "Your backend server is still running an older session. Stop npm start (Ctrl+C) and run npm start again."
        );
      } else {
        setGoogleError(err.message);
      }
    } finally {
      setLoading(false);
    }
  }

  async function handleSandboxGoogleSubmit(e) {
    e.preventDefault();
    await signInWithGoogleAccount(sandboxEmail, sandboxName);
  }

  function pickDemo(acct) {
    setMode("signin");
    setEmail(acct.email);
    setPassword("CyberDefense2026!");
    setError("");
  }

  function switchMode(next) {
    setMode(next);
    setError("");
    if (next === "signup") {
      setEmail("");
      setPassword("");
    } else {
      setEmail("investigator@cyber.cm");
      setPassword("CyberDefense2026!");
    }
  }

  return (
    <div className="login-shell">
      {/* Left Archival Editorial Column (clean paper canvas) */}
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

      {/* Right Column ONLY: Courtroom Architectural Photograph Background + Sign-In / Sign-Up Sheet */}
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

          <div className="auth-tabs" role="tablist" aria-label="Authentication mode">
            <button
              type="button"
              role="tab"
              aria-selected={mode === "signin"}
              className={mode === "signin" ? "active" : ""}
              onClick={() => switchMode("signin")}
            >
              {lang === "fr" ? "Connexion" : "Sign in"}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === "signup"}
              className={mode === "signup" ? "active" : ""}
              onClick={() => switchMode("signup")}
            >
              {lang === "fr" ? "Inscription" : "Sign up"}
            </button>
          </div>

          {error && <div className="error-inline">{error}</div>}

          <form onSubmit={handleSubmit}>
            {mode === "signup" && (
              <>
                <div className="field">
                  <label htmlFor="signup-name">
                    {lang === "fr" ? "Nom complet et grade" : "Full name & rank"}
                  </label>
                  <input
                    id="signup-name"
                    type="text"
                    required
                    minLength={2}
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Inspector Njume Brian"
                  />
                </div>
                <div className="field">
                  <label htmlFor="signup-role">
                    {lang === "fr" ? "Rôle forensique" : "Forensic role"}
                  </label>
                  <select
                    id="signup-role"
                    value={role}
                    onChange={(e) => setRole(e.target.value)}
                  >
                    <option value="INVESTIGATOR">INVESTIGATOR</option>
                    <option value="ANALYST">ANALYST</option>
                    <option value="AUDITOR">AUDITOR (Read-only)</option>
                  </select>
                </div>
              </>
            )}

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
                minLength={mode === "signup" ? 10 : 1}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={mode === "signup" ? "Minimum 10 characters" : ""}
              />
            </div>

            <button
              type="submit"
              className="btn btn-primary"
              style={{ width: "100%" }}
              disabled={loading}
            >
              {loading
                ? t.signingIn
                : mode === "signin"
                ? t.signInBtn
                : lang === "fr"
                ? "Créer le compte"
                : "Create officer account"}
            </button>
          </form>

          <div className="divider-or">{lang === "fr" ? "ou" : "or"}</div>

          {authConfig.googleClientId ? (
            <div ref={gsiContainerRef} className="google-gsi-slot" />
          ) : (
            <button
              type="button"
              className="btn-google"
              disabled={loading}
              onClick={() => setShowGoogleModal(true)}
            >
              <GoogleMark />
              {mode === "signup"
                ? lang === "fr"
                  ? "S'inscrire avec Google"
                  : "Sign up with Google"
                : lang === "fr"
                ? "Continuer avec Google"
                : "Continue with Google"}
            </button>
          )}

          {mode === "signin" && (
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
          )}
        </div>
      </section>

      {/* Google Account Picker Modal */}
      {showGoogleModal && (
        <div className="modal-backdrop" onClick={() => setShowGoogleModal(false)}>
          <div className="modal" style={{ maxWidth: 420 }} onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2 style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                <GoogleMark /> {lang === "fr" ? "Choisir un compte Google" : "Choose an account"}
              </h2>
              <button
                className="btn btn-ghost btn-sm"
                onClick={() => setShowGoogleModal(false)}
              >
                Close
              </button>
            </div>
            <div className="modal-body">
              {googleError && <div className="error-inline">{googleError}</div>}

              {!showCustomGoogle ? (
                <>
                  <p style={{ margin: "0 0 14px", fontSize: 12.5, color: "var(--ink-muted)" }}>
                    {lang === "fr"
                      ? "Pour accéder au coffre DECCS"
                      : "to continue to DECCS Forensic Ledger"}
                  </p>

                  <button
                    type="button"
                    className="google-account-row"
                    disabled={loading}
                    onClick={() =>
                      signInWithGoogleAccount("briannjume94@gmail.com", "NJUME BRIAN EPIE")
                    }
                  >
                    <span className="google-avatar">NB</span>
                    <div>
                      <div style={{ fontWeight: 600, fontSize: 13 }}>NJUME BRIAN EPIE</div>
                      <div className="mono" style={{ color: "var(--ink-muted)" }}>
                        briannjume94@gmail.com
                      </div>
                    </div>
                  </button>

                  <button
                    type="button"
                    className="btn btn-secondary"
                    style={{ width: "100%" }}
                    onClick={() => setShowCustomGoogle(true)}
                  >
                    {lang === "fr" ? "Utiliser un autre compte" : "Use another account"}
                  </button>
                </>
              ) : (
                <form onSubmit={handleSandboxGoogleSubmit}>
                  <div className="field">
                    <label>{lang === "fr" ? "Nom complet" : "Full name"}</label>
                    <input
                      required
                      value={sandboxName}
                      onChange={(e) => setSandboxName(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label>{lang === "fr" ? "Adresse Gmail / Google" : "Google email"}</label>
                    <input
                      type="email"
                      required
                      value={sandboxEmail}
                      onChange={(e) => setSandboxEmail(e.target.value)}
                    />
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button
                      type="button"
                      className="btn btn-secondary"
                      onClick={() => setShowCustomGoogle(false)}
                    >
                      Back
                    </button>
                    <button
                      type="submit"
                      className="btn btn-primary"
                      style={{ flex: 1 }}
                      disabled={loading}
                    >
                      {loading ? "Signing in..." : "Continue"}
                    </button>
                  </div>
                </form>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
