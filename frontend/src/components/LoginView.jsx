import { useEffect, useRef, useState } from "react";
import { Scale, ArrowRight, Eye, EyeOff, Copy, Check, ShieldCheck, Building2 } from "lucide-react";
import { api } from "../api.js";
import { formatRoleLabel } from "../i18n.js";

const DEMO_MODE = import.meta.env.VITE_DEMO_MODE !== "false";

const DEMO_PROFILES = {
  JUDICIAL_LAW_ENFORCEMENT: [
    { role: "INVESTIGATOR", name: "Inspector Njume Brian", email: "investigator@cyber.cm" },
    { role: "ANALYST", name: "Forensic Analyst Ndifor", email: "analyst@cyber.cm" },
    { role: "AUDITOR", name: "Judicial Auditor Mbah", email: "auditor@cyber.cm" },
    { role: "ADMIN", name: "Commissaire Admin", email: "admin@cyber.cm" },
  ],
  ENTERPRISE_PRIVATE: [
    { role: "INVESTIGATOR", name: "SOC Lead Etonde (IT Custodian)", email: "responder@unionbank.cm" },
    { role: "ANALYST", name: "DFIR Analyst Tchoumi", email: "dfir@unionbank.cm" },
    { role: "AUDITOR", name: "Me. Fokou (General Counsel)", email: "counsel@unionbank.cm" },
    { role: "ADMIN", name: "CISO UnionBank FinTech", email: "ciso@unionbank.cm" },
  ],
};

export function LoginView({
  t,
  lang,
  setLang,
  onLogin,
  onRegister,
  onGoogleLogin,
  onOpenPublicVerifier,
}) {
  const [mode, setMode] = useState("signin"); // "signin" | "request"
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState(DEMO_MODE ? "investigator@cyber.cm" : "");
  const [password, setPassword] = useState(DEMO_MODE ? "CyberDefense2026!" : "");
  const [showPassword, setShowPassword] = useState(false);
  const [role, setRole] = useState("INVESTIGATOR");
  const [demoSector, setDemoSector] = useState("JUDICIAL_LAW_ENFORCEMENT");
  const [organizations, setOrganizations] = useState([]);
  const [organizationId, setOrganizationId] = useState("");
  const [error, setError] = useState("");
  const [infoNotice, setInfoNotice] = useState("");
  const [loading, setLoading] = useState(false);

  const [merkleInfo, setMerkleInfo] = useState(null);
  const [copiedRoot, setCopiedRoot] = useState(false);
  const [authConfig, setAuthConfig] = useState({
    googleClientId: null,
    googleSandboxEnabled: true,
    configReachable: true,
  });
  const [showSsoModal, setShowSsoModal] = useState(false);
  const [showCustomSso, setShowCustomSso] = useState(false);
  const [ssoError, setSsoError] = useState("");
  const [sandboxName, setSandboxName] = useState("NJUME BRIAN EPIE");
  const [sandboxEmail, setSandboxEmail] = useState("briannjume94@gmail.com");

  const gsiContainerRef = useRef(null);

  useEffect(() => {
    api.getPublicMerkleRoot().then(setMerkleInfo).catch(() => {});
    api
      .listOrganizations()
      .then((res) => {
        const orgs = res.organizations || [];
        setOrganizations(orgs);
        if (orgs[0]) setOrganizationId(orgs[0].id);
      })
      .catch(() => {});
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

  // Load Google Identity Services when GOOGLE_CLIENT_ID is configured for Institutional SSO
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
        text: "continue_with",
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
    setInfoNotice("");
    setLoading(true);
    try {
      if (mode === "signin") {
        await onLogin(email, password);
      } else {
        await onRegister({
          fullName,
          email,
          password,
          role,
          ...(organizationId ? { organizationId } : {}),
        });
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function signInWithSsoAccount(accountEmail, accountName) {
    setSsoError("");
    setError("");
    setLoading(true);
    try {
      await onGoogleLogin({ sandboxEmail: accountEmail, sandboxName: accountName });
      setShowSsoModal(false);
    } catch (err) {
      if (err.status === 404) {
        setSsoError(
          "Restart the backend server (Ctrl+C, then npm start) to activate the SSO endpoint."
        );
      } else {
        setSsoError(err.message);
      }
    } finally {
      setLoading(false);
    }
  }

  async function handleSandboxSsoSubmit(e) {
    e.preventDefault();
    await signInWithSsoAccount(sandboxEmail, sandboxName);
  }

  function pickDemo(acct) {
    setMode("signin");
    setEmail(acct.email);
    setPassword("CyberDefense2026!");
    setError("");
    setInfoNotice("");
  }

  function switchMode(next) {
    setMode(next);
    setError("");
    setInfoNotice("");
    if (next === "request") {
      setEmail("");
      setPassword("");
    } else if (DEMO_MODE) {
      setEmail("investigator@cyber.cm");
      setPassword("CyberDefense2026!");
    }
  }

  function handleForgotPassword() {
    setError("");
    setInfoNotice(
      lang === "fr"
        ? "Pour des raisons d'audit ISO/IEC 27037, contactez le Commissaire ou l'Administrateur système pour réinitialiser votre mot de passe."
        : "Per ISO/IEC 27037 audit policy, contact your Commissaire or System Admin to issue an audited credential reset."
    );
  }

  function handleCopyMerkle() {
    if (!merkleInfo?.merkleRoot) return;
    navigator.clipboard?.writeText(merkleInfo.merkleRoot);
    setCopiedRoot(true);
    setTimeout(() => setCopiedRoot(false), 1500);
  }

  function pickDemoSector(nextSector) {
    setDemoSector(nextSector);
    const list = DEMO_PROFILES[nextSector] || DEMO_PROFILES.JUDICIAL_LAW_ENFORCEMENT;
    if (list[0]) {
      setMode("signin");
      setEmail(list[0].email);
      setPassword("CyberDefense2026!");
      setError("");
      setInfoNotice("");
    }
  }

  const selectedSignupOrg =
    organizations.find((o) => o.id === organizationId) || organizations[0] || null;
  const signupSectorMode =
    selectedSignupOrg?.sectorMode || "JUDICIAL_LAW_ENFORCEMENT";
  const activeDemoAccounts =
    DEMO_PROFILES[demoSector] || DEMO_PROFILES.JUDICIAL_LAW_ENFORCEMENT;
  const normalizedEmail = email.trim().toLowerCase();
  const merkleTimestamp = merkleInfo?.computedAt
    ? new Date(merkleInfo.computedAt).toLocaleTimeString([], {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      })
    : null;

  return (
    <div className="login-shell">
      {/* Left Archival Editorial Column */}
      <section className="login-editorial">
        <div>
          <div className="editorial-topbar">
            <div className="doc-eyebrow">{t.standardBadge}</div>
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

          <div className="login-brand-hero">
            <img
              src="/logo-full.png"
              alt="Chain of Custody — Digital Evidence System, Republic of Cameroon"
              className="login-full-logo"
            />
          </div>

          <h1 className="login-title">{t.loginHeading}</h1>
          <p className="login-lead">{t.loginSubheading}</p>

          <div
            style={{
              borderTop: "1px solid var(--border-strong)",
              borderBottom: "1px solid var(--border-subtle)",
              padding: "20px 0",
              margin: "24px 0 28px",
            }}
          >
            <div
              className="mono"
              style={{
                fontSize: 11,
                fontWeight: 600,
                letterSpacing: "0.08em",
                textTransform: "uppercase",
                color: "var(--accent)",
                marginBottom: 12,
              }}
            >
              {t.integrityMissionLabel}
            </div>
            <blockquote
              style={{
                margin: 0,
                paddingLeft: 14,
                borderLeft: "2px solid var(--accent)",
                color: "var(--ink-primary)",
                fontSize: 14.5,
                lineHeight: 1.65,
              }}
            >
              <p style={{ margin: "0 0 10px" }}>{t.integrityMissionP1}</p>
              <p style={{ margin: 0, color: "var(--ink-muted)", fontSize: 13.5 }}>
                {t.integrityMissionP2}
              </p>
            </blockquote>
          </div>

          <button
            type="button"
            className="btn btn-secondary"
            onClick={onOpenPublicVerifier}
          >
            <Scale size={15} /> {t.openPublicVerifier} <ArrowRight size={14} />
          </button>
        </div>

        <div className="merkle-footer">
          <div className="merkle-footer-top">
            <span className="merkle-status-meta">
              <span className="status-dot-ok" aria-hidden="true" />
              Global Merkle Root · Verified · {merkleInfo?.exhibitCount ?? 0} Sealed Exhibits
            </span>
            {merkleTimestamp && (
              <span className="mono" style={{ fontSize: 10.5 }}>
                Checked {merkleTimestamp}
              </span>
            )}
          </div>
          <div className="merkle-footer-hash-row">
            <strong>{merkleInfo?.merkleRoot || "—"}</strong>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              style={{ height: 24, padding: "0 8px", fontSize: 11 }}
              disabled={!merkleInfo?.merkleRoot}
              onClick={handleCopyMerkle}
            >
              {copiedRoot ? <Check size={12} /> : <Copy size={12} />}
              {copiedRoot ? "Copied" : "Copy"}
            </button>
          </div>
        </div>
      </section>

      {/* Right Column ONLY: Courtroom Architectural Photograph + Auth Sheet */}
      <section className="login-form-pane">
        <div className="login-form-inner">
          <div className="login-form-header">
            <div className="wordmark">
              <img src="/logo-mark.png" alt="DECCS Emblem" className="brand-logo-mark-sm" />
              {t.appTitle}
            </div>
            <span className="mono" style={{ fontSize: 10.5, color: "var(--ink-muted)" }}>
              {lang === "fr" ? "PORTAIL MULTI-SECTEUR" : "MULTI-SECTOR GATEWAY"}
            </span>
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
              aria-selected={mode === "request"}
              className={mode === "request" ? "active" : ""}
              onClick={() => switchMode("request")}
            >
              {lang === "fr" ? "Demander l'accès" : "Request Access"}
            </button>
          </div>

          {error && <div className="error-inline">{error}</div>}
          {infoNotice && (
            <div className="access-review-note" role="status">
              {infoNotice}
            </div>
          )}

          {mode === "request" && (
            <div className="access-review-note">
              {lang === "fr"
                ? "Les comptes officiers sont soumis à la supervision du Commissaire / Administrateur (rôle Admin attribué exclusivement en interne)."
                : "New officer credentials are logged for Commissaire / Admin oversight. Administrative privileges can only be granted internally."}
            </div>
          )}

          <form onSubmit={handleSubmit}>
            {mode === "request" && (
              <>
                {organizations.length > 0 && (
                  <div className="field">
                    <label htmlFor="signup-org">
                      {lang === "fr"
                        ? "Organisation / Espace de travail"
                        : "Organization / Workspace"}
                    </label>
                    <select
                      id="signup-org"
                      value={organizationId}
                      onChange={(e) => setOrganizationId(e.target.value)}
                    >
                      {organizations.map((org) => (
                        <option key={org.id} value={org.id}>
                          [{org.sectorMode === "ENTERPRISE_PRIVATE" ? "ENTERPRISE" : "JUDICIAL"}]{" "}
                          {org.name}
                        </option>
                      ))}
                    </select>
                  </div>
                )}
                <div className="field">
                  <label htmlFor="signup-name">
                    {lang === "fr" ? "Nom complet et titre" : "Full name & title"}
                  </label>
                  <input
                    id="signup-name"
                    type="text"
                    required
                    minLength={2}
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder={
                      signupSectorMode === "ENTERPRISE_PRIVATE"
                        ? "SOC Lead / General Counsel Name"
                        : "Inspector Njume Brian"
                    }
                  />
                </div>
                <div className="field">
                  <label htmlFor="signup-role">
                    {lang === "fr" ? "Rôle demandé" : "Requested sector role"}
                  </label>
                  <select
                    id="signup-role"
                    value={role}
                    onChange={(e) => setRole(e.target.value)}
                  >
                    <option value="INVESTIGATOR">
                      {formatRoleLabel("INVESTIGATOR", signupSectorMode, lang)}
                    </option>
                    <option value="ANALYST">
                      {formatRoleLabel("ANALYST", signupSectorMode, lang)}
                    </option>
                    <option value="AUDITOR">
                      {formatRoleLabel("AUDITOR", signupSectorMode, lang)}
                    </option>
                  </select>
                </div>
              </>
            )}

            <div className="field">
              <label htmlFor="login-email">
                {lang === "fr" ? "Courriel professionnel / officier" : "Official / Work email"}
              </label>
              <input
                id="login-email"
                type="email"
                autoComplete="username"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="officer@cyber.cm or responder@unionbank.cm"
              />
            </div>

            <div className="field">
              <div className="field-label-row">
                <label htmlFor="login-password">{t.passwordLabel}</label>
                {mode === "signin" && (
                  <button
                    type="button"
                    className="link-subtle"
                    onClick={handleForgotPassword}
                  >
                    {lang === "fr" ? "Mot de passe oublié ?" : "Forgot password?"}
                  </button>
                )}
              </div>
              <div className="password-input-wrap">
                <input
                  id="login-password"
                  type={showPassword ? "text" : "password"}
                  required
                  minLength={mode === "request" ? 10 : 1}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={mode === "request" ? "Minimum 10 characters" : ""}
                />
                <button
                  type="button"
                  className="password-toggle-btn"
                  aria-label={showPassword ? "Hide password" : "Show password"}
                  onClick={() => setShowPassword((prev) => !prev)}
                >
                  {showPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                </button>
              </div>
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
                ? "Soumettre la demande d'accès"
                : "Submit Access Request"}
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
              onClick={() => setShowSsoModal(true)}
            >
              <ShieldCheck size={16} />
              {lang === "fr"
                ? "Continuer avec SSO institutionnel"
                : "Continue with Institutional SSO"}
            </button>
          )}

          {DEMO_MODE && mode === "signin" && (
            <div className="demo-section">
              <div className="demo-header-row">
                <span className="demo-label">{t.demoQuickFill}</span>
                <span className="sandbox-pill">SANDBOX</span>
              </div>
              <div
                className="filter-tabs"
                role="tablist"
                aria-label="Demo sector workspace"
                style={{ margin: "8px 0 6px", display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6 }}
              >
                <button
                  type="button"
                  className={`btn btn-sm ${
                    demoSector === "JUDICIAL_LAW_ENFORCEMENT" ? "btn-primary" : "btn-secondary"
                  }`}
                  onClick={() => pickDemoSector("JUDICIAL_LAW_ENFORCEMENT")}
                >
                  <Scale size={12} />{" "}
                  {lang === "fr" ? "Police / Justice" : "Judicial / Police"}
                </button>
                <button
                  type="button"
                  className={`btn btn-sm ${
                    demoSector === "ENTERPRISE_PRIVATE" ? "btn-primary" : "btn-secondary"
                  }`}
                  onClick={() => pickDemoSector("ENTERPRISE_PRIVATE")}
                >
                  <Building2 size={12} />{" "}
                  {lang === "fr" ? "Banque / Entreprise" : "Enterprise / Bank SOC"}
                </button>
              </div>
              <div className="demo-helper">{t.demoHelper}</div>
              <div className="demo-list">
                {activeDemoAccounts.map((acct) => {
                  const isSelected = normalizedEmail === acct.email.toLowerCase();
                  return (
                    <button
                      key={acct.email}
                      type="button"
                      className={`demo-item ${isSelected ? "active" : ""}`}
                      aria-pressed={isSelected}
                      onClick={() => pickDemo(acct)}
                    >
                      <strong>{formatRoleLabel(acct.role, demoSector, lang)}</strong>
                      <span>{acct.name}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          <div className="audit-notice">{t.auditNotice}</div>
        </div>
      </section>

      {/* Institutional SSO (Google Workspace OAuth) Modal */}
      {showSsoModal && (
        <div className="modal-backdrop" onClick={() => setShowSsoModal(false)}>
          <div className="modal" style={{ maxWidth: 420 }} onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2 style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                <ShieldCheck size={16} />{" "}
                {lang === "fr" ? "SSO Institutionnel (Google)" : "Institutional SSO (Google)"}
              </h2>
              <button
                className="btn btn-ghost btn-sm"
                onClick={() => setShowSsoModal(false)}
              >
                Close
              </button>
            </div>
            <div className="modal-body">
              {ssoError && <div className="error-inline">{ssoError}</div>}

              {!showCustomSso ? (
                <>
                  <p style={{ margin: "0 0 14px", fontSize: 12.5, color: "var(--ink-muted)" }}>
                    {lang === "fr"
                      ? "Sélectionnez votre compte fédéré pour accéder au coffre DECCS."
                      : "Select a federated officer identity to authenticate with DECCS."}
                  </p>

                  <button
                    type="button"
                    className="google-account-row"
                    disabled={loading}
                    onClick={() =>
                      signInWithSsoAccount("briannjume94@gmail.com", "NJUME BRIAN EPIE")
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
                    onClick={() => setShowCustomSso(true)}
                  >
                    {lang === "fr" ? "Utiliser un autre compte" : "Use another institutional account"}
                  </button>
                </>
              ) : (
                <form onSubmit={handleSandboxSsoSubmit}>
                  <div className="field">
                    <label>{lang === "fr" ? "Nom complet" : "Full name"}</label>
                    <input
                      required
                      value={sandboxName}
                      onChange={(e) => setSandboxName(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label>{lang === "fr" ? "Adresse courriel SSO" : "Federated email"}</label>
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
                      onClick={() => setShowCustomSso(false)}
                    >
                      Back
                    </button>
                    <button
                      type="submit"
                      className="btn btn-primary"
                      style={{ flex: 1 }}
                      disabled={loading}
                    >
                      {loading ? "Authenticating..." : "Continue"}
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
