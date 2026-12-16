import { useCallback, useEffect, useState } from "react";
import {
  Briefcase,
  HardDrive,
  Users,
  LogOut,
  Activity,
  ArrowRightLeft,
  ShieldAlert,
  ShieldCheck,
  Scale,
  Terminal,
  Building2,
} from "lucide-react";
import { api, getSavedToken, saveToken } from "./api.js";
import { formatRoleLabel, getSectorTerms, translations } from "./i18n.js";
import { LoginView } from "./components/LoginView.jsx";
import { AuditView } from "./components/AuditView.jsx";
import { CasesView } from "./components/CasesView.jsx";
import { EvidenceView } from "./components/EvidenceView.jsx";
import { LogAnalysisView } from "./components/LogAnalysisView.jsx";
import { HandoversView } from "./components/HandoversView.jsx";
import { SecurityOpsView } from "./components/SecurityOpsView.jsx";
import { AttackLabView } from "./components/AttackLabView.jsx";
import { CourtroomVerifierView } from "./components/CourtroomVerifierView.jsx";
import { EvidenceIntakeModal } from "./components/EvidenceIntakeModal.jsx";
import { EvidenceDossierModal } from "./components/EvidenceDossierModal.jsx";
import { UsersView } from "./components/UsersView.jsx";

const DEMO_MODE = import.meta.env.VITE_DEMO_MODE !== "false";

export function App() {
  const [lang, setLang] = useState("en");
  const t = translations[lang];

  const [user, setUser] = useState(null);
  const [booting, setBooting] = useState(true);
  const [publicMode, setPublicMode] = useState(false);
  const [tab, setTab] = useState("audit");

  const [overview, setOverview] = useState(null);
  const [auditLoading, setAuditLoading] = useState(false);
  const [cases, setCases] = useState([]);
  const [evidenceList, setEvidenceList] = useState([]);
  const [handovers, setHandovers] = useState([]);
  const [openSecurityAlerts, setOpenSecurityAlerts] = useState(0);
  const [selectedCaseId, setSelectedCaseId] = useState("");
  const [usersList, setUsersList] = useState([]);

  const [intakeCaseId, setIntakeCaseId] = useState(null);
  const [activeEvidenceId, setActiveEvidenceId] = useState(null);
  const [analysisTargetId, setAnalysisTargetId] = useState("");
  const [globalError, setGlobalError] = useState("");

  const refreshWorkspace = useCallback(
    async (currentUser, caseFilter = selectedCaseId) => {
      if (!currentUser) return;
      setGlobalError("");
      setAuditLoading(true);
      try {
        const tasks = [
          api.getAuditOverview(),
          api.listCases(),
          api.listEvidence({ caseId: caseFilter || undefined }),
          api.listHandovers(),
          api.listSecurityAlerts(),
        ];
        if (currentUser.role === "ADMIN") tasks.push(api.listUsers());

        const [auditRes, casesRes, evRes, handoversRes, alertsRes, usersRes] =
          await Promise.all(tasks);
        setOverview(auditRes);
        setCases(casesRes.cases);
        setEvidenceList(evRes.evidence);
        setHandovers(handoversRes.handovers);
        setOpenSecurityAlerts(
          (alertsRes?.alerts || []).filter(
            (a) => a.status === "OPEN" || a.status === "ACKNOWLEDGED"
          ).length
        );
        if (usersRes) setUsersList(usersRes.users);
      } catch (err) {
        if (err.status === 401) {
          saveToken(null);
          setUser(null);
        } else {
          setGlobalError(err.message);
        }
      } finally {
        setAuditLoading(false);
      }
    },
    [selectedCaseId]
  );

  useEffect(() => {
    const token = getSavedToken();
    if (!token) {
      setBooting(false);
      return;
    }
    api
      .me()
      .then((res) => {
        setUser(res.user);
        return refreshWorkspace(res.user, "");
      })
      .catch(() => saveToken(null))
      .finally(() => setBooting(false));
  }, []);

  async function handleAuthSuccess(res) {
    saveToken(res.token);
    setUser(res.user);
    setPublicMode(false);
    setTab("audit");
    await refreshWorkspace(res.user, "");
  }

  async function handleLogin(email, password) {
    const res = await api.login(email, password);
    await handleAuthSuccess(res);
  }

  async function handleRegister(payload) {
    const res = await api.register(payload);
    await handleAuthSuccess(res);
  }

  async function handleGoogleLogin(payload) {
    const res = await api.loginWithGoogle(payload);
    await handleAuthSuccess(res);
  }

  async function handleLogout() {
    try {
      if (getSavedToken()) await api.logout();
    } catch {
      // Ignore network/expiry errors on logout; always clear client session
    }
    saveToken(null);
    setUser(null);
    setOverview(null);
    setCases([]);
    setEvidenceList([]);
    setHandovers([]);
  }

  async function handleSelectCaseFilter(caseId) {
    setSelectedCaseId(caseId);
    const evRes = await api.listEvidence({ caseId: caseId || undefined });
    setEvidenceList(evRes.evidence);
  }

  async function handleCreateCase(payload) {
    await api.createCase(payload);
    await refreshWorkspace(user);
  }

  async function handleChangeCaseStatus(id, status) {
    await api.updateCaseStatus(id, status);
    await refreshWorkspace(user);
  }

  async function handleUploadedEvidence(formData) {
    const res = await api.uploadEvidence(formData);
    setIntakeCaseId(null);
    await refreshWorkspace(user);
    setActiveEvidenceId(res.evidence.id);
  }

  async function handleCreateUser(payload) {
    await api.createUser(payload);
    const res = await api.listUsers();
    setUsersList(res.users);
  }

  async function handleUpdateUser(id, payload) {
    await api.updateUser(id, payload);
    const res = await api.listUsers();
    setUsersList(res.users);
  }

  if (booting) {
    return (
      <div style={{ padding: 48, fontFamily: "var(--font-mono)", fontSize: 12, color: "var(--ink-muted)" }}>
        Loading ledger session...
      </div>
    );
  }

  if (!user) {
    if (publicMode) {
      return (
        <CourtroomVerifierView
          t={t}
          standalone
          onBackToLogin={() => setPublicMode(false)}
        />
      );
    }
    return (
      <LoginView
        t={t}
        lang={lang}
        setLang={setLang}
        onLogin={handleLogin}
        onRegister={handleRegister}
        onGoogleLogin={handleGoogleLogin}
        onOpenPublicVerifier={() => setPublicMode(true)}
      />
    );
  }

  const pendingIncomingCount = handovers.filter(
    (h) => h.status === "PENDING" && h.toUserId === user.id
  ).length;
  const canUseAttackLab =
    DEMO_MODE && (user.role === "ADMIN" || user.role === "INVESTIGATOR");
  const sectorTerms = getSectorTerms(lang, user.sectorMode, user.sectorSubtype);
  const displayRole =
    user.roleLabels?.[lang] || formatRoleLabel(user.role, user.sectorMode, lang);

  async function handleQuickSwitchSector() {
    const toEnterprise = user.sectorMode !== "ENTERPRISE_PRIVATE";
    const pairedEmailByRole = toEnterprise
      ? {
          ADMIN: "ciso@unionbank.cm",
          INVESTIGATOR: "responder@unionbank.cm",
          ANALYST: "dfir@unionbank.cm",
          AUDITOR: "counsel@unionbank.cm",
        }
      : {
          ADMIN: "admin@cyber.cm",
          INVESTIGATOR: "investigator@cyber.cm",
          ANALYST: "analyst@cyber.cm",
          AUDITOR: "auditor@cyber.cm",
        };
    const nextEmail = pairedEmailByRole[user.role] || pairedEmailByRole.INVESTIGATOR;
    setGlobalError("");
    try {
      setSelectedCaseId("");
      setActiveEvidenceId(null);
      await handleLogin(nextEmail, "CyberDefense2026!");
    } catch (err) {
      setGlobalError(
        `${err.message} (Run 'npm run seed-demo' in backend/ to provision demo sector workspaces.)`
      );
    }
  }

  return (
    <div className="app-layout">
      <aside className="sidebar">
        <div className="sidebar-head">
          <div className="brand-lockup">
            <img src="/logo-mark.png" alt="DECCS Cameroon Emblem" className="brand-logo-mark" />
            <div>
              <div className="wordmark">{t.appTitle}</div>
              <div className="sidebar-sub">
                {user.organizationSlug?.toUpperCase() || "Republic of Cameroon"}
              </div>
            </div>
          </div>
        </div>

        <nav className="nav-list" aria-label="Primary navigation">
          <button
            className={`nav-btn ${tab === "audit" ? "active" : ""}`}
            onClick={() => setTab("audit")}
          >
            <span className="nav-btn-left">
              <Activity size={15} /> {t.navAudit}
            </span>
          </button>

          <button
            className={`nav-btn ${tab === "cases" ? "active" : ""}`}
            onClick={() => setTab("cases")}
          >
            <span className="nav-btn-left">
              <Briefcase size={15} /> {t.navCases}
            </span>
          </button>

          <button
            className={`nav-btn ${tab === "evidence" ? "active" : ""}`}
            onClick={() => setTab("evidence")}
          >
            <span className="nav-btn-left">
              <HardDrive size={15} /> {t.navEvidence}
            </span>
          </button>

          <button
            className={`nav-btn ${tab === "analysis" ? "active" : ""}`}
            onClick={() => setTab("analysis")}
          >
            <span className="nav-btn-left">
              <Terminal size={15} /> {t.navLogAnalysis}
            </span>
          </button>

          <button
            className={`nav-btn ${tab === "handovers" ? "active" : ""}`}
            onClick={() => setTab("handovers")}
          >
            <span className="nav-btn-left">
              <ArrowRightLeft size={15} /> {t.navHandovers}
            </span>
            {pendingIncomingCount > 0 && (
              <span className="nav-count">{pendingIncomingCount}</span>
            )}
          </button>

          <button
            className={`nav-btn ${tab === "security" ? "active" : ""}`}
            onClick={() => setTab("security")}
          >
            <span className="nav-btn-left">
              <ShieldCheck size={15} /> {t.navSecurityOps}
            </span>
            {openSecurityAlerts > 0 && (
              <span className="nav-count">{openSecurityAlerts}</span>
            )}
          </button>

          <button
            className={`nav-btn ${tab === "courtroom" ? "active" : ""}`}
            onClick={() => setTab("courtroom")}
          >
            <span className="nav-btn-left">
              <Scale size={15} /> {t.navCourtroom}
            </span>
          </button>

          {user.role === "ADMIN" && (
            <button
              className={`nav-btn ${tab === "users" ? "active" : ""}`}
              onClick={() => setTab("users")}
            >
              <span className="nav-btn-left">
                <Users size={15} /> {sectorTerms.navUsersLabel}
              </span>
            </button>
          )}

          {canUseAttackLab && (
            <>
              <div className="nav-section-divider">SANDBOX / DEMO</div>
              <button
                className={`nav-btn ${tab === "attacklab" ? "active" : ""}`}
                onClick={() => setTab("attacklab")}
              >
                <span className="nav-btn-left">
                  <ShieldAlert size={15} /> {t.navAttackLab}
                </span>
              </button>
            </>
          )}
        </nav>

        <div className="sidebar-footer">
          <div className="user-meta">
            <strong>{user.fullName}</strong>
            <small title={user.role}>{displayRole}</small>
            {user.organizationName && (
              <small style={{ color: "var(--accent)", fontWeight: 600 }}>
                {user.organizationName}
              </small>
            )}
          </div>
          <button className="btn btn-secondary btn-sm" onClick={handleLogout}>
            <LogOut size={13} /> {t.signOut}
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-title">
            <h1>{t.appSubtitle}</h1>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <span>{t.standardBadge}</span>
              <span className={`tag ${sectorTerms.isEnterprise ? "tag-warn" : "tag-ok"}`}>
                {sectorTerms.modeBadge}
              </span>
            </span>
          </div>
          <div className="topbar-actions" style={{ display: "flex", alignItems: "center", gap: 10 }}>
            {DEMO_MODE && (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                title="Sandbox quick-switch between Judicial Law Enforcement and Private Enterprise SOC workspaces"
                onClick={handleQuickSwitchSector}
              >
                {sectorTerms.isEnterprise ? <Scale size={13} /> : <Building2 size={13} />}
                {sectorTerms.isEnterprise
                  ? lang === "fr"
                    ? "Basculer: Police / Justice"
                    : "Switch: Judicial Unit"
                  : lang === "fr"
                  ? "Basculer: Banque / Entreprise"
                  : "Switch: Enterprise SOC"}
              </button>
            )}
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
        </header>

        <main className="content-wrap">
          {globalError && <div className="error-inline">{globalError}</div>}

          {tab === "audit" && (
            <AuditView
              t={t}
              user={user}
              overview={overview}
              pendingIncomingCount={pendingIncomingCount}
              loading={auditLoading}
              onRunAudit={() => refreshWorkspace(user)}
              onInspectEvidence={(id) => setActiveEvidenceId(id)}
              onOpenIntake={() => setIntakeCaseId("")}
              onGoToHandovers={() => setTab("handovers")}
            />
          )}

          {tab === "cases" && (
            <CasesView
              t={t}
              lang={lang}
              user={user}
              sectorTerms={sectorTerms}
              cases={cases}
              onCreateCase={handleCreateCase}
              onChangeStatus={handleChangeCaseStatus}
              onOpenEvidenceForCase={(cId) => {
                handleSelectCaseFilter(cId);
                setTab("evidence");
              }}
              onOpenIntakeForCase={(cId) => setIntakeCaseId(cId)}
            />
          )}

          {tab === "evidence" && (
            <EvidenceView
              t={t}
              lang={lang}
              user={user}
              sectorTerms={sectorTerms}
              cases={cases}
              evidenceList={evidenceList}
              selectedCaseId={selectedCaseId}
              onSelectCaseId={handleSelectCaseFilter}
              onInspectEvidence={(id) => setActiveEvidenceId(id)}
              onOpenIntake={(cId) => setIntakeCaseId(cId || "")}
              onDownloadPdf={(id) =>
                api.downloadPdfReport(id).catch((e) => setGlobalError(e.message))
              }
            />
          )}

          {tab === "analysis" && (
            <LogAnalysisView
              user={user}
              overview={overview}
              evidenceList={evidenceList}
              initialEvidenceId={analysisTargetId}
              onMutated={() => refreshWorkspace(user)}
            />
          )}

          {tab === "handovers" && (
            <HandoversView
              lang={lang}
              user={user}
              sectorTerms={sectorTerms}
              handovers={handovers}
              onMutated={() => refreshWorkspace(user)}
              onInspectEvidence={(id) => setActiveEvidenceId(id)}
            />
          )}

          {tab === "security" && (
            <SecurityOpsView
              lang={lang}
              user={user}
              sectorTerms={sectorTerms}
              evidenceList={evidenceList}
              onInspectEvidence={(id) => setActiveEvidenceId(id)}
              onAlertsChanged={(count) => setOpenSecurityAlerts(count)}
            />
          )}

          {tab === "courtroom" && (
            <CourtroomVerifierView t={t} lang={lang} user={user} sectorTerms={sectorTerms} />
          )}

          {tab === "attacklab" && canUseAttackLab && (
            <AttackLabView
              evidenceList={evidenceList}
              onMutated={() => refreshWorkspace(user)}
              onInspectEvidence={(id) => setActiveEvidenceId(id)}
            />
          )}

          {tab === "users" && user.role === "ADMIN" && (
            <UsersView
              t={t}
              lang={lang}
              sectorTerms={sectorTerms}
              currentUser={user}
              users={usersList}
              onCreateUser={handleCreateUser}
              onUpdateUser={handleUpdateUser}
            />
          )}
        </main>
      </div>

      {intakeCaseId !== null && (
        <EvidenceIntakeModal
          sectorTerms={sectorTerms}
          cases={cases}
          defaultCaseId={intakeCaseId}
          onClose={() => setIntakeCaseId(null)}
          onUploaded={handleUploadedEvidence}
        />
      )}

      {activeEvidenceId && (
        <EvidenceDossierModal
          t={t}
          lang={lang}
          user={user}
          sectorTerms={sectorTerms}
          evidenceId={activeEvidenceId}
          onClose={() => setActiveEvidenceId(null)}
          onMutated={() => refreshWorkspace(user)}
          onOpenLogAnalysis={(evId) => {
            setActiveEvidenceId(null);
            setAnalysisTargetId(evId);
            setTab("analysis");
          }}
        />
      )}
    </div>
  );
}
