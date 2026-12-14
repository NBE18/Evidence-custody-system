import { useCallback, useEffect, useState } from "react";
import {
  ShieldCheck,
  Briefcase,
  HardDrive,
  Users,
  LogOut,
  Activity,
  ArrowRightLeft,
  Zap,
  Scale,
} from "lucide-react";
import { api, getSavedToken, saveToken } from "./api.js";
import { translations } from "./i18n.js";
import { LoginView } from "./components/LoginView.jsx";
import { AuditView } from "./components/AuditView.jsx";
import { CasesView } from "./components/CasesView.jsx";
import { EvidenceView } from "./components/EvidenceView.jsx";
import { HandoversView } from "./components/HandoversView.jsx";
import { AttackLabView } from "./components/AttackLabView.jsx";
import { CourtroomVerifierView } from "./components/CourtroomVerifierView.jsx";
import { EvidenceIntakeModal } from "./components/EvidenceIntakeModal.jsx";
import { EvidenceDossierModal } from "./components/EvidenceDossierModal.jsx";
import { UsersView } from "./components/UsersView.jsx";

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
  const [selectedCaseId, setSelectedCaseId] = useState("");
  const [usersList, setUsersList] = useState([]);

  const [intakeCaseId, setIntakeCaseId] = useState(null);
  const [activeEvidenceId, setActiveEvidenceId] = useState(null);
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
        ];
        if (currentUser.role === "ADMIN") tasks.push(api.listUsers());

        const [auditRes, casesRes, evRes, handoversRes, usersRes] = await Promise.all(tasks);
        setOverview(auditRes);
        setCases(casesRes.cases);
        setEvidenceList(evRes.evidence);
        setHandovers(handoversRes.handovers);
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

  async function handleLogin(email, password) {
    const res = await api.login(email, password);
    saveToken(res.token);
    setUser(res.user);
    setPublicMode(false);
    setTab("audit");
    await refreshWorkspace(res.user, "");
  }

  function handleLogout() {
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
      <div style={{ padding: 50, textAlign: "center", color: "#67e8f9", fontFamily: "var(--mono)" }}>
        INITIALIZING CRYPTOGRAPHIC VAULT...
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
        onOpenPublicVerifier={() => setPublicMode(true)}
      />
    );
  }

  const pendingIncomingCount = handovers.filter(
    (h) => h.status === "PENDING" && h.toUserId === user.id
  ).length;
  const canUseAttackLab = user.role === "ADMIN" || user.role === "INVESTIGATOR";

  return (
    <div className="app-layout">
      <aside className="sidebar">
        <div className="sidebar-brand">
          <span className="brand-icon">
            <ShieldCheck size={20} />
          </span>
          <div>
            <h2>{t.appTitle}</h2>
            <span>ISO/IEC 27037 Vault</span>
          </div>
        </div>

        <nav className="nav-list">
          <button
            className={`nav-btn ${tab === "audit" ? "active" : ""}`}
            onClick={() => setTab("audit")}
          >
            <span className="nav-btn-left">
              <Activity size={17} /> {t.navAudit}
            </span>
          </button>

          <button
            className={`nav-btn ${tab === "cases" ? "active" : ""}`}
            onClick={() => setTab("cases")}
          >
            <span className="nav-btn-left">
              <Briefcase size={17} /> {t.navCases}
            </span>
          </button>

          <button
            className={`nav-btn ${tab === "evidence" ? "active" : ""}`}
            onClick={() => setTab("evidence")}
          >
            <span className="nav-btn-left">
              <HardDrive size={17} /> {t.navEvidence}
            </span>
          </button>

          <button
            className={`nav-btn ${tab === "handovers" ? "active" : ""}`}
            onClick={() => setTab("handovers")}
          >
            <span className="nav-btn-left">
              <ArrowRightLeft size={17} /> {t.navHandovers}
            </span>
            {pendingIncomingCount > 0 && (
              <span className="nav-pill-count">{pendingIncomingCount}</span>
            )}
          </button>

          <button
            className={`nav-btn ${tab === "courtroom" ? "active" : ""}`}
            onClick={() => setTab("courtroom")}
          >
            <span className="nav-btn-left">
              <Scale size={17} /> {t.navCourtroom}
            </span>
          </button>

          {canUseAttackLab && (
            <button
              className={`nav-btn nav-danger ${tab === "attacklab" ? "active" : ""}`}
              onClick={() => setTab("attacklab")}
            >
              <span className="nav-btn-left">
                <Zap size={17} /> {t.navAttackLab}
              </span>
            </button>
          )}

          {user.role === "ADMIN" && (
            <button
              className={`nav-btn ${tab === "users" ? "active" : ""}`}
              onClick={() => setTab("users")}
            >
              <span className="nav-btn-left">
                <Users size={17} /> {t.navUsers}
              </span>
            </button>
          )}
        </nav>

        <div className="sidebar-footer">
          <div className="user-chip">
            <strong>{user.fullName}</strong>
            <small>{user.role}</small>
          </div>
          <button className="btn btn-danger-outline btn-sm" onClick={handleLogout}>
            <LogOut size={14} /> {t.signOut}
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-title">
            <h1>{t.appSubtitle}</h1>
            <span>{t.standardBadge}</span>
          </div>
          <div className="topbar-actions">
            <span className="live-dot">
              <i /> SHA-256 • AES-256-GCM • MERKLE
            </span>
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
        </header>

        <main className="content-wrap">
          {globalError && <div className="banner-error">{globalError}</div>}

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
              onGoToAttackLab={() => setTab("attacklab")}
            />
          )}

          {tab === "cases" && (
            <CasesView
              t={t}
              user={user}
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
              user={user}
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

          {tab === "handovers" && (
            <HandoversView
              user={user}
              handovers={handovers}
              onMutated={() => refreshWorkspace(user)}
              onInspectEvidence={(id) => setActiveEvidenceId(id)}
            />
          )}

          {tab === "courtroom" && <CourtroomVerifierView t={t} />}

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
          cases={cases}
          defaultCaseId={intakeCaseId}
          onClose={() => setIntakeCaseId(null)}
          onUploaded={handleUploadedEvidence}
        />
      )}

      {activeEvidenceId && (
        <EvidenceDossierModal
          t={t}
          user={user}
          evidenceId={activeEvidenceId}
          onClose={() => setActiveEvidenceId(null)}
          onMutated={() => refreshWorkspace(user)}
        />
      )}
    </div>
  );
}
