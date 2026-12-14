import { useState } from "react";
import {
  ShieldAlert,
  ShieldCheck,
  RefreshCw,
  Eye,
  Plus,
  Copy,
  Check,
  Zap,
  ArrowRightLeft,
} from "lucide-react";

export function AuditView({
  t,
  user,
  overview,
  pendingIncomingCount,
  loading,
  onRunAudit,
  onInspectEvidence,
  onOpenIntake,
  onGoToHandovers,
  onGoToAttackLab,
}) {
  const [copiedMerkle, setCopiedMerkle] = useState(false);

  const totals = overview?.totals || {
    openCases: 0,
    cases: 0,
    evidenceItems: 0,
    intactItems: 0,
    tamperedItems: 0,
    custodyLogEntries: 0,
  };
  const items = overview?.items || [];
  const canIntake = user.role === "ADMIN" || user.role === "INVESTIGATOR";

  const integrityPct =
    totals.evidenceItems === 0
      ? 100
      : Math.round((totals.intactItems / totals.evidenceItems) * 100);
  const healthy = overview ? overview.systemHealthy : true;
  const radius = 46;
  const circumference = 2 * Math.PI * radius;
  const strokeOffset = circumference * (1 - integrityPct / 100);

  function copyMerkle() {
    if (!overview?.merkleRoot) return;
    navigator.clipboard?.writeText(overview.merkleRoot);
    setCopiedMerkle(true);
    setTimeout(() => setCopiedMerkle(false), 1600);
  }

  return (
    <div>
      {pendingIncomingCount > 0 && (
        <div className="banner banner-warn">
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <ArrowRightLeft size={20} />
            <span>
              You have {pendingIncomingCount} incoming dual-party custody handover(s) awaiting
              your cryptographic countersignature.
            </span>
          </div>
          <button className="btn btn-primary btn-sm" onClick={onGoToHandovers}>
            Review & Countersign
          </button>
        </div>
      )}

      {overview && (
        <div className={`banner ${healthy ? "banner-ok" : "banner-danger"}`}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            {healthy ? <ShieldCheck size={22} /> : <ShieldAlert size={22} />}
            <span>{healthy ? t.systemHealthyBanner : t.systemTamperedBanner}</span>
          </div>
          <button className="btn btn-secondary btn-sm" onClick={onRunAudit} disabled={loading}>
            <RefreshCw size={14} />
            {loading ? t.auditing : t.runFullAudit}
          </button>
        </div>
      )}

      {/* Command Center Integrity Gauge + Global Merkle Root + KPI Telemetry */}
      <div className="command-hero">
        <div className={`score-card ${!healthy ? "compromised" : ""}`}>
          <div className="score-ring-wrap">
            <svg width="112" height="112" viewBox="0 0 112 112">
              <circle
                cx="56"
                cy="56"
                r={radius}
                fill="none"
                stroke="rgba(148,163,184,0.16)"
                strokeWidth="9"
              />
              <circle
                cx="56"
                cy="56"
                r={radius}
                fill="none"
                stroke={healthy ? "#10b981" : "#ef4444"}
                strokeWidth="9"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={strokeOffset}
                transform="rotate(-90 56 56)"
                style={{ transition: "stroke-dashoffset 0.5s ease" }}
              />
            </svg>
            <div className="score-ring-text">
              <strong style={{ color: healthy ? "#34d399" : "#f87171" }}>
                {integrityPct}%
              </strong>
              <small>{healthy ? "SEALED" : "BREACH"}</small>
            </div>
          </div>
          <div style={{ fontSize: "0.78rem", fontWeight: 700, color: "#cbd5e1" }}>
            Vault Integrity Index
          </div>
          <div style={{ fontSize: "0.71rem", color: "#64748b", marginTop: 2 }}>
            {totals.intactItems} / {totals.evidenceItems} exhibits intact
          </div>
        </div>

        <div>
          <div className="merkle-ribbon">
            <div>
              <div className="merkle-ribbon-label">
                Global Forensic Merkle Root (SHA-256 Tree Across All Sealed Exhibits)
              </div>
              <div className="merkle-hash">
                {overview?.merkleRoot || "0".repeat(64)}
              </div>
            </div>
            <button className="btn btn-secondary btn-sm" onClick={copyMerkle}>
              {copiedMerkle ? <Check size={14} /> : <Copy size={14} />}
              {copiedMerkle ? "Copied Root" : "Copy Root"}
            </button>
          </div>

          <div className="kpi-grid">
            <div className="kpi-card">
              <span>{t.kpiCases}</span>
              <strong>
                {totals.openCases} / {totals.cases}
              </strong>
            </div>
            <div className="kpi-card">
              <span>{t.kpiEvidence}</span>
              <strong>{totals.evidenceItems}</strong>
            </div>
            <div className="kpi-card ok">
              <span>{t.kpiIntact}</span>
              <strong>{totals.intactItems}</strong>
            </div>
            <div className={`kpi-card ${totals.tamperedItems > 0 ? "danger" : ""}`}>
              <span>{t.kpiTampered}</span>
              <strong>{totals.tamperedItems}</strong>
            </div>
            <div className="kpi-card">
              <span>{t.kpiLogs}</span>
              <strong>{totals.custodyLogEntries}</strong>
            </div>
          </div>
        </div>
      </div>

      {/* Live Vault Table */}
      <div className="card">
        <div className="card-header">
          <h3>Real-Time Forensic Vault & Ledger Telemetry</h3>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            {canIntake && (
              <>
                <button className="btn btn-primary btn-sm" onClick={() => onOpenIntake()}>
                  <Plus size={14} />
                  {t.sealEvidenceBtn}
                </button>
                <button className="btn btn-danger-outline btn-sm" onClick={onGoToAttackLab}>
                  <Zap size={14} /> Launch Live Breach Test
                </button>
              </>
            )}
            <button className="btn btn-secondary btn-sm" onClick={onRunAudit} disabled={loading}>
              <RefreshCw size={14} />
              {loading ? t.auditing : t.runFullAudit}
            </button>
          </div>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Exhibit ID</th>
                <th>Case</th>
                <th>Original File</th>
                <th>Current Custodian</th>
                <th>Chain Depth</th>
                <th>Cryptographic Verdict</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 ? (
                <tr>
                  <td colSpan={7} style={{ textAlign: "center", padding: 28, color: "#64748b" }}>
                    {t.noEvidenceYet}
                  </td>
                </tr>
              ) : (
                items.map((item) => (
                  <tr key={item.evidenceId}>
                    <td className="mono" style={{ fontWeight: 700, color: "#67e8f9" }}>
                      {item.evidenceId}
                    </td>
                    <td>{item.caseNumber}</td>
                    <td>{item.originalFilename}</td>
                    <td>{item.currentHolderName}</td>
                    <td className="mono">{item.totalEntries} blocks</td>
                    <td>
                      {item.overallValid ? (
                        <span className="badge badge-ok">
                          <ShieldCheck size={13} /> {t.intactBadge}
                        </span>
                      ) : (
                        <div>
                          <span className="badge badge-danger">
                            <ShieldAlert size={13} /> {t.tamperedBadge}
                          </span>
                          <div style={{ fontSize: "0.73rem", color: "#fca5a5", marginTop: 3 }}>
                            {item.summary}
                          </div>
                        </div>
                      )}
                    </td>
                    <td>
                      <button
                        className="btn btn-secondary btn-sm"
                        onClick={() => onInspectEvidence(item.evidenceId)}
                      >
                        <Eye size={14} />
                        {t.inspectDossier}
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
