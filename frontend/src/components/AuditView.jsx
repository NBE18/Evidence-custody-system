import { useState } from "react";
import { RefreshCw, Plus, Copy, Check, ShieldAlert, ArrowRightLeft } from "lucide-react";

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
  const healthy = overview ? overview.systemHealthy : true;

  function copyMerkle() {
    if (!overview?.merkleRoot) return;
    navigator.clipboard?.writeText(overview.merkleRoot);
    setCopiedMerkle(true);
    setTimeout(() => setCopiedMerkle(false), 1500);
  }

  return (
    <div>
      {pendingIncomingCount > 0 && (
        <div className="status-strip warn">
          <span>
            <ArrowRightLeft size={14} style={{ verticalAlign: "-2px", marginRight: 6 }} />
            {pendingIncomingCount} incoming dual-party custody handover(s) awaiting your countersignature.
          </span>
          <button className="btn btn-primary btn-sm" onClick={onGoToHandovers}>
            Review handovers
          </button>
        </div>
      )}

      {overview && (
        <div className={`status-strip ${healthy ? "ok" : "breach"}`}>
          <span>{healthy ? t.systemHealthyBanner : t.systemTamperedBanner}</span>
          <button className="btn btn-secondary btn-sm" onClick={onRunAudit} disabled={loading}>
            <RefreshCw size={13} />
            {loading ? t.auditing : t.runFullAudit}
          </button>
        </div>
      )}

      {/* Horizontal Swiss Metric Strip */}
      <div className="metric-strip">
        <div className="metric-cell">
          <label>{t.kpiCases}</label>
          <strong>
            {totals.openCases} / {totals.cases}
          </strong>
        </div>
        <div className="metric-cell">
          <label>{t.kpiEvidence}</label>
          <strong>{totals.evidenceItems}</strong>
        </div>
        <div className="metric-cell ok">
          <label>{t.kpiIntact}</label>
          <strong>{totals.intactItems}</strong>
        </div>
        <div className={`metric-cell ${totals.tamperedItems > 0 ? "breach" : ""}`}>
          <label>{t.kpiTampered}</label>
          <strong>{totals.tamperedItems}</strong>
        </div>
        <div className="metric-cell">
          <label>{t.kpiLogs}</label>
          <strong>{totals.custodyLogEntries}</strong>
        </div>
      </div>

      {/* Global Merkle Root Hairline Bar */}
      <div className="merkle-bar">
        <div>
          <div className="merkle-bar-label">Global Forensic Merkle Root (SHA-256)</div>
          <div className="merkle-bar-hash">{overview?.merkleRoot || "0".repeat(64)}</div>
        </div>
        <button className="btn btn-secondary btn-sm" onClick={copyMerkle}>
          {copiedMerkle ? <Check size={13} /> : <Copy size={13} />}
          {copiedMerkle ? "Copied" : "Copy root"}
        </button>
      </div>

      {/* Vault Integrity Table */}
      <div className="panel">
        <div className="panel-header">
          <h2>Exhibit Integrity Ledger</h2>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            {canIntake && (
              <>
                <button className="btn btn-primary btn-sm" onClick={() => onOpenIntake()}>
                  <Plus size={13} /> {t.sealEvidenceBtn}
                </button>
                <button className="btn btn-secondary btn-sm" onClick={onGoToAttackLab}>
                  <ShieldAlert size={13} /> Tamper simulation
                </button>
              </>
            )}
            <button className="btn btn-secondary btn-sm" onClick={onRunAudit} disabled={loading}>
              <RefreshCw size={13} /> {loading ? t.auditing : t.runFullAudit}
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
                <th>Custodian</th>
                <th>Entries</th>
                <th>Verification</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 ? (
                <tr>
                  <td colSpan={7} style={{ textAlign: "center", padding: 32, color: "var(--ink-muted)" }}>
                    {t.noEvidenceYet}
                  </td>
                </tr>
              ) : (
                items.map((item) => (
                  <tr key={item.evidenceId}>
                    <td className="mono" style={{ fontWeight: 600 }}>
                      {item.evidenceId}
                    </td>
                    <td className="mono">{item.caseNumber}</td>
                    <td>{item.originalFilename}</td>
                    <td>{item.currentHolderName}</td>
                    <td className="mono">{item.totalEntries}</td>
                    <td>
                      {item.overallValid ? (
                        <span className="tag tag-ok">{t.intactBadge}</span>
                      ) : (
                        <div>
                          <span className="tag tag-breach">{t.tamperedBadge}</span>
                          <div style={{ fontSize: 11.5, color: "var(--status-breach)", marginTop: 3 }}>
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
