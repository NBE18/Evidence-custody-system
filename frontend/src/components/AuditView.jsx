import { ShieldAlert, ShieldCheck, RefreshCw, Eye, Plus } from "lucide-react";

export function AuditView({
  t,
  user,
  overview,
  loading,
  onRunAudit,
  onInspectEvidence,
  onOpenIntake,
}) {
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

  return (
    <div>
      {overview && (
        <div className={`banner ${overview.systemHealthy ? "banner-ok" : "banner-danger"}`}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            {overview.systemHealthy ? <ShieldCheck size={22} /> : <ShieldAlert size={22} />}
            <span>
              {overview.systemHealthy ? t.systemHealthyBanner : t.systemTamperedBanner}
            </span>
          </div>
          <button className="btn btn-secondary btn-sm" onClick={onRunAudit} disabled={loading}>
            <RefreshCw size={14} />
            {loading ? t.auditing : t.runFullAudit}
          </button>
        </div>
      )}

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

      <div className="card">
        <div className="card-header">
          <h3>Live Cryptographic Vault & Ledger Status</h3>
          <div style={{ display: "flex", gap: 8 }}>
            {canIntake && (
              <button className="btn btn-primary btn-sm" onClick={() => onOpenIntake()}>
                <Plus size={14} />
                {t.sealEvidenceBtn}
              </button>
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
                <th>Evidence ID</th>
                <th>Case</th>
                <th>Original File</th>
                <th>Current Custodian</th>
                <th>Chain Blocks</th>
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
                    <td className="mono" style={{ fontWeight: 700 }}>
                      {item.evidenceId}
                    </td>
                    <td>{item.caseNumber}</td>
                    <td>{item.originalFilename}</td>
                    <td>{item.currentHolderName}</td>
                    <td>{item.totalEntries} blocks</td>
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
                          <div style={{ fontSize: "0.73rem", color: "#b91c1c", marginTop: 3 }}>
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
