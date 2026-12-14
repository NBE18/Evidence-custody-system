import { Eye, Plus, FileText } from "lucide-react";

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function EvidenceView({
  t,
  user,
  cases,
  evidenceList,
  selectedCaseId,
  onSelectCaseId,
  onInspectEvidence,
  onOpenIntake,
  onDownloadPdf,
}) {
  const canIntake = user.role === "ADMIN" || user.role === "INVESTIGATOR";

  return (
    <div className="card">
      <div className="card-header">
        <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
          <h3>Sealed Digital Evidence Registry</h3>
          <select
            value={selectedCaseId}
            onChange={(e) => onSelectCaseId(e.target.value)}
            style={{
              padding: "6px 10px",
              borderRadius: 7,
              background: "#080f1f",
              color: "#e2e8f0",
              border: "1px solid rgba(148,163,184,0.28)",
              fontSize: "0.83rem",
            }}
          >
            <option value="">All Investigation Cases</option>
            {cases.map((c) => (
              <option key={c.id} value={c.id}>
                {c.caseNumber} — {c.title}
              </option>
            ))}
          </select>
        </div>

        {canIntake && (
          <button
            className="btn btn-primary btn-sm"
            onClick={() => onOpenIntake(selectedCaseId)}
          >
            <Plus size={14} />
            {t.sealEvidenceBtn}
          </button>
        )}
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Evidence ID</th>
              <th>Case</th>
              <th>File & Size</th>
              <th>Original SHA-256</th>
              <th>Custodian</th>
              <th>Status</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {evidenceList.length === 0 ? (
              <tr>
                <td colSpan={7} style={{ textAlign: "center", padding: 28, color: "#64748b" }}>
                  {t.noEvidenceYet}
                </td>
              </tr>
            ) : (
              evidenceList.map((ev) => (
                <tr key={ev.id}>
                  <td className="mono" style={{ fontWeight: 700 }}>
                    {ev.id}
                  </td>
                  <td>{ev.caseNumber}</td>
                  <td>
                    <strong>{ev.originalFilename}</strong>
                    <div style={{ fontSize: "0.75rem", color: "#64748b" }}>
                      {formatSize(ev.sizeBytes)} • {ev.collectionPlace}
                    </div>
                  </td>
                  <td className="mono" title={ev.sha256}>
                    {ev.sha256.slice(0, 16)}…{ev.sha256.slice(-8)}
                  </td>
                  <td>
                    {ev.currentHolderName}
                    <div style={{ fontSize: "0.73rem", color: "#64748b" }}>
                      {ev.currentHolderRole}
                    </div>
                  </td>
                  <td>
                    <span className="badge badge-blue">{ev.status}</span>
                  </td>
                  <td>
                    <div style={{ display: "flex", gap: 6 }}>
                      <button
                        className="btn btn-primary btn-sm"
                        onClick={() => onInspectEvidence(ev.id)}
                      >
                        <Eye size={13} /> {t.inspectDossier}
                      </button>
                      <button
                        className="btn btn-secondary btn-sm"
                        title={t.exportPdfBtn}
                        onClick={() => onDownloadPdf(ev.id)}
                      >
                        <FileText size={13} /> PDF
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
