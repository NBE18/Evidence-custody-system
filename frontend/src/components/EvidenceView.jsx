import { Plus, FileText } from "lucide-react";
import { formatRoleLabel } from "../i18n.js";

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function EvidenceView({
  t,
  lang = "en",
  user,
  sectorTerms,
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
    <div className="panel">
      <div className="panel-header">
        <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
          <h2>Encrypted Evidence Registry</h2>
          <select
            className="control-select"
            aria-label="Filter by case"
            value={selectedCaseId}
            onChange={(e) => onSelectCaseId(e.target.value)}
          >
            <option value="">All cases</option>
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
            <Plus size={13} /> {t.sealEvidenceBtn}
          </button>
        )}
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Exhibit ID</th>
              <th>Case</th>
              <th>Original File</th>
              <th>SHA-256 Digest</th>
              <th>{sectorTerms?.custodianCol || "Custodian"}</th>
              <th>Status</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {evidenceList.length === 0 ? (
              <tr>
                <td colSpan={7} style={{ textAlign: "center", padding: 32, color: "var(--ink-muted)" }}>
                  {t.noEvidenceYet}
                </td>
              </tr>
            ) : (
              evidenceList.map((ev) => (
                <tr key={ev.id}>
                  <td className="mono" style={{ fontWeight: 600 }}>
                    {ev.id}
                  </td>
                  <td className="mono">{ev.caseNumber}</td>
                  <td>
                    <div style={{ fontWeight: 600 }}>{ev.originalFilename}</div>
                    <div style={{ fontSize: 12, color: "var(--ink-muted)" }}>
                      {formatSize(ev.sizeBytes)} · {ev.collectionPlace}
                    </div>
                    {ev.organizationId &&
                      user.organizationId &&
                      ev.organizationId !== user.organizationId && (
                        <div style={{ marginTop: 4 }}>
                          <span className="tag tag-ok">
                            ESCALATED FROM {ev.organizationName || "ENTERPRISE SOC"}
                          </span>
                        </div>
                      )}
                  </td>
                  <td className="mono" title={ev.sha256}>
                    {ev.sha256.slice(0, 14)}…{ev.sha256.slice(-8)}
                  </td>
                  <td>
                    <div>{ev.currentHolderName}</div>
                    <div className="mono" style={{ fontSize: 11, color: "var(--ink-muted)" }}>
                      {formatRoleLabel(
                        ev.currentHolderRole,
                        ev.sectorMode || user.sectorMode,
                        lang
                      )}
                    </div>
                  </td>
                  <td>
                    <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                      <span className="tag">{ev.status}</span>
                      {ev.enterpriseFrozenAt && (
                        <span className="tag tag-warn">FROZEN · ESCALATED</span>
                      )}
                    </div>
                  </td>
                  <td>
                    <div style={{ display: "flex", gap: 6 }}>
                      <button
                        className="btn btn-primary btn-sm"
                        onClick={() => onInspectEvidence(ev.id)}
                      >
                        {t.inspectDossier}
                      </button>
                      <button
                        className="btn btn-secondary btn-sm"
                        title={sectorTerms?.exportPdfBtn || t.exportPdfBtn}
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
