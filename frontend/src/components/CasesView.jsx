import { useState } from "react";
import { FolderPlus, Plus, Eye } from "lucide-react";

export function CasesView({
  t,
  user,
  cases,
  onCreateCase,
  onChangeStatus,
  onOpenEvidenceForCase,
  onOpenIntakeForCase,
}) {
  const [filter, setFilter] = useState("");
  const [showCreate, setShowCreate] = useState(false);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  const canManage = user.role === "ADMIN" || user.role === "INVESTIGATOR";
  const visibleCases = cases.filter((c) => !filter || c.status === filter);

  async function submitCreate(e) {
    e.preventDefault();
    setError("");
    setSaving(true);
    try {
      await onCreateCase({ title, description });
      setTitle("");
      setDescription("");
      setShowCreate(false);
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div>
      <div className="card">
        <div className="card-header">
          <div className="filter-tabs">
            {["", "OPEN", "CLOSED", "ARCHIVED"].map((st) => (
              <button
                key={st || "ALL"}
                className={`btn btn-sm ${filter === st ? "btn-primary" : "btn-secondary"}`}
                onClick={() => setFilter(st)}
              >
                {st || t.filterAll}
              </button>
            ))}
          </div>
          {canManage && (
            <button className="btn btn-primary btn-sm" onClick={() => setShowCreate(true)}>
              <FolderPlus size={15} />
              {t.newCaseBtn}
            </button>
          )}
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Case Number</th>
                <th>Title & Summary</th>
                <th>Lead Officer</th>
                <th>Status</th>
                <th>Created</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {visibleCases.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: "center", padding: 28, color: "#64748b" }}>
                    {t.noCasesYet}
                  </td>
                </tr>
              ) : (
                visibleCases.map((c) => (
                  <tr key={c.id}>
                    <td className="mono" style={{ fontWeight: 700 }}>
                      {c.caseNumber}
                    </td>
                    <td>
                      <strong>{c.title}</strong>
                      {c.description && (
                        <div style={{ fontSize: "0.78rem", color: "#64748b", marginTop: 2 }}>
                          {c.description}
                        </div>
                      )}
                    </td>
                    <td>{c.createdByName}</td>
                    <td>
                      <span
                        className={`badge ${
                          c.status === "OPEN"
                            ? "badge-ok"
                            : c.status === "CLOSED"
                            ? "badge-amber"
                            : "badge-slate"
                        }`}
                      >
                        {c.status}
                      </span>
                    </td>
                    <td>{new Date(c.createdAt).toLocaleDateString()}</td>
                    <td>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        <button
                          className="btn btn-secondary btn-sm"
                          onClick={() => onOpenEvidenceForCase(c.id)}
                        >
                          <Eye size={13} /> Evidence
                        </button>
                        {canManage && c.status === "OPEN" && (
                          <button
                            className="btn btn-primary btn-sm"
                            onClick={() => onOpenIntakeForCase(c.id)}
                          >
                            <Plus size={13} /> Add Evidence
                          </button>
                        )}
                        {canManage && (
                          <select
                            aria-label="Case status"
                            value={c.status}
                            onChange={(e) => onChangeStatus(c.id, e.target.value)}
                            style={{
                              fontSize: "0.77rem",
                              padding: "4px 7px",
                              borderRadius: 6,
                              background: "#080f1f",
                              color: "#e2e8f0",
                              border: "1px solid rgba(148,163,184,0.28)",
                            }}
                          >
                            <option value="OPEN">OPEN</option>
                            <option value="CLOSED">CLOSED</option>
                            <option value="ARCHIVED">ARCHIVED</option>
                          </select>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {showCreate && (
        <div className="modal-backdrop" onClick={() => setShowCreate(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2>Register Investigation Case</h2>
              <button className="btn btn-secondary btn-sm" onClick={() => setShowCreate(false)}>
                ✕
              </button>
            </div>
            <form onSubmit={submitCreate}>
              <div className="modal-body">
                {error && <div className="banner-error">{error}</div>}
                <div className="field">
                  <label>Case Title *</label>
                  <input
                    required
                    minLength={3}
                    value={title}
                    onChange={(e) => setTitle(e.target.value)}
                    placeholder="e.g. Mobile Money Phishing & SIM-Swap Ring — Douala"
                  />
                </div>
                <div className="field">
                  <label>Investigation Summary & Legal Context</label>
                  <textarea
                    rows={3}
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    placeholder="Offense reference under Cameroon Law No. 2010/012, warrant details, unit..."
                  />
                </div>
              </div>
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => setShowCreate(false)}
                >
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={saving}>
                  {saving ? "Creating..." : "Create Case"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
