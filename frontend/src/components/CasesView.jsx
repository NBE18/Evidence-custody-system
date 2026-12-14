import { useState } from "react";
import { Plus } from "lucide-react";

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
      <div className="panel">
        <div className="panel-header">
          <div className="filter-tabs" role="tablist" aria-label="Case status filter">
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
              <Plus size={13} /> {t.newCaseBtn}
            </button>
          )}
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Case Number</th>
                <th>Title &amp; Summary</th>
                <th>Lead Officer</th>
                <th>Status</th>
                <th>Opened</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {visibleCases.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: "center", padding: 32, color: "var(--ink-muted)" }}>
                    {t.noCasesYet}
                  </td>
                </tr>
              ) : (
                visibleCases.map((c) => (
                  <tr key={c.id}>
                    <td className="mono" style={{ fontWeight: 600 }}>
                      {c.caseNumber}
                    </td>
                    <td>
                      <div style={{ fontWeight: 600 }}>{c.title}</div>
                      {c.description && (
                        <div style={{ fontSize: 12, color: "var(--ink-muted)", marginTop: 2 }}>
                          {c.description}
                        </div>
                      )}
                    </td>
                    <td>{c.createdByName}</td>
                    <td>
                      <span className={`tag ${c.status === "OPEN" ? "tag-ok" : ""}`}>
                        {c.status}
                      </span>
                    </td>
                    <td className="mono">{new Date(c.createdAt).toLocaleDateString()}</td>
                    <td>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                        <button
                          className="btn btn-secondary btn-sm"
                          onClick={() => onOpenEvidenceForCase(c.id)}
                        >
                          Exhibits
                        </button>
                        {canManage && c.status === "OPEN" && (
                          <button
                            className="btn btn-primary btn-sm"
                            onClick={() => onOpenIntakeForCase(c.id)}
                          >
                            Register evidence
                          </button>
                        )}
                        {canManage && (
                          <select
                            className="control-select"
                            aria-label="Case status"
                            value={c.status}
                            onChange={(e) => onChangeStatus(c.id, e.target.value)}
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
              <button className="btn btn-ghost btn-sm" onClick={() => setShowCreate(false)}>
                Close
              </button>
            </div>
            <form onSubmit={submitCreate}>
              <div className="modal-body">
                {error && <div className="error-inline">{error}</div>}
                <div className="field">
                  <label htmlFor="case-title">Case title *</label>
                  <input
                    id="case-title"
                    required
                    minLength={3}
                    value={title}
                    onChange={(e) => setTitle(e.target.value)}
                    placeholder="Mobile Money SIM-Swap Investigation — Douala"
                  />
                </div>
                <div className="field">
                  <label htmlFor="case-desc">Investigation summary</label>
                  <textarea
                    id="case-desc"
                    rows={3}
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    placeholder="Legal reference under Law No. 2010/012, warrant details, unit..."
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
                  {saving ? "Creating..." : "Create case"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
