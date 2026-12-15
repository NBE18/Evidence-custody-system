import { useState } from "react";
import { Plus } from "lucide-react";

const ROLES = ["ADMIN", "INVESTIGATOR", "ANALYST", "AUDITOR"];

export function UsersView({ t, currentUser, users, onCreateUser, onUpdateUser }) {
  const [showCreate, setShowCreate] = useState(false);
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("INVESTIGATOR");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  async function handleCreate(e) {
    e.preventDefault();
    setError("");
    setSaving(true);
    try {
      await onCreateUser({ fullName, email, password, role });
      setFullName("");
      setEmail("");
      setPassword("");
      setShowCreate(false);
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="panel">
      <div className="panel-header">
        <h2>{t.officersTitle}</h2>
        <button className="btn btn-primary btn-sm" onClick={() => setShowCreate(true)}>
          <Plus size={13} /> {t.createOfficerBtn}
        </button>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Officer Name</th>
              <th>Email</th>
              <th>Role</th>
              <th>Ed25519 Key Fingerprint</th>
              <th>Status</th>
              <th>Controls</th>
            </tr>
          </thead>
          <tbody>
            {users.map((u) => {
              const isSelf = u.id === currentUser.id;
              return (
                <tr key={u.id}>
                  <td>
                    <strong>{u.fullName}</strong> {isSelf && <span style={{ color: "var(--ink-muted)" }}>(you)</span>}
                  </td>
                  <td className="mono">{u.email}</td>
                  <td>
                    <span className="tag">{u.role}</span>
                  </td>
                  <td
                    className="mono"
                    style={{ fontSize: 11.5, color: "var(--ink-muted)" }}
                    title={u.keyFingerprint || "Ed25519 key pair provisioned automatically on first custody action"}
                  >
                    {u.keyFingerprint ? `${u.keyFingerprint.slice(0, 16)}…` : "Pending first sign"}
                  </td>
                  <td>
                    <span className={`tag ${u.isActive ? "tag-ok" : "tag-breach"}`}>
                      {u.isActive ? "ACTIVE" : "DISABLED"}
                    </span>
                  </td>
                  <td>
                    {!isSelf && (
                      <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                        <select
                          className="control-select"
                          aria-label={`Role for ${u.fullName}`}
                          value={u.role}
                          onChange={(e) => onUpdateUser(u.id, { role: e.target.value })}
                        >
                          {ROLES.map((r) => (
                            <option key={r} value={r}>
                              {r}
                            </option>
                          ))}
                        </select>
                        <button
                          className="btn btn-secondary btn-sm"
                          onClick={() => onUpdateUser(u.id, { isActive: !u.isActive })}
                        >
                          {u.isActive ? "Disable" : "Re-enable"}
                        </button>
                      </div>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {showCreate && (
        <div className="modal-backdrop" onClick={() => setShowCreate(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2>Register Forensic Officer</h2>
              <button className="btn btn-ghost btn-sm" onClick={() => setShowCreate(false)}>
                Close
              </button>
            </div>
            <form onSubmit={handleCreate}>
              <div className="modal-body">
                {error && <div className="error-inline">{error}</div>}
                <div className="field">
                  <label>Full name &amp; rank *</label>
                  <input
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Inspector Tabi Emmanuel"
                  />
                </div>
                <div className="field">
                  <label>Official email *</label>
                  <input
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="tabi@cyber.cm"
                  />
                </div>
                <div className="field">
                  <label>Initial password (min 10 characters) *</label>
                  <input
                    type="password"
                    required
                    minLength={10}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label>Assigned role *</label>
                  <select value={role} onChange={(e) => setRole(e.target.value)}>
                    {ROLES.map((r) => (
                      <option key={r} value={r}>
                        {r}
                      </option>
                    ))}
                  </select>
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
                  {saving ? "Saving..." : "Create officer"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
