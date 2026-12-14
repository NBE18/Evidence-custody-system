import { useState } from "react";
import { UserPlus } from "lucide-react";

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
    <div className="card">
      <div className="card-header">
        <h3>{t.officersTitle}</h3>
        <button className="btn btn-primary btn-sm" onClick={() => setShowCreate(true)}>
          <UserPlus size={14} /> {t.createOfficerBtn}
        </button>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Full Name</th>
              <th>Email</th>
              <th>Assigned Role</th>
              <th>Account State</th>
              <th>Controls</th>
            </tr>
          </thead>
          <tbody>
            {users.map((u) => {
              const isSelf = u.id === currentUser.id;
              return (
                <tr key={u.id}>
                  <td>
                    <strong>{u.fullName}</strong> {isSelf && "(You)"}
                  </td>
                  <td>{u.email}</td>
                  <td>
                    <span className="badge badge-blue">{u.role}</span>
                  </td>
                  <td>
                    <span className={`badge ${u.isActive ? "badge-ok" : "badge-danger"}`}>
                      {u.isActive ? "ACTIVE" : "DISABLED"}
                    </span>
                  </td>
                  <td>
                    {!isSelf && (
                      <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                        <select
                          value={u.role}
                          onChange={(e) => onUpdateUser(u.id, { role: e.target.value })}
                          style={{
                            padding: "4px 8px",
                            borderRadius: 6,
                            background: "#080f1f",
                            color: "#e2e8f0",
                            border: "1px solid rgba(148,163,184,0.28)",
                            fontSize: "0.78rem",
                          }}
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
              <h2>Register Forensic Officer Account</h2>
              <button className="btn btn-secondary btn-sm" onClick={() => setShowCreate(false)}>
                ✕
              </button>
            </div>
            <form onSubmit={handleCreate}>
              <div className="modal-body">
                {error && <div className="banner-error">{error}</div>}
                <div className="field">
                  <label>Full Name & Rank *</label>
                  <input
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="e.g. Inspector Tabi Emmanuel"
                  />
                </div>
                <div className="field">
                  <label>Official Email *</label>
                  <input
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="tabi@cyber.cm"
                  />
                </div>
                <div className="field">
                  <label>Initial Password (min 10 chars) *</label>
                  <input
                    type="password"
                    required
                    minLength={10}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label>Role *</label>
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
                  {saving ? "Saving..." : "Create Account"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
