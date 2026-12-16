import { useState } from "react";
import { Plus } from "lucide-react";
import { formatRoleLabel } from "../i18n.js";

const ROLES = ["ADMIN", "INVESTIGATOR", "ANALYST", "AUDITOR"];

export function UsersView({
  t,
  lang = "en",
  sectorTerms,
  currentUser,
  users,
  onCreateUser,
  onUpdateUser,
}) {
  const [showCreate, setShowCreate] = useState(false);
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("INVESTIGATOR");
  const [accreditationRef, setAccreditationRef] = useState("");
  const [accreditationDate, setAccreditationDate] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  async function handleCreate(e) {
    e.preventDefault();
    setError("");
    setSaving(true);
    try {
      const payload = { fullName, email, password, role };
      if (accreditationRef.trim()) payload.accreditationRef = accreditationRef.trim();
      if (accreditationDate) {
        payload.accreditationExpiresAt = Date.parse(`${accreditationDate}T23:59:59Z`);
      }
      await onCreateUser(payload);
      setFullName("");
      setEmail("");
      setPassword("");
      setAccreditationRef("");
      setAccreditationDate("");
      setShowCreate(false);
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  }

  function renewOneYear(u) {
    const oneYear = Date.now() + 365 * 24 * 60 * 60 * 1000;
    onUpdateUser(u.id, {
      accreditationRef: u.accreditationRef || `OPJ-CM-${new Date().getFullYear()}`,
      accreditationExpiresAt: oneYear,
    });
  }

  const now = Date.now();

  return (
    <div className="panel">
      <div className="panel-header">
        <h2>{sectorTerms?.officersTitle || t.officersTitle}</h2>
        <button className="btn btn-primary btn-sm" onClick={() => setShowCreate(true)}>
          <Plus size={13} /> {sectorTerms?.createOfficerBtn || t.createOfficerBtn}
        </button>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{sectorTerms?.custodianCol || "Officer"} Name</th>
              <th>Email</th>
              <th>Sector Role</th>
              <th>{sectorTerms?.accreditationCol || "OPJ / Forensic Accreditation"}</th>
              <th>Ed25519 Key Fingerprint</th>
              <th>Status</th>
              <th>Controls</th>
            </tr>
          </thead>
          <tbody>
            {users.map((u) => {
              const isSelf = u.id === currentUser.id;
              const isExpired =
                u.accreditationExpiresAt && Number(u.accreditationExpiresAt) < now;
              return (
                <tr key={u.id}>
                  <td>
                    <strong>{u.fullName}</strong>{" "}
                    {isSelf && <span style={{ color: "var(--ink-muted)" }}>(you)</span>}
                  </td>
                  <td className="mono">{u.email}</td>
                  <td>
                    <span className="tag">
                      {u.roleLabels?.[lang] ||
                        formatRoleLabel(u.role, currentUser.sectorMode, lang)}
                    </span>
                    <div className="mono" style={{ fontSize: 10.5, color: "var(--ink-muted)", marginTop: 2 }}>
                      {u.canonicalRole || u.role}
                    </div>
                  </td>
                  <td>
                    {isExpired ? (
                      <div>
                        <span className="tag tag-breach">EXPIRED</span>
                        <div className="mono" style={{ fontSize: 11, marginTop: 2 }}>
                          {u.accreditationRef || "OPJ"} ·{" "}
                          {new Date(Number(u.accreditationExpiresAt))
                            .toISOString()
                            .slice(0, 10)}
                        </div>
                      </div>
                    ) : u.accreditationRef || u.accreditationExpiresAt ? (
                      <div>
                        <span className="tag tag-ok">VALIDATED</span>
                        <div className="mono" style={{ fontSize: 11, marginTop: 2 }}>
                          {u.accreditationRef || "OPJ"}
                          {u.accreditationExpiresAt
                            ? ` · exp ${new Date(Number(u.accreditationExpiresAt))
                                .toISOString()
                                .slice(0, 10)}`
                            : ""}
                        </div>
                      </div>
                    ) : (
                      <span className="mono" style={{ fontSize: 11.5, color: "var(--ink-muted)" }}>
                        Active standing
                      </span>
                    )}
                  </td>
                  <td
                    className="mono"
                    style={{ fontSize: 11.5, color: "var(--ink-muted)" }}
                    title={
                      u.keyFingerprint ||
                      "Ed25519 key pair provisioned automatically on first custody action"
                    }
                  >
                    {u.keyFingerprint
                      ? `${u.keyFingerprint.slice(0, 16)}…`
                      : "Pending first sign"}
                  </td>
                  <td>
                    <span className={`tag ${u.isActive ? "tag-ok" : "tag-breach"}`}>
                      {u.isActive ? "ACTIVE" : "DISABLED"}
                    </span>
                  </td>
                  <td>
                    <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
                      {!isSelf && (
                        <>
                          <select
                            className="control-select"
                            aria-label={`Role for ${u.fullName}`}
                            value={u.role}
                            onChange={(e) => onUpdateUser(u.id, { role: e.target.value })}
                          >
                            {ROLES.map((r) => (
                              <option key={r} value={r}>
                                {formatRoleLabel(r, currentUser.sectorMode, lang)} ({r})
                              </option>
                            ))}
                          </select>
                          <button
                            className="btn btn-secondary btn-sm"
                            onClick={() => onUpdateUser(u.id, { isActive: !u.isActive })}
                          >
                            {u.isActive ? "Disable" : "Re-enable"}
                          </button>
                        </>
                      )}
                      {u.role !== "AUDITOR" && (
                        <button
                          className="btn btn-secondary btn-sm"
                          title="Validate / renew officer OPJ or forensic accreditation for 1 year"
                          onClick={() => renewOneYear(u)}
                        >
                          {isExpired ? "Renew OPJ" : "Certify +1yr"}
                        </button>
                      )}
                    </div>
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
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                  <div className="field">
                    <label>Assigned role *</label>
                    <select value={role} onChange={(e) => setRole(e.target.value)}>
                      {ROLES.map((r) => (
                        <option key={r} value={r}>
                          {formatRoleLabel(r, currentUser.sectorMode, lang)} ({r})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="field">
                    <label>Accreditation expiry (optional)</label>
                    <input
                      type="date"
                      value={accreditationDate}
                      onChange={(e) => setAccreditationDate(e.target.value)}
                    />
                  </div>
                </div>
                <div className="field">
                  <label>OPJ / Sworn Forensic Expert Reference (2005 CPC)</label>
                  <input
                    value={accreditationRef}
                    onChange={(e) => setAccreditationRef(e.target.value)}
                    placeholder="OPJ-CM-2026-DGSN-084 / Expert Cour d'Appel"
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
