import { useState } from "react";
import { api } from "../api.js";
import { formatRoleLabel } from "../i18n.js";

export function HandoversView({
  lang = "en",
  user,
  sectorTerms,
  handovers,
  onMutated,
  onInspectEvidence,
}) {
  const [busyId, setBusyId] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const pendingIncoming = handovers.filter(
    (h) => h.status === "PENDING" && h.toUserId === user.id
  );
  const otherHandovers = handovers.filter(
    (h) => !(h.status === "PENDING" && h.toUserId === user.id)
  );

  async function handleAccept(h) {
    setBusyId(h.id);
    setError("");
    setNotice("");
    try {
      await api.acceptHandover(h.id);
      setNotice(
        `Countersigned handover ${h.handoverCode} for ${h.evidenceId}. Pre-transfer integrity verified and dual-party transfer recorded.`
      );
      onMutated();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyId("");
    }
  }

  async function handleReject(h) {
    setBusyId(h.id);
    setError("");
    setNotice("");
    try {
      await api.rejectHandover(h.id);
      setNotice(`Handover ${h.handoverCode} updated.`);
      onMutated();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyId("");
    }
  }

  return (
    <div>
      {error && <div className="error-inline">{error}</div>}
      {notice && <div className="status-strip ok">{notice}</div>}

      <div className="panel" style={{ marginBottom: 20 }}>
        <div className="panel-header">
          <h2>Incoming Handovers Awaiting Countersignature ({pendingIncoming.length})</h2>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Code</th>
                <th>Exhibit</th>
                <th>{sectorTerms?.releasingActorCol || "Releasing Officer"}</th>
                <th>Reason</th>
                <th>Target Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {pendingIncoming.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: "center", padding: 28, color: "var(--ink-muted)" }}>
                    No incoming custody handovers awaiting your signature.
                  </td>
                </tr>
              ) : (
                pendingIncoming.map((h) => (
                  <tr key={h.id}>
                    <td className="mono" style={{ fontWeight: 600 }}>
                      {h.handoverCode}
                    </td>
                    <td>
                      <div className="mono" style={{ fontWeight: 600 }}>
                        {h.evidenceId}
                      </div>
                      <div style={{ fontSize: 12, color: "var(--ink-muted)" }}>
                        {h.originalFilename} · {h.caseNumber}
                      </div>
                    </td>
                    <td>
                      {h.fromUserName}{" "}
                      <span className="mono" style={{ color: "var(--ink-muted)" }}>
                        ({formatRoleLabel(h.fromUserRole, user.sectorMode, lang)})
                      </span>
                    </td>
                    <td>{h.reason}</td>
                    <td>
                      <span className="tag">{h.proposedStatus}</span>
                    </td>
                    <td>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        <button
                          className="btn btn-primary btn-sm"
                          disabled={busyId === h.id}
                          onClick={() => handleAccept(h)}
                        >
                          {busyId === h.id ? "Verifying..." : "Verify & countersign"}
                        </button>
                        <button
                          className="btn btn-danger-outline btn-sm"
                          disabled={busyId === h.id}
                          onClick={() => handleReject(h)}
                        >
                          Reject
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

      <div className="panel">
        <div className="panel-header">
          <h2>Handover History ({otherHandovers.length})</h2>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Code</th>
                <th>Exhibit</th>
                <th>Transfer Path</th>
                <th>Reason</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {otherHandovers.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: "center", padding: 28, color: "var(--ink-muted)" }}>
                    No handover records yet. Initiate a dual-party handover from any exhibit dossier.
                  </td>
                </tr>
              ) : (
                otherHandovers.map((h) => (
                  <tr key={h.id}>
                    <td className="mono">{h.handoverCode}</td>
                    <td className="mono" style={{ fontWeight: 600 }}>
                      {h.evidenceId}
                    </td>
                    <td>
                      {h.fromUserName} → <strong>{h.toUserName}</strong>
                    </td>
                    <td>{h.reason}</td>
                    <td>
                      <span
                        className={`tag ${
                          h.status === "ACCEPTED"
                            ? "tag-ok"
                            : h.status === "PENDING"
                            ? "tag-warn"
                            : "tag-breach"
                        }`}
                      >
                        {h.status}
                      </span>
                    </td>
                    <td>
                      <div style={{ display: "flex", gap: 6 }}>
                        <button
                          className="btn btn-secondary btn-sm"
                          onClick={() => onInspectEvidence(h.evidenceId)}
                        >
                          Inspect
                        </button>
                        {h.status === "PENDING" &&
                          (h.fromUserId === user.id || user.role === "ADMIN") && (
                            <button
                              className="btn btn-danger-outline btn-sm"
                              disabled={busyId === h.id}
                              onClick={() => handleReject(h)}
                            >
                              Cancel
                            </button>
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
    </div>
  );
}
