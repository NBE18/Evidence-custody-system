import { useState } from "react";
import { CheckCircle2, XCircle, ShieldCheck, ArrowRightLeft, Eye } from "lucide-react";
import { api } from "../api.js";

export function HandoversView({
  user,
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
        `Countersigned handover ${h.handoverCode} for ${h.evidenceId}. Pre-transfer integrity verified intact and dual-party TRANSFERRED block sealed in custody ledger.`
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
      {error && <div className="banner-error">{error}</div>}
      {notice && (
        <div className="banner banner-ok">
          <div style={{ display: "flex", alignItems: "center", gap: 9 }}>
            <ShieldCheck size={19} />
            <span>{notice}</span>
          </div>
        </div>
      )}

      {/* Incoming Pending Handovers */}
      <div className="card" style={{ marginBottom: 18 }}>
        <div className="card-header">
          <h3 style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <ArrowRightLeft size={16} color="#fbbf24" /> Incoming Custody Handovers Awaiting Your
            Countersignature ({pendingIncoming.length})
          </h3>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Code</th>
                <th>Exhibit & File</th>
                <th>Releasing Officer</th>
                <th>Reason</th>
                <th>Proposed Status</th>
                <th>Actions (Integrity-Gated)</th>
              </tr>
            </thead>
            <tbody>
              {pendingIncoming.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: "center", padding: 24, color: "#64748b" }}>
                    No incoming custody handovers awaiting your signature right now.
                  </td>
                </tr>
              ) : (
                pendingIncoming.map((h) => (
                  <tr key={h.id}>
                    <td className="mono" style={{ color: "#fcd34d", fontWeight: 700 }}>
                      {h.handoverCode}
                    </td>
                    <td>
                      <strong className="mono" style={{ color: "#67e8f9" }}>
                        {h.evidenceId}
                      </strong>
                      <div style={{ fontSize: "0.75rem", color: "#94a3b8" }}>
                        {h.originalFilename} ({h.caseNumber})
                      </div>
                    </td>
                    <td>
                      {h.fromUserName}{" "}
                      <span style={{ fontSize: "0.74rem", color: "#94a3b8" }}>
                        ({h.fromUserRole})
                      </span>
                    </td>
                    <td>{h.reason}</td>
                    <td>
                      <span className="badge badge-blue">{h.proposedStatus}</span>
                    </td>
                    <td>
                      <div style={{ display: "flex", gap: 7, flexWrap: "wrap" }}>
                        <button
                          className="btn btn-success btn-sm"
                          disabled={busyId === h.id}
                          onClick={() => handleAccept(h)}
                        >
                          <CheckCircle2 size={14} />
                          {busyId === h.id ? "Verifying & Signing..." : "Verify & Countersign"}
                        </button>
                        <button
                          className="btn btn-danger-outline btn-sm"
                          disabled={busyId === h.id}
                          onClick={() => handleReject(h)}
                        >
                          <XCircle size={14} /> Reject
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

      {/* Outgoing & Historical Handovers */}
      <div className="card">
        <div className="card-header">
          <h3>Outgoing & Historical Dual-Party Handover Ledger ({otherHandovers.length})</h3>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Code</th>
                <th>Exhibit</th>
                <th>From → To</th>
                <th>Reason</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {otherHandovers.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: "center", padding: 24, color: "#64748b" }}>
                    No handover records yet. Initiate a Dual-Party Handover inside any Exhibit
                    Dossier.
                  </td>
                </tr>
              ) : (
                otherHandovers.map((h) => (
                  <tr key={h.id}>
                    <td className="mono">{h.handoverCode}</td>
                    <td className="mono" style={{ color: "#67e8f9" }}>
                      {h.evidenceId}
                    </td>
                    <td>
                      {h.fromUserName} → <strong>{h.toUserName}</strong>
                    </td>
                    <td>{h.reason}</td>
                    <td>
                      <span
                        className={`badge ${
                          h.status === "ACCEPTED"
                            ? "badge-ok"
                            : h.status === "PENDING"
                            ? "badge-amber"
                            : "badge-danger"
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
                          <Eye size={13} /> Dossier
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
