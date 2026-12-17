import { useCallback, useEffect, useState } from "react";
import {
  RefreshCw,
  AlertTriangle,
  ShieldCheck,
  Plus,
  CheckCircle2,
  ArrowUpRight,
  Award,
  Download,
} from "lucide-react";
import { api } from "../api.js";

function formatShortTs(ms) {
  if (!ms) return "—";
  return new Date(Number(ms)).toLocaleString([], {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function severityTagClass(sev) {
  if (sev === "CRITICAL" || sev === "HIGH") return "tag tag-breach";
  if (sev === "MEDIUM") return "tag tag-warn";
  return "tag";
}

export function SecurityOpsView({
  lang = "en",
  user,
  sectorTerms,
  evidenceList,
  onInspectEvidence,
  onAlertsChanged,
}) {
  const isEnterprise = Boolean(
    sectorTerms?.isEnterprise || user?.sectorMode === "ENTERPRISE_PRIVATE"
  );
  const [subTab, setSubTab] = useState("alerts"); // "alerts" | "incidents" | "compliance" | "entities" | "pki"
  const [alerts, setAlerts] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [report, setReport] = useState(null);
  const [pkiStatus, setPkiStatus] = useState(null);
  const [pkiCrl, setPkiCrl] = useState(null);
  const [verifyPem, setVerifyPem] = useState("");
  const [verifyResult, setVerifyResult] = useState(null);
  const [verifyingCert, setVerifyingCert] = useState(false);
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [loading, setLoading] = useState(false);
  const [sweeping, setSweeping] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  // Manual incident form
  const [showNewIncident, setShowNewIncident] = useState(false);
  const [incTitle, setIncTitle] = useState("");
  const [incSeverity, setIncSeverity] = useState("HIGH");
  const [incCategory, setIncCategory] = useState("CHAIN_OR_VAULT_BREACH");
  const [incEvidenceId, setIncEvidenceId] = useState("");
  const [incDesc, setIncDesc] = useState("");

  // Incident update state
  const [resStatus, setResStatus] = useState("INVESTIGATING");
  const [resType, setResType] = useState("CONTAINED");
  const [resNotes, setResNotes] = useState("");

  const canManage = user.role === "ADMIN" || user.role === "INVESTIGATOR";

  const loadData = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [alertsRes, incRes, compRes, pkiStatRes, pkiCrlRes] = await Promise.all([
        api.listSecurityAlerts(),
        api.listSecurityIncidents(),
        api.getComplianceReport(),
        api.getPkiStatus().catch(() => null),
        api.getPkiCrl().catch(() => null),
      ]);
      setAlerts(alertsRes.alerts || []);
      setIncidents(incRes.incidents || []);
      setReport(compRes);
      if (pkiStatRes) setPkiStatus(pkiStatRes);
      if (pkiCrlRes?.crl) setPkiCrl(pkiCrlRes.crl);
      if (onAlertsChanged) {
        const openCount = (alertsRes.alerts || []).filter(
          (a) => a.status === "OPEN" || a.status === "ACKNOWLEDGED"
        ).length;
        onAlertsChanged(openCount);
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [onAlertsChanged]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  async function handleRunSweep() {
    setSweeping(true);
    setError("");
    setNotice("");
    try {
      const res = await api.runSecuritySweep();
      setNotice(
        `Continuous monitoring sweep completed — ${res.openAlertsCount} active alert(s) and ${res.gaps.length} custody/preservation gap(s) evaluated.`
      );
      await loadData();
    } catch (err) {
      setError(err.message);
    } finally {
      setSweeping(false);
    }
  }

  async function handleAlertStatus(id, status) {
    setError("");
    try {
      await api.updateSecurityAlert(id, status);
      await loadData();
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleEscalate(alert) {
    setError("");
    setNotice("");
    try {
      const res = await api.escalateSecurityAlert(alert.id);
      setNotice(
        `Escalated alert #${alert.id} to formal incident ${res.incident.incidentCode}${
          res.incident.reportable
            ? ` (Reportable to: ${res.incident.reportingBodies.join(", ")})`
            : ""
        }.`
      );
      setSubTab("incidents");
      await loadData();
      setSelectedIncident(res.incident);
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleCreateIncident(e) {
    e.preventDefault();
    setError("");
    try {
      const res = await api.createSecurityIncident({
        title: incTitle,
        severity: incSeverity,
        category: incCategory,
        evidenceId: incEvidenceId || undefined,
        description: incDesc,
      });
      setShowNewIncident(false);
      setIncTitle("");
      setIncDesc("");
      setIncEvidenceId("");
      setNotice(`Opened formal incident ${res.incident.incidentCode}.`);
      await loadData();
      setSelectedIncident(res.incident);
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleInspectIncident(id) {
    setError("");
    try {
      const res = await api.getSecurityIncident(id);
      setSelectedIncident(res.incident);
      setResStatus(res.incident.status);
      setResType(res.incident.resolutionType || "CONTAINED");
      setResNotes("");
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleUpdateIncident(e) {
    e.preventDefault();
    if (!selectedIncident) return;
    setError("");
    try {
      const res = await api.updateSecurityIncident(selectedIncident.id, {
        status: resStatus,
        resolutionType: resStatus === "RESOLVED" ? resType : undefined,
        resolutionNotes: resStatus === "RESOLVED" ? resNotes : undefined,
        notes: resNotes || `Advanced incident state to ${resStatus}`,
      });
      setSelectedIncident(res.incident);
      setResNotes("");
      setNotice(`Updated incident ${res.incident.incidentCode} (${res.incident.status}).`);
      await loadData();
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleVerifyCert(e) {
    e.preventDefault();
    setVerifyingCert(true);
    setError("");
    setVerifyResult(null);
    try {
      const res = await api.verifyPkiCertificate(verifyPem);
      setVerifyResult(res.verification);
    } catch (err) {
      setError(err.message);
    } finally {
      setVerifyingCert(false);
    }
  }

  const openAlerts = alerts.filter(
    (a) => a.status === "OPEN" || a.status === "ACKNOWLEDGED"
  );
  const activeIncidents = incidents.filter((i) => i.status !== "RESOLVED");
  const gaps = report?.gaps || [];

  return (
    <div>
      {error && <div className="error-inline">{error}</div>}
      {notice && <div className="status-strip ok">{notice}</div>}

      {/* Top KPI Strip */}
      <div className="metric-strip">
        <div className={`metric-cell ${report?.readinessScore === 100 ? "ok" : ""}`}>
          <label>Process Readiness</label>
          <strong>{report ? `${report.readinessScore}%` : "—"}</strong>
        </div>
        <div className={`metric-cell ${openAlerts.length > 0 ? "breach" : "ok"}`}>
          <label>Open Alerts (Detect)</label>
          <strong>{openAlerts.length}</strong>
        </div>
        <div className={`metric-cell ${activeIncidents.length > 0 ? "breach" : ""}`}>
          <label>Active Incidents (Respond)</label>
          <strong>{activeIncidents.length}</strong>
        </div>
        <div className="metric-cell">
          <label>Custody / Policy Gaps</label>
          <strong>{gaps.length}</strong>
        </div>
        <div className="metric-cell">
          <label>Validated Entities</label>
          <strong>{report?.externalEntities?.length ?? 5}</strong>
        </div>
      </div>

      {/* Navigation Sub-Bar */}
      <div
        className="panel"
        style={{
          marginBottom: 20,
          padding: "12px 16px",
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: 10,
        }}
      >
        <div className="filter-tabs" role="tablist">
          <button
            type="button"
            className={`btn btn-sm ${subTab === "alerts" ? "btn-primary" : "btn-secondary"}`}
            onClick={() => setSubTab("alerts")}
          >
            Continuous Detection ({alerts.length})
          </button>
          <button
            type="button"
            className={`btn btn-sm ${subTab === "incidents" ? "btn-primary" : "btn-secondary"}`}
            onClick={() => setSubTab("incidents")}
          >
            Incident Register ({incidents.length})
          </button>
          <button
            type="button"
            className={`btn btn-sm ${subTab === "compliance" ? "btn-primary" : "btn-secondary"}`}
            onClick={() => setSubTab("compliance")}
          >
            Audit Your Processes &amp; Gaps ({gaps.length})
          </button>
          <button
            type="button"
            className={`btn btn-sm ${subTab === "entities" ? "btn-primary" : "btn-secondary"}`}
            onClick={() => setSubTab("entities")}
          >
            Cameroon Legal &amp; Entity Catalog
          </button>
          <button
            type="button"
            className={`btn btn-sm ${subTab === "pki" ? "btn-primary" : "btn-secondary"}`}
            onClick={() => setSubTab("pki")}
          >
            <Award size={12} /> ANTIC PKI &amp; CRL ({pkiCrl?.revokedCount ?? 0})
          </button>
        </div>

        <button
          type="button"
          className="btn btn-primary btn-sm"
          disabled={sweeping || loading}
          onClick={handleRunSweep}
        >
          <RefreshCw size={13} />
          {sweeping ? "Scanning vault & logs..." : "Run Monitoring & Gap Sweep"}
        </button>
      </div>

      {/* TAB 1: CONTINUOUS DETECTION ALERTS */}
      {subTab === "alerts" && (
        <div className="panel">
          <div className="panel-header">
            <h2>Detective Monitoring &amp; Threshold Alerts</h2>
            <span className="mono" style={{ fontSize: 11.5, color: "var(--ink-muted)" }}>
              {isEnterprise
                ? "Enterprise Engine: Law 2024/017 · ANTIC (Law 2010/012) · COBAC/ANIF · Legal Hold"
                : "Judicial Engine: 2005 CPC Procureur · ANTIC (Law 2010/012) · Law 2024/017"}
            </span>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Alert &amp; Legal Basis</th>
                  <th>Exhibit</th>
                  <th className="col-center">Hits</th>
                  <th>Status</th>
                  <th>Updated</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {alerts.length === 0 ? (
                  <tr>
                    <td
                      colSpan={7}
                      style={{ textAlign: "center", padding: 32, color: "var(--ink-muted)" }}
                    >
                      No security or chain-of-custody alerts triggered. Click &ldquo;Run Monitoring
                      &amp; Gap Sweep&rdquo; to verify all thresholds.
                    </td>
                  </tr>
                ) : (
                  alerts.map((a) => (
                    <tr
                      key={a.id}
                      className={
                        a.status === "OPEN" && a.severity === "CRITICAL" ? "row-tampered" : ""
                      }
                    >
                      <td>
                        <span className={severityTagClass(a.severity)}>{a.severity}</span>
                      </td>
                      <td>
                        <div style={{ fontWeight: 600 }}>{a.title}</div>
                        <div style={{ fontSize: 12, color: "var(--ink-muted)", marginTop: 2 }}>
                          {a.details}
                        </div>
                        {a.legalBasis && (
                          <div className="mono" style={{ fontSize: 11, marginTop: 3 }}>
                            Statute: {a.legalBasis}
                          </div>
                        )}
                      </td>
                      <td className="mono">
                        {a.evidenceId ? (
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            style={{ padding: "0 4px", height: 22 }}
                            onClick={() => onInspectEvidence(a.evidenceId)}
                          >
                            {a.evidenceId} <ArrowUpRight size={11} />
                          </button>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td className="mono col-center">{a.occurrences}</td>
                      <td>
                        <span
                          className={`tag ${
                            a.status === "CLOSED"
                              ? "tag-ok"
                              : a.status === "OPEN"
                              ? "tag-breach"
                              : ""
                          }`}
                        >
                          {a.status}
                        </span>
                      </td>
                      <td className="mono" style={{ color: "var(--ink-muted)" }}>
                        {formatShortTs(a.updatedAt)}
                      </td>
                      <td>
                        {canManage && (
                          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                            {a.status === "OPEN" && (
                              <button
                                type="button"
                                className="btn btn-secondary btn-sm"
                                onClick={() => handleAlertStatus(a.id, "ACKNOWLEDGED")}
                              >
                                Ack
                              </button>
                            )}
                            {!a.incidentId && a.status !== "CLOSED" && (
                              <button
                                type="button"
                                className="btn btn-primary btn-sm"
                                onClick={() => handleEscalate(a)}
                              >
                                Escalate
                              </button>
                            )}
                            {a.status !== "CLOSED" && (
                              <button
                                type="button"
                                className="btn btn-secondary btn-sm"
                                onClick={() => handleAlertStatus(a.id, "CLOSED")}
                              >
                                Close
                              </button>
                            )}
                          </div>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 2: BREACH INCIDENT REGISTER (RESPOND) */}
      {subTab === "incidents" && (
        <div className="panel">
          <div className="panel-header">
            <h2>Chain-of-Custody Breach Incident Register</h2>
            {canManage && (
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => setShowNewIncident(!showNewIncident)}
              >
                <Plus size={13} /> Open Incident
              </button>
            )}
          </div>

          {showNewIncident && canManage && (
            <form
              className="inline-drawer"
              style={{ margin: 16 }}
              onSubmit={handleCreateIncident}
            >
              <strong style={{ display: "block", marginBottom: 10, fontSize: 13 }}>
                Log Formal Chain-of-Custody / Security Incident
              </strong>
              <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr 1fr", gap: 10 }}>
                <div className="field">
                  <label>Incident title *</label>
                  <input
                    required
                    minLength={4}
                    value={incTitle}
                    onChange={(e) => setIncTitle(e.target.value)}
                    placeholder="Suspected storage media corruption on seized exhibit"
                  />
                </div>
                <div className="field">
                  <label>Severity *</label>
                  <select
                    value={incSeverity}
                    onChange={(e) => setIncSeverity(e.target.value)}
                  >
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="LOW">LOW</option>
                  </select>
                </div>
                <div className="field">
                  <label>Affected exhibit (optional)</label>
                  <select
                    value={incEvidenceId}
                    onChange={(e) => setIncEvidenceId(e.target.value)}
                  >
                    <option value="">— System-wide —</option>
                    {evidenceList.map((ev) => (
                      <option key={ev.id} value={ev.id}>
                        {ev.id} ({ev.originalFilename})
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div className="field">
                <label>Category</label>
                <select
                  value={incCategory}
                  onChange={(e) => setIncCategory(e.target.value)}
                >
                  <option value="CHAIN_OR_VAULT_BREACH">CHAIN_OR_VAULT_BREACH</option>
                  <option value="EXTERNAL_REINTEGRATION_FAILURE">
                    EXTERNAL_REINTEGRATION_FAILURE
                  </option>
                  <option value="REPEATED_AUTH_FAILURES">REPEATED_AUTH_FAILURES</option>
                  <option value="RETENTION_DEADLINE_EXPIRED">
                    RETENTION_DEADLINE_EXPIRED
                  </option>
                  {isEnterprise && (
                    <>
                      <option value="PERSONAL_DATA_BREACH">
                        PERSONAL_DATA_BREACH (Law No. 2024/017 &amp; ANTIC CIRT)
                      </option>
                      <option value="FINANCIAL_MOMO_FRAUD">
                        FINANCIAL_MOMO_FRAUD (COBAC / ANIF &amp; Risk Escalation)
                      </option>
                      <option value="INTERNAL_CIVIL_HR">
                        INTERNAL_CIVIL_HR (Internal General Counsel Legal Hold Only)
                      </option>
                    </>
                  )}
                </select>
              </div>
              <div className="field">
                <label>Incident findings &amp; initial containment *</label>
                <textarea
                  rows={2}
                  required
                  minLength={5}
                  value={incDesc}
                  onChange={(e) => setIncDesc(e.target.value)}
                  placeholder="Describe detection trigger, affected custody interval, and immediate quarantine action..."
                />
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <button type="submit" className="btn btn-primary btn-sm">
                  Register Incident
                </button>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => setShowNewIncident(false)}
                >
                  Cancel
                </button>
              </div>
            </form>
          )}

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Code</th>
                  <th>Severity</th>
                  <th>Title &amp; Statutory Reporting</th>
                  <th>Exhibit</th>
                  <th>Status</th>
                  <th>Opened</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {incidents.length === 0 ? (
                  <tr>
                    <td
                      colSpan={7}
                      style={{ textAlign: "center", padding: 32, color: "var(--ink-muted)" }}
                    >
                      No formal incidents recorded. Escalate any alert or open an incident above.
                    </td>
                  </tr>
                ) : (
                  incidents.map((inc) => (
                    <tr key={inc.id}>
                      <td className="mono" style={{ fontWeight: 600 }}>
                        {inc.incidentCode}
                      </td>
                      <td>
                        <span className={severityTagClass(inc.severity)}>{inc.severity}</span>
                      </td>
                      <td>
                        <div style={{ fontWeight: 600 }}>{inc.title}</div>
                        {inc.reportingBodies?.length > 0 && (
                          <div
                            className="mono"
                            style={{
                              fontSize: 11,
                              color: inc.reportable ? "var(--accent)" : "var(--ink-muted)",
                              marginTop: 3,
                            }}
                          >
                            {inc.reportable ? "Reportable: " : "Internal Routing: "}
                            {inc.reportingBodies.join(" · ")}
                          </div>
                        )}
                      </td>
                      <td className="mono">{inc.evidenceId || "—"}</td>
                      <td>
                        <span
                          className={`tag ${
                            inc.status === "RESOLVED"
                              ? "tag-ok"
                              : inc.status === "OPEN"
                              ? "tag-breach"
                              : "tag-warn"
                          }`}
                        >
                          {inc.status}
                        </span>
                      </td>
                      <td className="mono" style={{ color: "var(--ink-muted)" }}>
                        {formatShortTs(inc.openedAt)}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => handleInspectIncident(inc.id)}
                        >
                          Manage SOP
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {selectedIncident && (
            <div className="inline-drawer" style={{ margin: 16 }}>
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  marginBottom: 8,
                }}
              >
                <strong>
                  {selectedIncident.incidentCode} — {selectedIncident.title}
                </strong>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => setSelectedIncident(null)}
                >
                  Close
                </button>
              </div>
              <p style={{ fontSize: 13, margin: "0 0 10px", whiteSpace: "pre-line" }}>
                {selectedIncident.description}
              </p>
              {selectedIncident.reportingBodies?.length > 0 && (
                <div
                  className={`status-strip ${selectedIncident.reportable ? "warn" : "ok"}`}
                  style={{ marginBottom: 12 }}
                >
                  <span>
                    <AlertTriangle size={14} style={{ verticalAlign: "-2px", marginRight: 6 }} />
                    {selectedIncident.reportable
                      ? "Statutory / Regulatory notification required: "
                      : "Routed to Internal Legal Hold (zero premature criminal police alert): "}
                    <strong>{selectedIncident.reportingBodies.join(" | ")}</strong>
                  </span>
                </div>
              )}

              {/* Append-Only Incident Timeline */}
              <div style={{ marginBottom: 12 }}>
                <div className="mono" style={{ fontSize: 11, fontWeight: 600, marginBottom: 6 }}>
                  APPEND-ONLY RESPONSE TIMELINE ({selectedIncident.events?.length || 0})
                </div>
                {(selectedIncident.events || []).map((ev) => (
                  <div
                    key={ev.id}
                    className="mono"
                    style={{
                      fontSize: 11.5,
                      padding: "6px 8px",
                      borderLeft: "2px solid var(--border-strong)",
                      marginBottom: 4,
                      background: "var(--bg-canvas)",
                    }}
                  >
                    [{formatShortTs(ev.timestampMs)}] <strong>{ev.eventType}</strong> (
                    {ev.userName || "System"}) — {ev.notes}
                  </div>
                ))}
              </div>

              {canManage && (
                <form onSubmit={handleUpdateIncident}>
                  <div
                    style={{
                      display: "grid",
                      gridTemplateColumns: "1fr 1fr 2fr auto",
                      gap: 10,
                      alignItems: "end",
                    }}
                  >
                    <div className="field" style={{ marginBottom: 0 }}>
                      <label>Response stage</label>
                      <select
                        value={resStatus}
                        onChange={(e) => setResStatus(e.target.value)}
                      >
                        <option value="OPEN">OPEN</option>
                        <option value="INVESTIGATING">INVESTIGATING</option>
                        <option value="CONTAINED">CONTAINED</option>
                        <option value="RESOLVED">RESOLVED</option>
                      </select>
                    </div>
                    <div className="field" style={{ marginBottom: 0 }}>
                      <label>Resolution outcome</label>
                      <select
                        value={resType}
                        onChange={(e) => setResType(e.target.value)}
                        disabled={resStatus !== "RESOLVED"}
                      >
                        <option value="CONTAINED">CONTAINED</option>
                        <option value="RECOVERED_FROM_REPLICA">
                          RECOVERED_FROM_REPLICA
                        </option>
                        <option value="DECLARED_COMPROMISED">
                          DECLARED_COMPROMISED
                        </option>
                        <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
                      </select>
                    </div>
                    <div className="field" style={{ marginBottom: 0 }}>
                      <label>Action / SOP log note *</label>
                      <input
                        required
                        minLength={3}
                        value={resNotes}
                        onChange={(e) => setResNotes(e.target.value)}
                        placeholder="Verified replica SHA-256 or notified Procureur / ANTIC..."
                      />
                    </div>
                    <button type="submit" className="btn btn-primary btn-sm">
                      Append action
                    </button>
                  </div>
                </form>
              )}
            </div>
          )}
        </div>
      )}

      {/* TAB 3: AUDIT YOUR PROCESSES & CUSTODY GAPS */}
      {subTab === "compliance" && report && (
        <div>
          <div className="panel" style={{ marginBottom: 20 }}>
            <div className="panel-header">
              <h2>Process Durability &amp; Legal Compliance Audit</h2>
              <span className="tag tag-ok">
                <ShieldCheck size={12} style={{ marginRight: 4 }} />
                {report.passedControls} / {report.totalControls} Controls Verified
              </span>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Function</th>
                    <th>Control &amp; Statutory Basis</th>
                    <th>Live Telemetry</th>
                    <th>Verdict</th>
                  </tr>
                </thead>
                <tbody>
                  {report.controls.map((c) => (
                    <tr key={c.id}>
                      <td>
                        <span className="tag">{c.cisaFunction}</span>
                      </td>
                      <td>
                        <div style={{ fontWeight: 600 }}>{c.title}</div>
                        <div className="mono" style={{ fontSize: 11, color: "var(--ink-muted)" }}>
                          {c.legalCitation}
                        </div>
                      </td>
                      <td className="mono" style={{ fontSize: 12 }}>
                        {c.metric}
                      </td>
                      <td>
                        {c.passed ? (
                          <span className="tag tag-ok">
                            <CheckCircle2 size={11} style={{ marginRight: 4 }} />
                            PASS
                          </span>
                        ) : (
                          <span className="tag tag-warn">ACTION NEEDED</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="panel">
            <div className="panel-header">
              <h2>Custody &amp; Preservation Gap Assessment ({gaps.length})</h2>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Gap Type</th>
                    <th>Exhibit</th>
                    <th>Assessment Finding</th>
                    <th>Cameroon Statute</th>
                  </tr>
                </thead>
                <tbody>
                  {gaps.length === 0 ? (
                    <tr>
                      <td
                        colSpan={5}
                        style={{ textAlign: "center", padding: 28, color: "var(--ink-muted)" }}
                      >
                        Zero custody gaps detected across all sealed exhibits and pending handovers.
                      </td>
                    </tr>
                  ) : (
                    gaps.map((g, idx) => (
                      <tr key={`${g.type}-${g.evidenceId || idx}`}>
                        <td>
                          <span className={severityTagClass(g.severity)}>{g.severity}</span>
                        </td>
                        <td className="mono">{g.type}</td>
                        <td className="mono">
                          {g.evidenceId ? (
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              style={{ padding: "0 4px", height: 22 }}
                              onClick={() => onInspectEvidence(g.evidenceId)}
                            >
                              {g.evidenceId} <ArrowUpRight size={11} />
                            </button>
                          ) : (
                            "—"
                          )}
                        </td>
                        <td style={{ fontSize: 12.5 }}>{g.message}</td>
                        <td className="mono" style={{ fontSize: 11.5, color: "var(--ink-muted)" }}>
                          {g.legalBasis}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: CAMEROON VALIDATED ENTITIES & LEGAL ALIGNMENT MATRIX */}
      {subTab === "entities" && report && (
        <div>
          <div className="panel" style={{ marginBottom: 20 }}>
            <div className="panel-header">
              <h2>Catalog of Validated External Judicial &amp; Forensic Systems (Cameroon)</h2>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Code</th>
                    <th>Institution / System</th>
                    <th>Cameroon Legal Mandate</th>
                    <th>Custody Turnover</th>
                  </tr>
                </thead>
                <tbody>
                  {report.externalEntities.map((ent) => (
                    <tr key={ent.id}>
                      <td className="mono" style={{ fontWeight: 600 }}>
                        {ent.id}
                      </td>
                      <td>
                        <div style={{ fontWeight: 600 }}>{ent.name}</div>
                        <div style={{ fontSize: 12, color: "var(--ink-muted)" }}>
                          {ent.dataExchangeScope}
                        </div>
                      </td>
                      <td className="mono" style={{ fontSize: 11.5 }}>
                        {ent.legalBasis}
                      </td>
                      <td>
                        {ent.custodyTurnoverEligible ? (
                          <span className="tag tag-ok">AUTHORIZED</span>
                        ) : (
                          <span className="tag">HASH-ONLY DEPENDENCY</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="panel">
            <div className="panel-header">
              <h2>Chain-of-Custody Framework Alignment with Cameroon Law</h2>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Framework Function</th>
                    <th>Control Recommendation</th>
                    <th>Status</th>
                    <th>Cameroon Statutory Alignment</th>
                  </tr>
                </thead>
                <tbody>
                  {report.legalAlignmentMatrix.map((row, idx) => (
                    <tr key={idx}>
                      <td>
                        <span className="tag">{row.cisaFunction}</span>
                      </td>
                      <td style={{ fontSize: 12.5 }}>{row.recommendation}</td>
                      <td>
                        {row.included ? (
                          <span className="tag tag-ok">ADOPTED</span>
                        ) : (
                          <span className="tag tag-breach">EXCLUDED</span>
                        )}
                      </td>
                      <td style={{ fontSize: 12.5 }}>{row.cameroonLaw}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: ANTIC-COMPATIBLE X.509 PKI TRUST CHAIN & CRL */}
      {subTab === "pki" && (
        <div>
          <div className="panel" style={{ marginBottom: 20 }}>
            <div className="panel-header">
              <div>
                <h2>ANTIC-Compatible X.509 v3 Trust Hierarchy (Cameroon Law No. 2010/012)</h2>
                <div className="mono" style={{ fontSize: 11.5, color: "var(--ink-muted)", marginTop: 2 }}>
                  Mode: {pkiStatus?.mode || "SANDBOX_ANTIC_COMPATIBLE_CA"} · Active Officer Certs:{" "}
                  {pkiStatus?.activeCount ?? 0} · Revoked (CRL): {pkiStatus?.revokedCount ?? 0}
                </div>
              </div>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => api.downloadPkiCaBundle().catch((e) => setError(e.message))}
              >
                <Download size={13} /> Download CA Bundle (.pem)
              </button>
            </div>
            {pkiStatus && (
              <div className="panel-body">
                <div className="meta-table" style={{ marginBottom: 0 }}>
                  <div className="meta-cell">
                    <span>Root Trust Anchor (CA)</span>
                    <strong>{pkiStatus.rootCa?.subject?.replace(/\n/g, " · ")}</strong>
                    <div className="mono" style={{ fontSize: 11, color: "var(--ink-muted)", marginTop: 3 }}>
                      SHA-256: {pkiStatus.rootCa?.fingerprint256}
                    </div>
                  </div>
                  <div className="meta-cell">
                    <span>Issuing Authority (Sub-CA)</span>
                    <strong>{pkiStatus.issuingCa?.subject?.replace(/\n/g, " · ")}</strong>
                    <div className="mono" style={{ fontSize: 11, color: "var(--ink-muted)", marginTop: 3 }}>
                      SHA-256: {pkiStatus.issuingCa?.fingerprint256}
                    </div>
                  </div>
                  <div className="meta-cell">
                    <span>RFC 3161 TSA Endpoint</span>
                    <strong className="mono">{pkiStatus.tsaEndpoint}</strong>
                  </div>
                  <div className="meta-cell">
                    <span>Production ANTIC Cutover</span>
                    <strong>
                      Set <code>ANTIC_CA_BUNDLE_PATH</code> &amp; <code>TSA_URL</code> in{" "}
                      <code>backend/.env</code>
                    </strong>
                  </div>
                </div>
              </div>
            )}
          </div>

          <div className="panel" style={{ marginBottom: 20 }}>
            <div className="panel-header">
              <h2>Verify Officer X.509 Certificate Against CA Chain &amp; Live CRL</h2>
            </div>
            <div className="panel-body">
              <form onSubmit={handleVerifyCert}>
                <div className="field">
                  <label>Paste X.509 Certificate PEM (copy any officer PEM from Users tab)</label>
                  <textarea
                    rows={4}
                    className="mono"
                    required
                    value={verifyPem}
                    onChange={(e) => setVerifyPem(e.target.value)}
                    placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"
                  />
                </div>
                <button type="submit" className="btn btn-primary btn-sm" disabled={verifyingCert}>
                  {verifyingCert ? "Verifying chain & CRL..." : "Verify X.509 Chain & CRL"}
                </button>
              </form>

              {verifyResult && (
                <div
                  className={`status-strip ${verifyResult.valid ? "ok" : "breach"}`}
                  style={{ marginTop: 14, marginBottom: 0 }}
                >
                  <div>
                    <strong>
                      {verifyResult.valid
                        ? "X.509 VALID — Chains to ANTIC CA & Not Revoked"
                        : "X.509 REJECTED"}
                    </strong>
                    <div style={{ fontSize: 12, marginTop: 2 }}>{verifyResult.reason}</div>
                    {verifyResult.serialNumber && (
                      <div className="mono" style={{ fontSize: 11, marginTop: 4 }}>
                        Serial: {verifyResult.serialNumber} · Valid To: {verifyResult.validTo}
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>

          <div className="panel">
            <div className="panel-header">
              <h2>Signed Certificate Revocation List (CRL) — {pkiCrl?.revokedCount ?? 0} Entries</h2>
              {pkiCrl?.crlSha256 && (
                <span className="mono" style={{ fontSize: 11, color: "var(--ink-muted)" }}>
                  CRL SHA-256: {pkiCrl.crlSha256.slice(0, 18)}…
                </span>
              )}
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Certificate Serial</th>
                    <th>Officer / Custodian</th>
                    <th>Revocation Reason</th>
                    <th>Revoked At</th>
                  </tr>
                </thead>
                <tbody>
                  {!pkiCrl?.entries?.length ? (
                    <tr>
                      <td
                        colSpan={4}
                        style={{ textAlign: "center", padding: 28, color: "var(--ink-muted)" }}
                      >
                        No revoked certificates on this workspace&apos;s CRL.
                      </td>
                    </tr>
                  ) : (
                    pkiCrl.entries.map((entry) => (
                      <tr key={entry.serialNumber}>
                        <td className="mono" style={{ fontWeight: 600 }}>
                          {entry.serialNumber}
                        </td>
                        <td>
                          {entry.userName || "—"} ({entry.userEmail || "—"})
                        </td>
                        <td>
                          <span className="tag tag-breach">{entry.reason}</span>
                        </td>
                        <td className="mono">{formatShortTs(entry.revokedAt)}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
