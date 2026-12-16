import { useEffect, useState } from "react";
import {
  FileText,
  Download,
  ArrowRightLeft,
  Microscope,
  Printer,
  RefreshCw,
  FileCode2,
  ArrowRight,
  Unlink,
  Terminal,
  PackageCheck,
  Trash2,
  KeyRound,
  Building2,
  RotateCcw,
  Ban,
  Scale,
  Lock,
} from "lucide-react";
import { api } from "../api.js";
import { formatRoleLabel } from "../i18n.js";

function formatTs(ms) {
  return new Date(Number(ms)).toLocaleString();
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function prettyDetails(raw) {
  try {
    const obj = JSON.parse(raw);
    return Object.entries(obj)
      .filter(([, v]) => v !== null && v !== "")
      .map(([k, v]) => `${k}: ${v}`)
      .join(" · ");
  } catch {
    return raw;
  }
}

export function EvidenceDossierModal({
  t,
  lang = "en",
  user,
  sectorTerms,
  evidenceId,
  onClose,
  onMutated,
  onOpenLogAnalysis,
}) {
  const isEnterpriseUser = Boolean(
    sectorTerms?.isEnterprise || user?.sectorMode === "ENTERPRISE_PRIVATE"
  );
  const [dossier, setDossier] = useState(null);
  const [verification, setVerification] = useState(null);
  const [verifying, setVerifying] = useState(false);
  const [recordInLog, setRecordInLog] = useState(false);
  const [custodians, setCustodians] = useState([]);
  const [actionMode, setActionMode] = useState(null);
  const [transferMode, setTransferMode] = useState("dual");
  const [toUserId, setToUserId] = useState("");
  const [reason, setReason] = useState("");
  const [tool, setTool] = useState("Autopsy 4.21 / Cellebrite Physical Analyzer");
  const [findings, setFindings] = useState("");
  const [disposalAuthority, setDisposalAuthority] = useState("");
  const [disposalReason, setDisposalReason] = useState("");
  const [externalEntityId, setExternalEntityId] = useState("ANTIC-CIRT");
  const [judicialRef, setJudicialRef] = useState("");
  const [externalPurpose, setExternalPurpose] = useState("");
  const [reintegrateFile, setReintegrateFile] = useState(null);
  const [reintegrateSha, setReintegrateSha] = useState("");
  const [acceptanceNotes, setAcceptanceNotes] = useState("");
  const [decommissionReason, setDecommissionReason] = useState("");
  const [includeEscalationAnnex, setIncludeEscalationAnnex] = useState(true);
  const [escalation, setEscalation] = useState(null);
  const [judicialOrgs, setJudicialOrgs] = useState([]);
  const [targetJudicialOrgId, setTargetJudicialOrgId] = useState("");
  const [escalationRef, setEscalationRef] = useState("");
  const [escalationNotes, setEscalationNotes] = useState("");
  const [copiedKey, setCopiedKey] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  async function loadAll() {
    setError("");
    const [detail, check, cust, escRes, orgsRes] = await Promise.all([
      api.getEvidence(evidenceId),
      api.verifyEvidence(evidenceId, false),
      api.listCustodians(),
      api.getJudicialEscalation(evidenceId).catch(() => ({ escalation: null })),
      api
        .listOrganizations("JUDICIAL_LAW_ENFORCEMENT")
        .catch(() => ({ organizations: [] })),
    ]);
    setDossier(detail);
    setVerification(check.verification);
    setEscalation(escRes?.escalation || null);
    const jOrgs = orgsRes?.organizations || [];
    setJudicialOrgs(jOrgs);
    if (jOrgs[0] && !targetJudicialOrgId) setTargetJudicialOrgId(jOrgs[0].id);
    const eligible = cust.custodians.filter(
      (c) => c.id !== detail.evidence.currentHolder
    );
    setCustodians(eligible);
    if (eligible[0]) setToUserId(eligible[0].id);
  }

  useEffect(() => {
    loadAll().catch((err) => setError(err.message));
  }, [evidenceId]);

  async function handleVerify() {
    setVerifying(true);
    setError("");
    try {
      const res = await api.verifyEvidence(evidenceId, recordInLog);
      setVerification(res.verification);
      if (recordInLog) {
        const refreshed = await api.getEvidence(evidenceId);
        setDossier(refreshed);
        onMutated();
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setVerifying(false);
    }
  }

  async function handleTransfer(e) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setNotice("");
    try {
      if (transferMode === "dual") {
        const res = await api.initiateHandover({ evidenceId, toUserId, reason });
        setNotice(
          `Handover request ${res.handover.handoverCode} sent to ${res.handover.toUserName}. Recipient must verify and countersign receipt.`
        );
      } else {
        await api.transferEvidence(evidenceId, { toUserId, reason });
        setNotice("Custody transfer recorded in the HMAC hash chain.");
      }
      setReason("");
      setActionMode(null);
      await loadAll();
      onMutated();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleAnalyze(e) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await api.analyzeEvidence(evidenceId, { tool, findings });
      setFindings("");
      setActionMode(null);
      setNotice("Forensic analysis recorded in custody ledger.");
      await loadAll();
      onMutated();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handlePdf() {
    setError("");
    try {
      await api.downloadPdfReport(evidenceId);
      const refreshed = await api.getEvidence(evidenceId);
      setDossier(refreshed);
      onMutated();
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleCourtPackage() {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      await api.downloadCourtPackage(evidenceId, {
        mode: isEnterpriseUser ? "enterprise" : "judicial",
        includeEscalationAnnex: isEnterpriseUser ? includeEscalationAnnex : false,
      });
      setNotice(
        isEnterpriseUser
          ? "Corporate Evidentiary & Compliance Package (.zip) exported — includes raw exhibit, manifest.json, EN/FR Digital Preservation Certificate & Internal Audit Ledger."
          : "Bilingual Court Package (.zip) exported — includes raw exhibit, manifest.json (Ed25519 & RFC 3161), and EN/FR Court Report PDF."
      );
      const refreshed = await api.getEvidence(evidenceId);
      setDossier(refreshed);
      onMutated();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleInitiateEscalation(e) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await api.initiateJudicialEscalation(evidenceId, {
        targetOrgId: targetJudicialOrgId || undefined,
        requisitionRef: escalationRef,
        summaryNotes: escalationNotes,
      });
      setEscalationRef("");
      setEscalationNotes("");
      setNotice(
        "Step 1 complete: Enterprise Custodian Ed25519 signature recorded. General Counsel / Reviewer must now countersign to freeze the enterprise timeline and open Law Enforcement access."
      );
      await loadAll();
      onMutated();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleCountersignEscalation() {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await api.countersignJudicialEscalation(evidenceId);
      setActionMode(null);
      setNotice(
        "Judicial Escalation finalized: General Counsel countersigned (Ed25519), pre-seizure enterprise custody timeline locked, JUDICIAL_ESCALATION block sealed, and Law Enforcement Handover Dossier ready."
      );
      await loadAll();
      onMutated();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleDownloadLeDossier() {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await api.downloadLawEnforcementDossier(evidenceId);
      setNotice(
        "Law Enforcement Handover & Transfer Dossier (.zip) downloaded — proves unbroken ISO/IEC 27037 & Law No. 2010/012 pre-seizure preservation."
      );
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleDispose(e) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await api.disposeEvidence(evidenceId, {
        authority: disposalAuthority,
        reason: disposalReason,
      });
      setDisposalAuthority("");
      setDisposalReason("");
      setActionMode(null);
      setNotice(
        "Law No. 2024/017 Secure Disposal completed: vault file crypto-shredded, PII anonymized, and Ed25519 DISPOSED block sealed."
      );
      await loadAll();
      onMutated();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRecoverReplica() {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await api.recoverEvidenceReplica(
        evidenceId,
        "Primary storage failure recovered from verified read-only vault replica"
      );
      setNotice(
        "Primary vault file restored from isolated read-only replica after bit-for-bit Genesis SHA-256 verification. Ed25519 RECOVERED block sealed."
      );
      await loadAll();
      onMutated();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleExternalRelease(e) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await api.releaseEvidenceExternal(evidenceId, {
        entityId: externalEntityId,
        judicialReference: judicialRef,
        purpose: externalPurpose,
      });
      setJudicialRef("");
      setExternalPurpose("");
      setActionMode(null);
      setNotice(
        `Exhibit released externally to ${externalEntityId}. Mandatory SHA-256 acceptance verification will be enforced upon return.`
      );
      await loadAll();
      onMutated();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleReintegrate(e) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setNotice("");
    try {
      let payload;
      if (reintegrateFile) {
        payload = new FormData();
        payload.append("file", reintegrateFile);
        if (acceptanceNotes) payload.append("acceptanceNotes", acceptanceNotes);
      } else {
        payload = {
          returnedSha256: reintegrateSha.trim(),
          acceptanceNotes,
        };
      }
      await api.reintegrateEvidence(evidenceId, payload);
      setReintegrateFile(null);
      setReintegrateSha("");
      setAcceptanceNotes("");
      setActionMode(null);
      setNotice(
        "Acceptance test passed — returned exhibit SHA-256 matched sealed Genesis SHA-256. Exhibit reintegrated into vault custody."
      );
      await loadAll();
      onMutated();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleDecommission(e) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await api.decommissionEvidence(evidenceId, decommissionReason);
      setDecommissionReason("");
      setActionMode(null);
      setNotice(
        "Exhibit formally declared unrecoverable / judicially quarantined under 2005 CPC & Law 2010/012. Reportable incident opened."
      );
      await loadAll();
      onMutated();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleProofBundle() {
    setError("");
    try {
      await api.downloadProofBundle(evidenceId);
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleDownloadOriginal() {
    setError("");
    try {
      await api.downloadOriginalEvidence(
        evidenceId,
        dossier?.evidence?.originalFilename
      );
      const refreshed = await api.getEvidence(evidenceId);
      setDossier(refreshed);
      onMutated();
    } catch (err) {
      setError(err.message);
    }
  }

  function handlePrintQr() {
    if (!dossier) return;
    const ev = dossier.evidence;
    const win = window.open("", "_blank", "width=460,height=560");
    if (!win) return;
    win.document.write(`
      <html>
        <head><title>Evidence Label ${ev.id}</title></head>
        <body style="font-family: monospace; padding: 20px; text-align: center; border: 2px solid #000; margin: 16px;">
          <img src="${window.location.origin}/logo-mark.png" style="width:46px;height:46px;margin-bottom:6px;" />
          <h2 style="margin:0 0 4px;">DIGITAL EVIDENCE SEAL</h2>
          <div style="font-size:12px;margin-bottom:10px;">ISO/IEC 27037 · Law No. 2010/012</div>
          <img src="${dossier.qrDataUrl}" style="width:190px;height:190px;" />
          <div style="font-size:16px;font-weight:bold;margin:8px 0;">${ev.id}</div>
          <div style="font-size:12px;">Case: ${ev.caseNumber}</div>
          <div style="font-size:11px;margin:6px 0;">File: ${ev.originalFilename}</div>
          <div style="font-size:10px;word-break:break-all;border-top:1px solid #000;padding-top:6px;margin-top:8px;">
            SHA-256: ${ev.sha256}
          </div>
          <script>window.onload = () => window.print();</script>
        </body>
      </html>
    `);
    win.document.close();
  }

  function copyText(key, value) {
    navigator.clipboard?.writeText(value);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(""), 1400);
  }

  const ev = dossier?.evidence;
  const logs = dossier?.custodyLog || [];
  const tsaRecords = dossier?.trustedTimestamps || [];
  const isDisposed = ev?.status === "DISPOSED";
  const isEnterpriseFrozenForCaller = Boolean(
    ev?.enterpriseFrozenAt && ev?.organizationId === user.organizationId
  );
  const isOriginatingEnterpriseExhibit = Boolean(
    ev &&
      (ev.sectorMode === "ENTERPRISE_PRIVATE" || isEnterpriseUser) &&
      ev.organizationId === user.organizationId
  );
  const isCustodianOrAdmin =
    ev &&
    !isDisposed &&
    !isEnterpriseFrozenForCaller &&
    (user.role === "ADMIN" || ev.currentHolder === user.id);
  const canDownloadFile = user.role !== "AUDITOR" && !isDisposed;

  const fileLayerOk = verification?.layers?.file?.intact;
  const chainLayerOk = verification?.layers?.chain?.valid;
  const genesisOk = verification?.layers?.chain?.genesisHashMatch;
  const sigLayer = verification?.layers?.signatures;
  const sigLayerOk = sigLayer ? sigLayer.valid : true;
  const brokenLogId = verification?.layers?.chain?.brokenAt;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal modal-wide" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <h2 className="tabular">
              {ev ? `${ev.id} — ${ev.originalFilename}` : `Loading ${evidenceId}...`}
            </h2>
            {ev && (
              <div className="mono" style={{ color: "var(--ink-muted)", marginTop: 2 }}>
                {ev.caseNumber} · {ev.caseTitle}
                {ev.caseCitedArticles?.length > 0 && (
                  <span>
                    {" "}
                    · {ev.caseCitedArticles.map((a) => a.short_citation).join(", ")}
                  </span>
                )}
              </div>
            )}
          </div>
          <button className="btn btn-secondary btn-sm" onClick={onClose}>
            Close
          </button>
        </div>

        <div className="modal-body">
          {error && <div className="error-inline">{error}</div>}
          {notice && <div className="status-strip ok">{notice}</div>}

          {ev && (
            <>
              {(ev.enterpriseFrozenAt || escalation) && (
                <div
                  className={`status-strip ${
                    escalation?.status === "ESCALATED" || ev.enterpriseFrozenAt
                      ? "ok"
                      : "warn"
                  }`}
                  style={{ marginBottom: 14 }}
                >
                  <div>
                    <strong>
                      <Lock size={13} style={{ verticalAlign: "-2px", marginRight: 5 }} />
                      {escalation?.status === "PENDING_COUNSEL_SIGNOFF"
                        ? "Judicial Escalation Pending General Counsel Countersignature"
                        : "Pre-Seizure Enterprise Custody Timeline Locked & Escalated to Law Enforcement"}
                    </strong>
                    <div style={{ fontSize: 12, marginTop: 2 }}>
                      {escalation
                        ? `Ref: ${escalation.requisitionRef} · Target: ${
                            escalation.targetOrgName || "Judicial Cyber Unit"
                          } · Freeze Anchor: ${escalation.enterpriseFreezeHash?.slice(0, 18)}…`
                        : "Pre-seizure ISO/IEC 27037 corporate chain preserved prior to judicial handover."}
                    </div>
                  </div>
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    {escalation?.status === "PENDING_COUNSEL_SIGNOFF" &&
                      isOriginatingEnterpriseExhibit &&
                      (user.role === "AUDITOR" || user.role === "ADMIN") && (
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          disabled={busy}
                          onClick={handleCountersignEscalation}
                        >
                          <KeyRound size={12} /> Countersign &amp; Freeze (Ed25519)
                        </button>
                      )}
                    {(escalation?.status === "ESCALATED" || ev.enterpriseFrozenAt) && (
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        disabled={busy || isDisposed || !verification?.overallValid}
                        onClick={handleDownloadLeDossier}
                      >
                        <Scale size={12} /> Law Enforcement Dossier (.zip)
                      </button>
                    )}
                  </div>
                </div>
              )}

              <div className="toolbar-row">
                <button
                  className="btn btn-primary btn-sm"
                  disabled={busy || isDisposed || !verification?.overallValid}
                  title={
                    isDisposed
                      ? "Raw exhibit was lawfully disposed under Law No. 2024/017"
                      : !verification?.overallValid
                      ? "Quarantined — resolve integrity failure before packaging"
                      : isEnterpriseUser
                      ? "Download Corporate Evidentiary Package (.zip: Exhibit + manifest.json + EN/FR Digital Preservation Certificate & Internal Audit Ledger)"
                      : "Download Bilingual Court Package (.zip: Exhibit + manifest.json + EN Affidavit / FR Procès-Verbal PDF)"
                  }
                  onClick={handleCourtPackage}
                >
                  <PackageCheck size={13} />{" "}
                  {sectorTerms?.exportPackageBtn || "Court Package (.zip)"}
                </button>
                {isEnterpriseUser && (
                  <label
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: 5,
                      fontSize: 11.5,
                      padding: "0 6px",
                      color: "var(--ink-muted)",
                    }}
                    title="Include Bilingual Judicial Escalation & Pre-Seizure Continuity Annex inside the Corporate Evidentiary PDF"
                  >
                    <input
                      type="checkbox"
                      checked={includeEscalationAnnex}
                      onChange={(e) => setIncludeEscalationAnnex(e.target.checked)}
                    />
                    + Escalation Annex
                  </label>
                )}
                <button className="btn btn-secondary btn-sm" onClick={handlePdf}>
                  <FileText size={13} /> {sectorTerms?.exportPdfBtn || t.exportPdfBtn}
                </button>
                <button className="btn btn-secondary btn-sm" onClick={handleProofBundle}>
                  <FileCode2 size={13} /> {t.exportBundleBtn}
                </button>
                {canDownloadFile && (
                  <button
                    className="btn btn-secondary btn-sm"
                    onClick={handleDownloadOriginal}
                  >
                    <Download size={13} /> {t.downloadFileBtn}
                  </button>
                )}
                {onOpenLogAnalysis && (
                  <button
                    className="btn btn-secondary btn-sm"
                    disabled={isDisposed || !verification?.overallValid || user.role === "AUDITOR"}
                    title={
                      isDisposed
                        ? "Exhibit was lawfully disposed under Law No. 2024/017"
                        : !verification?.overallValid
                        ? "Blocked — exhibit is tampered or quarantined; forensic analysis cannot run"
                        : user.role === "AUDITOR"
                        ? "Read-only Auditors cannot execute forensic scans"
                        : "Open this exhibit in the isolated Forensic Lab"
                    }
                    onClick={() => onOpenLogAnalysis(ev.id)}
                  >
                    <Terminal size={13} /> {t.analyzeLogsBtn}
                  </button>
                )}
                {isCustodianOrAdmin && (
                  <>
                    <button
                      className="btn btn-secondary btn-sm"
                      onClick={() =>
                        setActionMode(actionMode === "transfer" ? null : "transfer")
                      }
                    >
                      <ArrowRightLeft size={13} /> {t.transferBtn}
                    </button>
                    <button
                      className="btn btn-secondary btn-sm"
                      onClick={() =>
                        setActionMode(actionMode === "analyze" ? null : "analyze")
                      }
                    >
                      <Microscope size={13} /> {t.analyzeBtn}
                    </button>
                  </>
                )}
                <button className="btn btn-secondary btn-sm" onClick={handlePrintQr}>
                  <Printer size={13} /> {t.printQrBtn}
                </button>
                {isOriginatingEnterpriseExhibit &&
                  !isDisposed &&
                  !ev.compromisedAt &&
                  !ev.enterpriseFrozenAt && (
                    <button
                      className="btn btn-secondary btn-sm"
                      onClick={() =>
                        setActionMode(actionMode === "escalate" ? null : "escalate")
                      }
                      title="Escalate corporate digital exhibit to Law Enforcement / Judicial Custody under ISO/IEC 27037 & Law No. 2010/012"
                    >
                      <Scale size={13} /> Escalate to Law Enforcement
                    </button>
                  )}
                {(user.role === "ADMIN" || user.role === "INVESTIGATOR") &&
                  !isDisposed &&
                  !isEnterpriseFrozenForCaller &&
                  !ev.compromisedAt && (
                    <button
                      className="btn btn-secondary btn-sm"
                      onClick={() => {
                        const target = ev.externalHolder ? "reintegrate" : "external";
                        setActionMode(actionMode === target ? null : target);
                      }}
                    >
                      <Building2 size={13} />{" "}
                      {ev.externalHolder ? "Reintegrate Return" : "External Turnover"}
                    </button>
                  )}
                {user.role === "ADMIN" &&
                  !isDisposed &&
                  !ev.compromisedAt &&
                  verification &&
                  !fileLayerOk &&
                  chainLayerOk &&
                  genesisOk &&
                  sigLayerOk &&
                  ev.replicaPath && (
                    <button
                      className="btn btn-primary btn-sm"
                      disabled={busy}
                      onClick={handleRecoverReplica}
                      title="Restore primary vault file from isolated read-only replica after Genesis SHA-256 verification"
                    >
                      <RotateCcw size={13} /> Restore from Replica
                    </button>
                  )}
                {user.role === "ADMIN" && !isDisposed && !ev.compromisedAt && (
                  <button
                    className="btn btn-secondary btn-sm"
                    onClick={() =>
                      setActionMode(actionMode === "decommission" ? null : "decommission")
                    }
                    title="Declare chain/integrity unrecoverable and permanently quarantine from court export"
                  >
                    <Ban size={13} /> Declare Unrecoverable
                  </button>
                )}
                {user.role === "ADMIN" && !isDisposed && !isEnterpriseFrozenForCaller && (
                  <button
                    className="btn btn-danger btn-sm"
                    onClick={() =>
                      setActionMode(actionMode === "dispose" ? null : "dispose")
                    }
                    title="Law No. 2024/017 Retention & Crypto-Shredding Disposal"
                  >
                    <Trash2 size={13} /> Secure Disposal
                  </button>
                )}
              </div>

              {actionMode === "escalate" &&
                isOriginatingEnterpriseExhibit &&
                !ev.enterpriseFrozenAt && (
                  <div className="inline-drawer">
                    <strong style={{ display: "block", marginBottom: 6, fontSize: 13 }}>
                      Enterprise-to-Law-Enforcement Judicial Escalation Bridge (ISO/IEC 27037 &amp;
                      Law No. 2010/012)
                    </strong>
                    <p style={{ fontSize: 12, color: "var(--ink-muted)", margin: "0 0 12px" }}>
                      Dual-signoff bridge for criminal complaints or judicial requisitions: Step 1 —
                      Enterprise Custodian signs pre-seizure anchor; Step 2 — General Counsel /
                      Compliance Reviewer countersigns to freeze the corporate custody timeline and
                      generate the Law Enforcement Handover Dossier.
                    </p>

                    {escalation?.status === "PENDING_COUNSEL_SIGNOFF" ? (
                      <div>
                        <div className="mono" style={{ fontSize: 12, marginBottom: 10 }}>
                          <div>
                            <strong>Status:</strong> Awaiting General Counsel / Legal Reviewer
                            Ed25519 Countersignature
                          </div>
                          <div>
                            <strong>Requisition / Complaint Ref:</strong>{" "}
                            {escalation.requisitionRef}
                          </div>
                          <div>
                            <strong>Target Law Enforcement Unit:</strong>{" "}
                            {escalation.targetOrgName || escalation.targetOrgId}
                          </div>
                          <div>
                            <strong>Initiated &amp; Signed By:</strong> {escalation.custodianName}
                          </div>
                        </div>
                        {user.role === "AUDITOR" || user.role === "ADMIN" ? (
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            disabled={busy}
                            onClick={handleCountersignEscalation}
                          >
                            <KeyRound size={12} /> Countersign as General Counsel &amp; Freeze
                            Timeline
                          </button>
                        ) : (
                          <div className="mono" style={{ fontSize: 11.5, color: "var(--ink-muted)" }}>
                            Switch to General Counsel / Compliance Officer (or Workspace Admin) to
                            complete countersignature.
                          </div>
                        )}
                      </div>
                    ) : user.role === "INVESTIGATOR" || user.role === "ADMIN" ? (
                      <form onSubmit={handleInitiateEscalation}>
                        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                          <div className="field">
                            <label>Receiving Law Enforcement / Judicial Unit *</label>
                            <select
                              value={targetJudicialOrgId}
                              onChange={(e) => setTargetJudicialOrgId(e.target.value)}
                            >
                              {judicialOrgs.map((org) => (
                                <option key={org.id} value={org.id}>
                                  {org.name} ({org.slug})
                                </option>
                              ))}
                            </select>
                          </div>
                          <div className="field">
                            <label>Judicial Requisition / Criminal Referral Ref *</label>
                            <input
                              required
                              minLength={3}
                              value={escalationRef}
                              onChange={(e) => setEscalationRef(e.target.value)}
                              placeholder="Plainte Parquet TGI Douala #2026/884 or Réquisition OPJ"
                            />
                          </div>
                        </div>
                        <div className="field">
                          <label>Pre-Seizure Preservation Attestation &amp; Scope *</label>
                          <textarea
                            rows={2}
                            required
                            minLength={5}
                            value={escalationNotes}
                            onChange={(e) => setEscalationNotes(e.target.value)}
                            placeholder="Exhibit acquired write-blocked by SOC Responder under ISO/IEC 27037 prior to police seizure; SHA-256 and Ed25519 logs intact."
                          />
                        </div>
                        <div style={{ display: "flex", gap: 8 }}>
                          <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
                            <KeyRound size={12} />
                            {busy ? "Signing..." : "Sign & Initiate Judicial Escalation (Step 1/2)"}
                          </button>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => setActionMode(null)}
                          >
                            Cancel
                          </button>
                        </div>
                      </form>
                    ) : (
                      <div className="mono" style={{ fontSize: 11.5, color: "var(--ink-muted)" }}>
                        Only an Incident Responder / IT Custodian or CISO Admin can initiate Step 1.
                      </div>
                    )}
                  </div>
                )}

              {actionMode === "transfer" && (
                <form className="inline-drawer" onSubmit={handleTransfer}>
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      marginBottom: 12,
                      flexWrap: "wrap",
                      gap: 8,
                    }}
                  >
                    <strong style={{ fontSize: 13 }}>Custody handover</strong>
                    <div className="filter-tabs">
                      <button
                        type="button"
                        className={`btn btn-sm ${
                          transferMode === "dual" ? "btn-primary" : "btn-secondary"
                        }`}
                        onClick={() => setTransferMode("dual")}
                      >
                        Dual-party countersign
                      </button>
                      <button
                        type="button"
                        className={`btn btn-sm ${
                          transferMode === "direct" ? "btn-primary" : "btn-secondary"
                        }`}
                        onClick={() => setTransferMode("direct")}
                      >
                        Direct transfer
                      </button>
                    </div>
                  </div>
                  <div
                    style={{
                      display: "grid",
                      gridTemplateColumns: "1fr 2fr auto",
                      gap: 10,
                      alignItems: "end",
                    }}
                  >
                    <div className="field" style={{ marginBottom: 0 }}>
                      <label>Recipient custodian</label>
                      <select
                        required
                        value={toUserId}
                        onChange={(e) => setToUserId(e.target.value)}
                      >
                        {custodians.map((c) => (
                          <option key={c.id} value={c.id}>
                            {c.fullName} ({c.role})
                          </option>
                        ))}
                      </select>
                    </div>
                    <div className="field" style={{ marginBottom: 0 }}>
                      <label>Transfer reason *</label>
                      <input
                        required
                        minLength={3}
                        value={reason}
                        onChange={(e) => setReason(e.target.value)}
                        placeholder="Handover to forensics lab for SQLite timeline extraction"
                      />
                    </div>
                    <button
                      type="submit"
                      className="btn btn-primary"
                      disabled={busy || custodians.length === 0}
                    >
                      {busy
                        ? "Saving..."
                        : transferMode === "dual"
                        ? "Request handover"
                        : "Confirm transfer"}
                    </button>
                  </div>
                </form>
              )}

              {actionMode === "analyze" && (
                <form className="inline-drawer" onSubmit={handleAnalyze}>
                  <strong style={{ display: "block", marginBottom: 10, fontSize: 13 }}>
                    Record forensic examination
                  </strong>
                  <div className="field">
                    <label>Forensic tool &amp; version *</label>
                    <input
                      required
                      value={tool}
                      onChange={(e) => setTool(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label>Findings &amp; summary *</label>
                    <textarea
                      rows={2}
                      required
                      minLength={3}
                      value={findings}
                      onChange={(e) => setFindings(e.target.value)}
                      placeholder="Extracted artifacts, verified hashes, timeline notes..."
                    />
                  </div>
                  <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
                    {busy ? "Recording..." : "Append to custody chain"}
                  </button>
                </form>
              )}

              {actionMode === "dispose" && user.role === "ADMIN" && !isDisposed && (
                <form
                  className="inline-drawer"
                  style={{ borderColor: "var(--status-breach)" }}
                  onSubmit={handleDispose}
                >
                  <strong
                    style={{
                      display: "block",
                      marginBottom: 6,
                      fontSize: 13,
                      color: "var(--status-breach)",
                    }}
                  >
                    Law No. 2024/017 — Retention &amp; Secure Crypto-Shredding Disposal
                  </strong>
                  <p style={{ fontSize: 12, color: "var(--ink-muted)", margin: "0 0 12px" }}>
                    Irreversibly overwrites and deletes the encrypted vault file, clears GCM
                    parameters, and redacts personal metadata while preserving the anonymized
                    cryptographic custody chain as legal proof of lawful disposal.
                  </p>
                  <div className="field">
                    <label>Judicial Authority / Disposal Order Reference *</label>
                    <input
                      required
                      minLength={3}
                      value={disposalAuthority}
                      onChange={(e) => setDisposalAuthority(e.target.value)}
                      placeholder="e.g. TGI Yaounde Order No. 2026-0412 / Parquet Directive"
                    />
                  </div>
                  <div className="field">
                    <label>Statutory Disposal Reason *</label>
                    <textarea
                      rows={2}
                      required
                      minLength={5}
                      value={disposalReason}
                      onChange={(e) => setDisposalReason(e.target.value)}
                      placeholder="Retention deadline expired per Law No. 2024/017 — no further judicial proceedings."
                    />
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button type="submit" className="btn btn-danger btn-sm" disabled={busy}>
                      <Trash2 size={13} />
                      {busy ? "Shredding vault..." : "Confirm Crypto-Shred & Seal DISPOSED"}
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => setActionMode(null)}
                    >
                      Cancel
                    </button>
                  </div>
                </form>
              )}

              {actionMode === "external" && !ev.externalHolder && (
                <form className="inline-drawer" onSubmit={handleExternalRelease}>
                  <strong style={{ display: "block", marginBottom: 8, fontSize: 13 }}>
                    Turnover to Validated Cameroon External Judicial / Forensic Entity
                  </strong>
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                    <div className="field">
                      <label>Validated destination institution *</label>
                      <select
                        value={externalEntityId}
                        onChange={(e) => setExternalEntityId(e.target.value)}
                      >
                        <option value="ANTIC-CIRT">
                          ANTIC — National CIRT &amp; Digital Forensics Lab
                        </option>
                        <option value="GREFFE-TGI">
                          Greffe du Tribunal de Grande Instance / Cour d&apos;Appel
                        </option>
                        <option value="DGSN-CYBER">
                          DGSN — Judicial Police Cybercrime Division
                        </option>
                        <option value="SED-GN">
                          Gendarmerie Nationale (SED) — Forensic Lab
                        </option>
                      </select>
                    </div>
                    <div className="field">
                      <label>Judicial Requisition / Warrant Ref *</label>
                      <input
                        required
                        minLength={3}
                        value={judicialRef}
                        onChange={(e) => setJudicialRef(e.target.value)}
                        placeholder="Commission Rogatoire #2026/114-TGI"
                      />
                    </div>
                  </div>
                  <div className="field">
                    <label>Purpose of external custody turnover *</label>
                    <input
                      required
                      minLength={4}
                      value={externalPurpose}
                      onChange={(e) => setExternalPurpose(e.target.value)}
                      placeholder="Hardware chip-off / judicial registry presentation"
                    />
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
                      {busy ? "Sealing..." : "Record External Turnover"}
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => setActionMode(null)}
                    >
                      Cancel
                    </button>
                  </div>
                </form>
              )}

              {actionMode === "reintegrate" && ev.externalHolder && (
                <form className="inline-drawer" onSubmit={handleReintegrate}>
                  <strong style={{ display: "block", marginBottom: 6, fontSize: 13 }}>
                    External Return Acceptance Testing &amp; Reintegration ({ev.externalHolder})
                  </strong>
                  <p style={{ fontSize: 12, color: "var(--ink-muted)", margin: "0 0 10px" }}>
                    Upload the returned exhibit file (or enter its SHA-256 digest) to verify it
                    matches the sealed Genesis SHA-256 bit-for-bit prior to reintegrating custody.
                  </p>
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                    <div className="field">
                      <label>Returned file for SHA-256 verification</label>
                      <input
                        type="file"
                        onChange={(e) => setReintegrateFile(e.target.files?.[0] || null)}
                      />
                    </div>
                    <div className="field">
                      <label>Or 64-hex SHA-256 digest</label>
                      <input
                        className="mono"
                        value={reintegrateSha}
                        onChange={(e) => setReintegrateSha(e.target.value)}
                        placeholder={ev.sha256}
                      />
                    </div>
                  </div>
                  <div className="field">
                    <label>Acceptance testing protocol notes</label>
                    <input
                      value={acceptanceNotes}
                      onChange={(e) => setAcceptanceNotes(e.target.value)}
                      placeholder="Physical scellé verified unbroken; bit-for-bit hash confirmed"
                    />
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
                      {busy ? "Verifying..." : "Verify SHA-256 & Reintegrate"}
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => setActionMode(null)}
                    >
                      Cancel
                    </button>
                  </div>
                </form>
              )}

              {actionMode === "decommission" && user.role === "ADMIN" && (
                <form
                  className="inline-drawer"
                  style={{ borderColor: "var(--status-breach)" }}
                  onSubmit={handleDecommission}
                >
                  <strong
                    style={{
                      display: "block",
                      marginBottom: 6,
                      fontSize: 13,
                      color: "var(--status-breach)",
                    }}
                  >
                    Declare Unrecoverable Chain Loss / Permanent Judicial Quarantine
                  </strong>
                  <p style={{ fontSize: 12, color: "var(--ink-muted)", margin: "0 0 10px" }}>
                    Use when both primary and replica media are compromised or chain continuity
                    cannot be restored. Permanently blocks court admissibility/export while
                    preserving all forensic records and opening a reportable incident for the
                    Procureur &amp; ANTIC.
                  </p>
                  <div className="field">
                    <label>Forensic determination &amp; cause *</label>
                    <textarea
                      rows={2}
                      required
                      minLength={5}
                      value={decommissionReason}
                      onChange={(e) => setDecommissionReason(e.target.value)}
                      placeholder="Unverified custody interval detected during external transport; integrity cannot be re-established."
                    />
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button type="submit" className="btn btn-danger btn-sm" disabled={busy}>
                      {busy ? "Recording..." : "Confirm Unrecoverable Quarantine"}
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => setActionMode(null)}
                    >
                      Cancel
                    </button>
                  </div>
                </form>
              )}

              {/* Verification Status & 3-Layer Table */}
              <div style={{ marginBottom: 20 }}>
                <div
                  className={`status-strip ${verification?.overallValid ? "ok" : "breach"}`}
                  style={{ marginBottom: 0 }}
                >
                  <span title={verification?.errorCodes?.join(", ") || ""}>
                    <strong>
                      {verification?.overallValid ? t.intactBadge : t.tamperedBadge}
                    </strong>{" "}
                    — {verification?.humanSummary || verification?.summary || "Checking..."}
                  </span>
                  <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                    <label
                      style={{
                        fontSize: 12,
                        color: "var(--ink-primary)",
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 5,
                        fontWeight: 500,
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={recordInLog}
                        onChange={(e) => setRecordInLog(e.target.checked)}
                      />
                      {t.recordVerifyInLog}
                    </label>
                    <button
                      className="btn btn-secondary btn-sm"
                      onClick={handleVerify}
                      disabled={verifying}
                    >
                      <RefreshCw size={12} /> {verifying ? t.verifying : t.verifyNow}
                    </button>
                  </div>
                </div>

                {verification && (
                  <div
                    className="layer-grid"
                    style={{ gridTemplateColumns: "repeat(auto-fit, minmax(175px, 1fr))" }}
                  >
                    <div className={`layer-cell ${fileLayerOk ? "ok" : "bad"}`}>
                      <strong>{t.layer1Title}</strong>
                      <div>
                        {fileLayerOk
                          ? verification.layers.file.status === "LAWFULLY_DISPOSED"
                            ? "Lawfully disposed — crypto-shredded (Law 2024/017)"
                            : "Pass — read-only vault, GCM tag & SHA-256 match"
                          : `Failed — ${verification.layers.file.status} (${verification.layers.file.reason})`}
                      </div>
                    </div>
                    <div className={`layer-cell ${chainLayerOk ? "ok" : "bad"}`}>
                      <strong>{t.layer2Title}</strong>
                      <div>
                        {chainLayerOk
                          ? `Pass — ${verification.layers.chain.totalEntries} linked HMAC entries`
                          : `Failed — ${verification.layers.chain.reason}${
                              brokenLogId ? ` at entry #${brokenLogId}` : ""
                            }`}
                      </div>
                    </div>
                    <div className={`layer-cell ${genesisOk && chainLayerOk ? "ok" : "bad"}`}>
                      <strong>{t.layer3Title}</strong>
                      <div>
                        {genesisOk
                          ? "Pass — matches genesis block #1 and anchor"
                          : "Failed — evidence.sha256 differs from genesis block #1"}
                      </div>
                    </div>
                    <div className={`layer-cell ${sigLayerOk ? "ok" : "bad"}`}>
                      <strong>Layer 4 · Ed25519 Signatures</strong>
                      <div>
                        {sigLayerOk
                          ? `Pass — ${sigLayer?.signedEntries ?? 0} signed / ${logs.length} blocks verified`
                          : `Failed — forged signature at entry #${sigLayer?.invalidEntries?.join(", #")}`}
                      </div>
                    </div>
                  </div>
                )}
              </div>

              {/* Metadata Grid + QR Tag */}
              <div className="dossier-split">
                <div className="meta-table">
                  <div className="meta-cell">
                    <span>Description</span>
                    <strong>{ev.description}</strong>
                  </div>
                  <div className="meta-cell">
                    <span>File &amp; size</span>
                    <strong className="tabular">
                      {ev.originalFilename} ({formatBytes(ev.sizeBytes)})
                    </strong>
                  </div>
                  <div className="meta-cell">
                    <span>Collected by</span>
                    <strong>{ev.collectedByName}</strong>
                  </div>
                  <div className="meta-cell">
                    <span>Collection timestamp</span>
                    <strong className="tabular">{formatTs(ev.collectedAt)}</strong>
                  </div>
                  <div className="meta-cell">
                    <span>Location</span>
                    <strong>{ev.collectionPlace}</strong>
                  </div>
                  <div className="meta-cell">
                    <span>Acquisition method</span>
                    <strong>{ev.collectionMethod}</strong>
                  </div>
                  <div className="meta-cell">
                    <span>Source device</span>
                    <strong>{ev.deviceInfo || "—"}</strong>
                  </div>
                  <div className="meta-cell">
                    <span>Current custodian</span>
                    <strong>
                      {ev.currentHolderName} (
                      {formatRoleLabel(
                        ev.currentHolderRole,
                        ev.sectorMode || user.sectorMode,
                        lang
                      )}
                      ) · {ev.status}
                    </strong>
                  </div>
                  <div className="meta-cell">
                    <span>{sectorTerms?.sealFieldLabel || "Physical Scellé Serial"}</span>
                    <strong className="mono">{ev.sealNumber || "Unassigned"}</strong>
                  </div>
                  <div className="meta-cell">
                    <span>Recovery Replica &amp; Retention</span>
                    <strong className="tabular">
                      {ev.replicaPath ? "Isolated Replica Active" : "No Replica"}
                      {ev.retentionUntil
                        ? ` · Retain until ${new Date(ev.retentionUntil)
                            .toISOString()
                            .slice(0, 10)}`
                        : ""}
                    </strong>
                  </div>
                  {ev.externalHolder && (
                    <div className="meta-cell">
                      <span>External Entity Holder</span>
                      <strong>{ev.externalHolder}</strong>
                    </div>
                  )}
                  {ev.compromisedAt && (
                    <div className="meta-cell">
                      <span>Judicial Quarantine</span>
                      <strong style={{ color: "var(--status-breach)" }}>
                        UNRECOVERABLE ({ev.compromisedReason})
                      </strong>
                    </div>
                  )}
                </div>

                <div className="qr-frame">
                  <img src={dossier.qrDataUrl} alt={`QR ${ev.id}`} />
                  <div className="mono" style={{ fontWeight: 600 }}>
                    {ev.id}
                  </div>
                  <div style={{ fontSize: 11, color: "var(--ink-muted)" }}>
                    ISO/IEC 27037 tag
                  </div>
                </div>
              </div>

              {/* Cryptographic Fingerprints */}
              <div className="digest-block">
                <div className="digest-block-head">{t.cryptoFingerprints}</div>
                {[
                  ["Original SHA-256", ev.sha256],
                  ["Original MD5", ev.md5 || "—"],
                  ["Vault AES-GCM SHA-256", ev.encryptedSha256],
                  ["Latest Chain Anchor", dossier.latestAnchor?.entryHash || "—"],
                  ...(tsaRecords[0]
                    ? [
                        [
                          "RFC 3161 UTC Stamp",
                          `${tsaRecords[0].stampedAtUtc} · ${tsaRecords[0].tsaProvider}`,
                        ],
                      ]
                    : []),
                ].map(([label, val]) => (
                  <div className="digest-row" key={label}>
                    <span className="digest-label">{label}</span>
                    <span className="digest-val">{val}</span>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      style={{ height: 24, padding: "0 8px", fontSize: 11 }}
                      onClick={() => copyText(label, val)}
                    >
                      {copiedKey === label ? "Copied" : "Copy"}
                    </button>
                  </div>
                ))}
              </div>

              {/* Horizontal Chain Schematic */}
              <h3 style={{ margin: "0 0 10px", fontSize: 13.5, fontWeight: 700 }}>
                {t.custodyTimeline} ({logs.length})
              </h3>
              <div className="chain-schematic">
                <div className="chain-node genesis">
                  <strong>GENESIS</strong>
                  <span>00000000…0000</span>
                </div>
                {logs.map((entry, idx) => {
                  const isBroken = brokenLogId === entry.id;
                  return (
                    <div
                      key={`node-${entry.id}`}
                      style={{ display: "flex", alignItems: "center" }}
                    >
                      <div className={`chain-link ${isBroken ? "broken" : ""}`}>
                        {isBroken ? <Unlink size={14} /> : <ArrowRight size={14} />}
                      </div>
                      <div className={`chain-node ${isBroken ? "broken" : ""}`}>
                        <strong>
                          #{idx + 1} {entry.action}
                        </strong>
                        <span>{entry.entryHash.slice(0, 14)}…</span>
                      </div>
                    </div>
                  );
                })}
              </div>

              {/* Chronological Ledger Entries */}
              <div className="ledger-entries">
                {logs.map((entry, index) => {
                  const isBroken = brokenLogId === entry.id;
                  return (
                    <div
                      key={entry.id}
                      className={`ledger-entry ${isBroken ? "broken" : ""}`}
                    >
                      <div className="ledger-entry-top">
                        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                          <span className="mono" style={{ fontWeight: 600 }}>
                            #{index + 1} (ID {entry.id})
                          </span>
                          <span className={`tag ${isBroken ? "tag-breach" : ""}`}>
                            {entry.action}
                          </span>
                          {entry.actorSignature && (
                            <span
                              className={`tag ${
                                sigLayer?.invalidEntries?.includes(entry.id)
                                  ? "tag-breach"
                                  : "tag-ok"
                              }`}
                              title={`Ed25519 Key FP: ${entry.actorPublicKeyFp || "verified"}`}
                              style={{ display: "inline-flex", alignItems: "center", gap: 4 }}
                            >
                              <KeyRound size={10} />
                              {sigLayer?.invalidEntries?.includes(entry.id)
                                ? "Sig Invalid"
                                : "Ed25519 Signed"}
                            </span>
                          )}
                          {isBroken && (
                            <span className="tag tag-breach">Tamper detected here</span>
                          )}
                        </div>
                        <span className="mono" style={{ color: "var(--ink-muted)" }}>
                          {entry.userName} ({entry.userRole}) · {formatTs(entry.timestampMs)}
                        </span>
                      </div>

                      <div style={{ fontSize: 12.5, wordBreak: "break-word" }}>
                        {prettyDetails(entry.details)}
                      </div>

                      <div className="ledger-hashes">
                        <div title={entry.prevHash}>
                          prev: {entry.prevHash.slice(0, 28)}…
                        </div>
                        <div title={entry.entryHash}>
                          hmac: {entry.entryHash.slice(0, 28)}…
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
