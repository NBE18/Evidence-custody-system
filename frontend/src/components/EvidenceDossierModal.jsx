import { useEffect, useState } from "react";
import {
  ShieldCheck,
  ShieldAlert,
  FileText,
  Download,
  ArrowRightLeft,
  Microscope,
  Printer,
  RefreshCw,
  FileCode2,
  Link2,
  Unlink,
} from "lucide-react";
import { api } from "../api.js";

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
      .join("  •  ");
  } catch {
    return raw;
  }
}

export function EvidenceDossierModal({ t, user, evidenceId, onClose, onMutated }) {
  const [dossier, setDossier] = useState(null);
  const [verification, setVerification] = useState(null);
  const [verifying, setVerifying] = useState(false);
  const [recordInLog, setRecordInLog] = useState(false);
  const [custodians, setCustodians] = useState([]);
  const [actionMode, setActionMode] = useState(null); // "transfer" | "analyze" | null
  const [transferMode, setTransferMode] = useState("dual"); // "dual" | "direct"
  const [toUserId, setToUserId] = useState("");
  const [reason, setReason] = useState("");
  const [tool, setTool] = useState("Autopsy 4.21 / Cellebrite Physical Analyzer");
  const [findings, setFindings] = useState("");
  const [copiedKey, setCopiedKey] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  async function loadAll() {
    setError("");
    const [detail, check, cust] = await Promise.all([
      api.getEvidence(evidenceId),
      api.verifyEvidence(evidenceId, false),
      api.listCustodians(),
    ]);
    setDossier(detail);
    setVerification(check.verification);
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
          `Dual-party handover ${res.handover.handoverCode} sent to ${res.handover.toUserName}. Recipient must verify & countersign receipt.`
        );
      } else {
        await api.transferEvidence(evidenceId, { toUserId, reason });
        setNotice("Direct custody transfer sealed into HMAC chain.");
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
      setNotice("Forensic analysis block sealed into custody chain.");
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
          <h2 style="margin:0 0 4px;">DIGITAL EVIDENCE SEAL</h2>
          <div style="font-size:12px;margin-bottom:10px;">ISO/IEC 27037 • Law No. 2010/012</div>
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
    setTimeout(() => setCopiedKey(""), 1500);
  }

  const ev = dossier?.evidence;
  const logs = dossier?.custodyLog || [];
  const isCustodianOrAdmin =
    ev && (user.role === "ADMIN" || ev.currentHolder === user.id);
  const canDownloadFile = user.role !== "AUDITOR";

  const fileLayerOk = verification?.layers?.file?.intact;
  const chainLayerOk = verification?.layers?.chain?.valid;
  const genesisOk = verification?.layers?.chain?.genesisHashMatch;
  const brokenLogId = verification?.layers?.chain?.brokenAt;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal modal-wide" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <h2>
              {ev ? `${ev.id} — ${ev.originalFilename}` : `Loading ${evidenceId}...`}
            </h2>
            {ev && (
              <span style={{ fontSize: "0.78rem", color: "#67e8f9" }}>
                {ev.caseNumber} • {ev.caseTitle}
              </span>
            )}
          </div>
          <button className="btn btn-secondary btn-sm" onClick={onClose}>
            ✕
          </button>
        </div>

        <div className="modal-body">
          {error && <div className="banner-error">{error}</div>}
          {notice && (
            <div className="banner banner-ok" style={{ marginBottom: 14 }}>
              <span>{notice}</span>
            </div>
          )}

          {ev && (
            <>
              {/* Action Toolbar */}
              <div
                style={{
                  display: "flex",
                  gap: 8,
                  flexWrap: "wrap",
                  marginBottom: 16,
                  paddingBottom: 14,
                  borderBottom: "1px solid rgba(148,163,184,0.16)",
                }}
              >
                <button className="btn btn-primary btn-sm" onClick={handlePdf}>
                  <FileText size={14} /> {t.exportPdfBtn}
                </button>
                <button className="btn btn-secondary btn-sm" onClick={handleProofBundle}>
                  <FileCode2 size={14} /> {t.exportBundleBtn}
                </button>
                {canDownloadFile && (
                  <button
                    className="btn btn-secondary btn-sm"
                    onClick={handleDownloadOriginal}
                  >
                    <Download size={14} /> {t.downloadFileBtn}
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
                      <ArrowRightLeft size={14} /> {t.transferBtn}
                    </button>
                    <button
                      className="btn btn-secondary btn-sm"
                      onClick={() =>
                        setActionMode(actionMode === "analyze" ? null : "analyze")
                      }
                    >
                      <Microscope size={14} /> {t.analyzeBtn}
                    </button>
                  </>
                )}
                <button className="btn btn-secondary btn-sm" onClick={handlePrintQr}>
                  <Printer size={14} /> {t.printQrBtn}
                </button>
              </div>

              {/* Inline Transfer / Dual-Party Handover Form */}
              {actionMode === "transfer" && (
                <form
                  onSubmit={handleTransfer}
                  style={{
                    background: "rgba(6, 182, 212, 0.08)",
                    border: "1px solid rgba(6, 182, 212, 0.35)",
                    borderRadius: 11,
                    padding: 15,
                    marginBottom: 16,
                  }}
                >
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
                    <strong style={{ fontSize: "0.88rem", color: "#67e8f9" }}>
                      Custody Handover Protocol
                    </strong>
                    <div className="filter-tabs">
                      <button
                        type="button"
                        className={`btn btn-sm ${
                          transferMode === "dual" ? "btn-primary" : "btn-secondary"
                        }`}
                        onClick={() => setTransferMode("dual")}
                      >
                        Dual-Party Countersign (ISO 27037)
                      </button>
                      <button
                        type="button"
                        className={`btn btn-sm ${
                          transferMode === "direct" ? "btn-primary" : "btn-secondary"
                        }`}
                        onClick={() => setTransferMode("direct")}
                      >
                        Direct Immediate Transfer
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
                      <label>Recipient Custodian</label>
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
                      <label>Official Reason / Handover Note *</label>
                      <input
                        required
                        minLength={3}
                        value={reason}
                        onChange={(e) => setReason(e.target.value)}
                        placeholder="e.g. Handover to forensic lab for SQLite timeline extraction"
                      />
                    </div>
                    <button
                      type="submit"
                      className="btn btn-primary"
                      disabled={busy || custodians.length === 0}
                    >
                      {busy
                        ? "Processing..."
                        : transferMode === "dual"
                        ? "Send Handover Request"
                        : "Seal Direct Transfer"}
                    </button>
                  </div>
                </form>
              )}

              {/* Inline Forensic Analysis Form */}
              {actionMode === "analyze" && (
                <form
                  onSubmit={handleAnalyze}
                  style={{
                    background: "rgba(16, 185, 129, 0.08)",
                    border: "1px solid rgba(16, 185, 129, 0.35)",
                    borderRadius: 11,
                    padding: 15,
                    marginBottom: 16,
                  }}
                >
                  <strong
                    style={{
                      display: "block",
                      marginBottom: 10,
                      fontSize: "0.88rem",
                      color: "#34d399",
                    }}
                  >
                    Log Forensic Examination (Appends HMAC-Signed ANALYZED Block)
                  </strong>
                  <div className="field">
                    <label>Forensic Tool & Version *</label>
                    <input
                      required
                      value={tool}
                      onChange={(e) => setTool(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label>Findings & Artifact Summary *</label>
                    <textarea
                      rows={2}
                      required
                      minLength={3}
                      value={findings}
                      onChange={(e) => setFindings(e.target.value)}
                      placeholder="Describe extracted artifacts, timeline findings, verified hashes..."
                    />
                  </div>
                  <button type="submit" className="btn btn-success btn-sm" disabled={busy}>
                    {busy ? "Recording..." : "Append Analysis to Chain"}
                  </button>
                </form>
              )}

              {/* Live Triple-Layer Integrity Panel */}
              <div className="verify-panel">
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    flexWrap: "wrap",
                    gap: 10,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 9 }}>
                    {verification?.overallValid ? (
                      <span
                        className="badge badge-ok"
                        style={{ fontSize: "0.8rem", padding: "5px 12px" }}
                      >
                        <ShieldCheck size={15} /> {t.intactBadge} — {verification.summary}
                      </span>
                    ) : verification ? (
                      <span
                        className="badge badge-danger"
                        style={{ fontSize: "0.8rem", padding: "5px 12px" }}
                      >
                        <ShieldAlert size={15} /> {t.tamperedBadge} — {verification.summary}
                      </span>
                    ) : null}
                  </div>

                  <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                    <label
                      style={{
                        fontSize: "0.77rem",
                        color: "#94a3b8",
                        display: "flex",
                        alignItems: "center",
                        gap: 5,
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
                      className="btn btn-primary btn-sm"
                      onClick={handleVerify}
                      disabled={verifying}
                    >
                      <RefreshCw size={13} />
                      {verifying ? t.verifying : t.verifyNow}
                    </button>
                  </div>
                </div>

                {verification && (
                  <div className="verify-layers">
                    <div className={`layer-card ${fileLayerOk ? "ok" : "bad"}`}>
                      <strong>{t.layer1Title}</strong>
                      <div>
                        Status: <b>{verification.layers.file.status}</b>
                        {verification.layers.file.reason
                          ? ` (${verification.layers.file.reason})`
                          : " — GCM tag & SHA-256 match"}
                      </div>
                    </div>
                    <div className={`layer-card ${chainLayerOk ? "ok" : "bad"}`}>
                      <strong>{t.layer2Title}</strong>
                      <div>
                        {chainLayerOk
                          ? `All ${verification.layers.chain.totalEntries} HMAC blocks linked & valid`
                          : `BROKEN (${verification.layers.chain.reason}${
                              brokenLogId ? ` at Block #${brokenLogId}` : ""
                            })`}
                      </div>
                    </div>
                    <div className={`layer-card ${genesisOk && chainLayerOk ? "ok" : "bad"}`}>
                      <strong>{t.layer3Title}</strong>
                      <div>
                        {genesisOk
                          ? "Evidence SHA-256 matches Genesis Block #1 & Anchor"
                          : "ALERT: Evidence table SHA-256 differs from Genesis Block #1!"}
                      </div>
                    </div>
                  </div>
                )}
              </div>

              {/* Metadata + QR */}
              <div className="dossier-grid">
                <div className="meta-grid">
                  <div className="meta-item">
                    <span>Description</span>
                    <strong>{ev.description}</strong>
                  </div>
                  <div className="meta-item">
                    <span>File & Size</span>
                    <strong>
                      {ev.originalFilename} ({formatBytes(ev.sizeBytes)})
                    </strong>
                  </div>
                  <div className="meta-item">
                    <span>Collected By</span>
                    <strong>{ev.collectedByName}</strong>
                  </div>
                  <div className="meta-item">
                    <span>Collection Time</span>
                    <strong>{formatTs(ev.collectedAt)}</strong>
                  </div>
                  <div className="meta-item">
                    <span>Collection Place</span>
                    <strong>{ev.collectionPlace}</strong>
                  </div>
                  <div className="meta-item">
                    <span>Collection Method</span>
                    <strong>{ev.collectionMethod}</strong>
                  </div>
                  <div className="meta-item">
                    <span>Source Device</span>
                    <strong>{ev.deviceInfo || "—"}</strong>
                  </div>
                  <div className="meta-item">
                    <span>Current Custodian & Status</span>
                    <strong>
                      {ev.currentHolderName} ({ev.currentHolderRole}) • {ev.status}
                    </strong>
                  </div>
                </div>

                <div className="qr-box">
                  <img src={dossier.qrDataUrl} alt={`QR ${ev.id}`} />
                  <div className="mono" style={{ fontWeight: 800 }}>
                    {ev.id}
                  </div>
                  <div style={{ fontSize: "0.7rem", color: "#475569", marginTop: 2 }}>
                    ISO/IEC 27037 Evidence Seal
                  </div>
                </div>
              </div>

              {/* Cryptographic Fingerprints */}
              <div className="hash-box">
                <h4>{t.cryptoFingerprints}</h4>
                {[
                  ["Original SHA-256", ev.sha256],
                  ["Original MD5", ev.md5 || "N/A"],
                  ["Vault AES-GCM SHA-256", ev.encryptedSha256],
                  ["Latest Chain Anchor", dossier.latestAnchor?.entryHash || "N/A"],
                ].map(([label, val]) => (
                  <div className="hash-row" key={label}>
                    <span className="hash-label">{label}</span>
                    <span className="hash-val">{val}</span>
                    <button
                      type="button"
                      className="copy-mini"
                      onClick={() => copyText(label, val)}
                    >
                      {copiedKey === label ? "Copied" : "Copy"}
                    </button>
                  </div>
                ))}
              </div>

              {/* Visual Connected Cryptographic Chain Graph */}
              <h3 style={{ margin: "0 0 10px", fontSize: "0.95rem", color: "#ffffff" }}>
                {t.custodyTimeline} ({logs.length} sealed blocks)
              </h3>
              <div className="chain-visual-strip">
                <div className="chain-node genesis">
                  <strong>GENESIS SEED</strong>
                  <span>00000000…0000</span>
                </div>
                {logs.map((entry, idx) => {
                  const isBroken = brokenLogId === entry.id;
                  return (
                    <div
                      key={`graph-${entry.id}`}
                      style={{ display: "flex", alignItems: "center" }}
                    >
                      <div className={`chain-connector ${isBroken ? "broken" : ""}`}>
                        {isBroken ? <Unlink size={16} /> : <Link2 size={16} />}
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

              {/* Detailed Custody Blocks */}
              <div className="chain-list">
                {logs.map((entry, index) => {
                  const isBroken = brokenLogId === entry.id;
                  return (
                    <div
                      key={entry.id}
                      className={`chain-block ${isBroken ? "broken" : ""}`}
                    >
                      <div className="chain-head">
                        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                          <span className="mono" style={{ fontWeight: 700, color: "#67e8f9" }}>
                            Block #{index + 1} (DB ID #{entry.id})
                          </span>
                          <span className={`badge ${isBroken ? "badge-danger" : "badge-blue"}`}>
                            {entry.action}
                          </span>
                          {isBroken && (
                            <span className="badge badge-danger">
                              TAMPER DETECTED AT THIS BLOCK
                            </span>
                          )}
                        </div>
                        <span style={{ fontSize: "0.77rem", color: "#94a3b8" }}>
                          {entry.userName} ({entry.userRole}) • {formatTs(entry.timestampMs)}
                        </span>
                      </div>

                      <div style={{ fontSize: "0.82rem", color: "#e2e8f0", wordBreak: "break-word" }}>
                        {prettyDetails(entry.details)}
                      </div>

                      <div className="chain-hashes">
                        <div title={entry.prevHash}>
                          prev_hash: {entry.prevHash.slice(0, 30)}…
                        </div>
                        <div title={entry.entryHash}>
                          entry_hmac: {entry.entryHash.slice(0, 30)}…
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
