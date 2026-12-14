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
  const [toUserId, setToUserId] = useState("");
  const [reason, setReason] = useState("");
  const [tool, setTool] = useState("Autopsy 4.21 / FTK Imager");
  const [findings, setFindings] = useState("");
  const [copiedKey, setCopiedKey] = useState("");
  const [error, setError] = useState("");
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
    try {
      await api.transferEvidence(evidenceId, { toUserId, reason });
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
    try {
      await api.analyzeEvidence(evidenceId, { tool, findings });
      setFindings("");
      setActionMode(null);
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
              <span style={{ fontSize: "0.78rem", color: "#64748b" }}>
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
                  borderBottom: "1px solid #e2e8f0",
                }}
              >
                <button className="btn btn-primary btn-sm" onClick={handlePdf}>
                  <FileText size={14} /> {t.exportPdfBtn}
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

              {/* Inline Transfer Form */}
              {actionMode === "transfer" && (
                <form
                  onSubmit={handleTransfer}
                  style={{
                    background: "#eff6ff",
                    border: "1px solid #bfdbfe",
                    borderRadius: 10,
                    padding: 14,
                    marginBottom: 16,
                  }}
                >
                  <strong style={{ display: "block", marginBottom: 10, fontSize: "0.88rem" }}>
                    Custody Handover (Appends HMAC-Signed TRANSFERRED Block)
                  </strong>
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 2fr auto", gap: 10, alignItems: "end" }}>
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
                        placeholder="e.g. Handover to forensic lab for SQLite artifact carving"
                      />
                    </div>
                    <button
                      type="submit"
                      className="btn btn-primary"
                      disabled={busy || custodians.length === 0}
                    >
                      {busy ? "Signing..." : "Seal Transfer"}
                    </button>
                  </div>
                </form>
              )}

              {/* Inline Forensic Analysis Form */}
              {actionMode === "analyze" && (
                <form
                  onSubmit={handleAnalyze}
                  style={{
                    background: "#f0fdf4",
                    border: "1px solid #bbf7d0",
                    borderRadius: 10,
                    padding: 14,
                    marginBottom: 16,
                  }}
                >
                  <strong style={{ display: "block", marginBottom: 10, fontSize: "0.88rem" }}>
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
                      <span className="badge badge-ok" style={{ fontSize: "0.82rem", padding: "5px 11px" }}>
                        <ShieldCheck size={15} /> {t.intactBadge} — {verification.summary}
                      </span>
                    ) : verification ? (
                      <span className="badge badge-danger" style={{ fontSize: "0.82rem", padding: "5px 11px" }}>
                        <ShieldAlert size={15} /> {t.tamperedBadge} — {verification.summary}
                      </span>
                    ) : null}
                  </div>

                  <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                    <label style={{ fontSize: "0.78rem", color: "#475569", display: "flex", alignItems: "center", gap: 5 }}>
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
                  <div className="mono" style={{ fontWeight: 700 }}>
                    {ev.id}
                  </div>
                  <div style={{ fontSize: "0.7rem", color: "#64748b", marginTop: 2 }}>
                    ISO/IEC 27037 Evidence Tag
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

              {/* Chained Custody Timeline */}
              <h3 style={{ margin: "0 0 10px", fontSize: "0.96rem" }}>
                {t.custodyTimeline} ({logs.length} blocks)
              </h3>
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
                          <span className="mono" style={{ fontWeight: 700 }}>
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
                        <span style={{ fontSize: "0.78rem", color: "#64748b" }}>
                          {entry.userName} ({entry.userRole}) • {formatTs(entry.timestampMs)}
                        </span>
                      </div>

                      <div style={{ fontSize: "0.82rem", color: "#1e293b", wordBreak: "break-word" }}>
                        {prettyDetails(entry.details)}
                      </div>

                      <div className="chain-hashes">
                        <div title={entry.prevHash}>
                          prev_hash: {entry.prevHash.slice(0, 28)}…
                        </div>
                        <div title={entry.entryHash}>
                          entry_hmac: {entry.entryHash.slice(0, 28)}…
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
