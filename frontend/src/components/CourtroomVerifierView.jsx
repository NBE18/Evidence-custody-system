import { useState } from "react";
import { Upload, Search, ArrowLeft, PackageCheck, Scale } from "lucide-react";
import { api } from "../api.js";

async function sha256FileInBrowser(file) {
  const buf = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function CourtroomVerifierView({
  t,
  lang = "en",
  user = null,
  sectorTerms = null,
  standalone = false,
  onBackToLogin,
}) {
  const [evidenceId, setEvidenceId] = useState("EV-2026-0001");
  const [sha256, setSha256] = useState("");
  const [droppedFileName, setDroppedFileName] = useState("");
  const [hashingFile, setHashingFile] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [includeAnnex, setIncludeAnnex] = useState(true);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");

  async function handleExportPackage(mode) {
    if (!result?.exhibit?.id) return;
    setError("");
    setExporting(true);
    try {
      if (mode === "law-enforcement-dossier") {
        await api.downloadLawEnforcementDossier(result.exhibit.id);
      } else {
        await api.downloadCourtPackage(result.exhibit.id, {
          mode,
          includeEscalationAnnex: mode === "enterprise" ? includeAnnex : false,
        });
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setExporting(false);
    }
  }

  async function handleFileSelect(file) {
    if (!file) return;
    setError("");
    setHashingFile(true);
    setDroppedFileName(file.name);
    try {
      const hex = await sha256FileInBrowser(file);
      setSha256(hex);
    } catch {
      setError("Browser WebCrypto SHA-256 requires localhost or HTTPS.");
    } finally {
      setHashingFile(false);
    }
  }

  function handlePasteQr(raw) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed.evidenceId) setEvidenceId(parsed.evidenceId);
      if (parsed.sha256) setSha256(parsed.sha256);
    } catch {
      // plain text input
    }
  }

  async function runVerification(e) {
    e.preventDefault();
    setError("");
    setVerifying(true);
    setResult(null);
    try {
      const res = await api.publicVerifyExhibit({ evidenceId, sha256 });
      setResult(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setVerifying(false);
    }
  }

  const inner = (
    <div style={{ maxWidth: 920, margin: standalone ? "36px auto" : "0", padding: standalone ? "0 20px 48px" : 0 }}>
      {standalone && (
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            marginBottom: 20,
            paddingBottom: 14,
            borderBottom: "1px solid var(--border)",
          }}
        >
          <div className="brand-lockup">
            <img src="/logo-mark.png" alt="DECCS Emblem" className="brand-logo-mark" />
            <div>
              <div className="wordmark">{t.appTitle} · PUBLIC COURTROOM VERIFIER</div>
              <div className="mono" style={{ color: "var(--ink-muted)", marginTop: 2 }}>
                {t.standardBadge}
              </div>
            </div>
          </div>
          <button className="btn btn-secondary btn-sm" onClick={onBackToLogin}>
            <ArrowLeft size={13} /> {t.backToLogin}
          </button>
        </div>
      )}

      <div className="panel" style={{ marginBottom: 20 }}>
        <div className="panel-header">
          <div>
            <h2>Public Judicial Exhibit Verification</h2>
            <div style={{ fontSize: 12.5, color: "var(--ink-muted)", marginTop: 2 }}>
              Drop any exhibit file to hash it locally in-browser (WebCrypto SHA-256) and verify
              vault authenticity, custody continuity, and Merkle inclusion without signing in.
            </div>
          </div>
        </div>

        <div className="panel-body">
          {error && <div className="error-inline">{error}</div>}

          <label
            className="dropzone"
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              handleFileSelect(e.dataTransfer.files?.[0]);
            }}
          >
            <input
              type="file"
              style={{ display: "none" }}
              onChange={(e) => handleFileSelect(e.target.files?.[0])}
            />
            <Upload size={20} style={{ color: "var(--ink-muted)", marginBottom: 6 }} />
            <div style={{ fontWeight: 600, fontSize: 13.5 }}>
              {hashingFile
                ? "Computing local SHA-256 digest..."
                : droppedFileName
                ? `Hashed locally: ${droppedFileName}`
                : "Drop an exhibit file here or click to select"}
            </div>
            <div style={{ fontSize: 12, color: "var(--ink-muted)", marginTop: 3 }}>
              Only the 64-character SHA-256 digest is checked against the ledger; raw bytes stay on
              this machine.
            </div>
          </label>

          <form onSubmit={runVerification}>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 2fr", gap: 12 }}>
              <div className="field">
                <label>Exhibit ID (optional if SHA-256 provided)</label>
                <input
                  value={evidenceId}
                  onChange={(e) => setEvidenceId(e.target.value)}
                  placeholder="EV-2026-0001"
                />
              </div>
              <div className="field">
                <label>SHA-256 digest (or paste QR JSON payload)</label>
                <input
                  className="mono"
                  value={sha256}
                  onChange={(e) => {
                    const v = e.target.value;
                    setSha256(v);
                    if (v.trim().startsWith("{")) handlePasteQr(v);
                  }}
                  placeholder="64-character hex digest (leave empty to inspect by Exhibit ID)"
                />
              </div>
            </div>

            <button type="submit" className="btn btn-primary" disabled={verifying}>
              <Search size={14} />
              {verifying ? "Verifying..." : "Verify exhibit & Merkle proof"}
            </button>
          </form>
        </div>
      </div>

      {result && (
        <div className="panel">
          <div className="panel-body">
            {!result.found ? (
              <div className="status-strip breach" style={{ marginBottom: 0 }}>
                <span>Not registered — {result.message}</span>
              </div>
            ) : (
              <>
                <div
                  className={`status-strip ${
                    result.verdict === "VERIFIED_AUTHENTIC" ? "ok" : "breach"
                  }`}
                >
                  <div>
                    <strong>
                      {result.verdict === "VERIFIED_AUTHENTIC"
                        ? "Verified authentic — exhibit and chain of custody are intact"
                        : result.verdict === "FILE_HASH_MISMATCH"
                        ? "Rejected — submitted file SHA-256 does not match the sealed exhibit"
                        : "Quarantined — vault or custody chain tampering detected"}
                    </strong>
                    <div style={{ fontSize: 12, marginTop: 2 }}>{result.chainSummary.summary}</div>
                  </div>
                </div>

                <div className="meta-table" style={{ marginBottom: 16 }}>
                  <div className="meta-cell">
                    <span>Exhibit &amp; case</span>
                    <strong>
                      {result.exhibit.id} ({result.exhibit.caseNumber})
                    </strong>
                    <div style={{ display: "flex", gap: 4, flexWrap: "wrap", marginTop: 4 }}>
                      <span
                        className={`tag ${
                          result.exhibit.sectorMode === "ENTERPRISE_PRIVATE"
                            ? "tag-warn"
                            : "tag-ok"
                        }`}
                      >
                        {result.exhibit.sectorMode === "ENTERPRISE_PRIVATE"
                          ? "ENTERPRISE CUSTODY"
                          : "JUDICIAL CUSTODY"}
                      </span>
                      {result.exhibit.organizationName && (
                        <span className="tag">{result.exhibit.organizationName}</span>
                      )}
                      {result.exhibit.judicialEscalated && (
                        <span className="tag tag-ok">
                          PRE-SEIZURE ESCALATED TO LAW ENFORCEMENT
                        </span>
                      )}
                    </div>
                    {result.exhibit.caseCitedArticles?.length > 0 && (
                      <div className="citation-chip-row" style={{ marginTop: 4 }}>
                        {result.exhibit.caseCitedArticles.map((a, i) => (
                          <span key={i} className="tag">
                            {a.short_citation}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                  <div className="meta-cell">
                    <span>Original filename</span>
                    <strong>{result.exhibit.originalFilename}</strong>
                  </div>
                  <div className="meta-cell">
                    <span>Collecting officer &amp; location</span>
                    <strong>
                      {result.exhibit.collectedByName} · {result.exhibit.collectionPlace}
                    </strong>
                  </div>
                  <div className="meta-cell">
                    <span>Current custodian &amp; chain depth</span>
                    <strong className="tabular">
                      {result.exhibit.currentHolderName} ({result.chainSummary.totalBlocks} entries)
                    </strong>
                  </div>
                </div>

                <div className="digest-block" style={{ marginBottom: !standalone && user ? 16 : 0 }}>
                  <div className="digest-block-head">Cryptographic Proof &amp; Merkle Inclusion</div>
                  <div className="digest-row">
                    <span className="digest-label">Sealed SHA-256</span>
                    <span className="digest-val">{result.exhibit.sha256}</span>
                  </div>
                  {sha256 && (
                    <div className="digest-row">
                      <span className="digest-label">Submitted SHA-256</span>
                      <span
                        className="digest-val"
                        style={{
                          color: result.submittedHashMatches
                            ? "var(--status-ok)"
                            : "var(--status-breach)",
                        }}
                      >
                        {sha256} ({result.submittedHashMatches ? "MATCH" : "MISMATCH"})
                      </span>
                    </div>
                  )}
                  <div className="digest-row">
                    <span className="digest-label">Latest Chain Anchor</span>
                    <span className="digest-val">{result.chainSummary.latestAnchorHash}</span>
                  </div>
                  <div className="digest-row">
                    <span className="digest-label">Global Merkle Root</span>
                    <span className="digest-val">
                      {result.merkle.globalRoot} (leaf {result.merkle.leafIndex + 1} of{" "}
                      {result.merkle.exhibitCount})
                    </span>
                  </div>
                </div>

                {!standalone && user && result.verdict === "VERIFIED_AUTHENTIC" && (
                  <div className="inline-drawer" style={{ marginBottom: 0 }}>
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        flexWrap: "wrap",
                        gap: 10,
                      }}
                    >
                      <div>
                        <strong style={{ fontSize: 13 }}>
                          {lang === "fr"
                            ? "Exportation Bilingue (EN / FR) Certifiée"
                            : "Dual-Mode Bilingual Evidentiary Exports (EN / FR)"}
                        </strong>
                        <div style={{ fontSize: 12, color: "var(--ink-muted)", marginTop: 2 }}>
                          {sectorTerms?.isEnterprise
                            ? "Enterprise Mode: Digital Preservation Certificate (Certificat de Conservation Numérique) & Internal Audit Ledger"
                            : "Judicial Mode: Common Law Affidavit (EN) & Civil Law Procès-Verbal Annex (FR)"}
                        </div>
                      </div>
                      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                        {sectorTerms?.isEnterprise ? (
                          <>
                            <label
                              style={{
                                display: "inline-flex",
                                alignItems: "center",
                                gap: 5,
                                fontSize: 12,
                              }}
                            >
                              <input
                                type="checkbox"
                                checked={includeAnnex}
                                onChange={(e) => setIncludeAnnex(e.target.checked)}
                              />
                              Include Judicial Escalation Annex
                            </label>
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              disabled={exporting}
                              onClick={() => handleExportPackage("enterprise")}
                            >
                              <PackageCheck size={13} /> Corporate Evidentiary Package (.zip)
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            disabled={exporting}
                            onClick={() => handleExportPackage("judicial")}
                          >
                            <PackageCheck size={13} /> Judicial Court Package (.zip)
                          </button>
                        )}
                        {result.exhibit.judicialEscalated && (
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            disabled={exporting}
                            onClick={() => handleExportPackage("law-enforcement-dossier")}
                          >
                            <Scale size={13} /> Law Enforcement Handover Dossier (.zip)
                          </button>
                        )}
                      </div>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );

  return standalone ? <div style={{ minHeight: "100vh" }}>{inner}</div> : inner;
}
