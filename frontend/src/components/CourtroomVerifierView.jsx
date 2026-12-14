import { useState } from "react";
import {
  Scale,
  Upload,
  ShieldCheck,
  ShieldAlert,
  Search,
  ArrowLeft,
  GitBranch,
} from "lucide-react";
import { api } from "../api.js";

async function sha256FileInBrowser(file) {
  const buf = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function CourtroomVerifierView({ t, standalone = false, onBackToLogin }) {
  const [evidenceId, setEvidenceId] = useState("EV-2026-0001");
  const [sha256, setSha256] = useState("");
  const [droppedFileName, setDroppedFileName] = useState("");
  const [hashingFile, setHashingFile] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");

  async function handleFileSelect(file) {
    if (!file) return;
    setError("");
    setHashingFile(true);
    setDroppedFileName(file.name);
    try {
      // Client-side WebCrypto SHA-256: file never leaves the judge's laptop!
      const hex = await sha256FileInBrowser(file);
      setSha256(hex);
    } catch {
      setError("Could not compute SHA-256 in browser (WebCrypto requires localhost or HTTPS).");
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
      // ignore if user pasted plain text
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

  const content = (
    <div style={{ maxWidth: 960, margin: standalone ? "36px auto" : "0", padding: standalone ? "0 20px 48px" : 0 }}>
      {standalone && (
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 20 }}>
          <div className="hero-badge">
            <Scale size={15} /> Zero-Login Courtroom Exhibit Verifier • {t.standardBadge}
          </div>
          <button className="btn btn-secondary btn-sm" onClick={onBackToLogin}>
            <ArrowLeft size={14} /> {t.backToLogin}
          </button>
        </div>
      )}

      <div className="card" style={{ marginBottom: 18 }}>
        <div className="card-header">
          <div>
            <h3 style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <Scale size={18} color="#22d3ee" /> Public Judicial & Courtroom Exhibit Verification Portal
            </h3>
            <div style={{ fontSize: "0.78rem", color: "#94a3b8", marginTop: 3 }}>
              Judges, magistrates, and defense counsel can drop any exhibit file below to hash it
              locally in-browser (WebCrypto SHA-256) and prove authenticity + unbroken custody without
              needing police credentials.
            </div>
          </div>
        </div>

        <div className="modal-body">
          {error && <div className="banner-error">{error}</div>}

          <label
            className="dropzone"
            style={{ display: "block" }}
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
            <Upload size={26} color="#22d3ee" style={{ marginBottom: 8 }} />
            <div style={{ fontWeight: 700, color: "#f8fafc", marginBottom: 4 }}>
              {hashingFile
                ? "Computing local SHA-256 fingerprint via WebCrypto API..."
                : droppedFileName
                ? `Hashed locally: ${droppedFileName}`
                : "Drop a Court Exhibit File Here (or Click to Select)"}
            </div>
            <div style={{ fontSize: "0.77rem", color: "#94a3b8" }}>
              Privacy-preserving: only the 64-character SHA-256 fingerprint is sent for verification,
              never the raw file.
            </div>
          </label>

          <form onSubmit={runVerification}>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 2fr", gap: 12 }}>
              <div className="field">
                <label>Exhibit ID (Optional if SHA-256 provided)</label>
                <input
                  value={evidenceId}
                  onChange={(e) => setEvidenceId(e.target.value)}
                  placeholder="e.g. EV-2026-0001"
                />
              </div>
              <div className="field">
                <label>SHA-256 Fingerprint (or Paste QR JSON Payload)</label>
                <input
                  className="mono"
                  value={sha256}
                  onChange={(e) => {
                    const v = e.target.value;
                    setSha256(v);
                    if (v.trim().startsWith("{")) handlePasteQr(v);
                  }}
                  placeholder="64-character hex SHA-256 (leave blank to inspect vault status by Exhibit ID)"
                />
              </div>
            </div>

            <button type="submit" className="btn btn-primary" disabled={verifying}>
              <Search size={15} />
              {verifying
                ? "Checking Vault, HMAC Chain & Merkle Root..."
                : "Verify Court Admissibility & Merkle Inclusion"}
            </button>
          </form>
        </div>
      </div>

      {result && (
        <div className="card">
          <div className="modal-body">
            {!result.found ? (
              <div className="banner banner-danger" style={{ marginBottom: 0 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <ShieldAlert size={22} />
                  <span>UNREGISTERED EXHIBIT — {result.message}</span>
                </div>
              </div>
            ) : (
              <>
                <div
                  className={`banner ${
                    result.verdict === "VERIFIED_AUTHENTIC" ? "banner-ok" : "banner-danger"
                  }`}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                    {result.verdict === "VERIFIED_AUTHENTIC" ? (
                      <ShieldCheck size={24} />
                    ) : (
                      <ShieldAlert size={24} />
                    )}
                    <div>
                      <div style={{ fontSize: "0.96rem", fontWeight: 800 }}>
                        {result.verdict === "VERIFIED_AUTHENTIC"
                          ? "ADMISSIBLE — EXHIBIT AUTHENTIC & CHAIN OF CUSTODY UNBROKEN"
                          : result.verdict === "FILE_HASH_MISMATCH"
                          ? "REJECTED — SUBMITTED FILE DOES NOT MATCH SEALED ORIGINAL SHA-256"
                          : "QUARANTINED — VAULT OR CUSTODY CHAIN TAMPERING DETECTED"}
                      </div>
                      <div style={{ fontSize: "0.78rem", opacity: 0.9, marginTop: 2 }}>
                        {result.chainSummary.summary}
                      </div>
                    </div>
                  </div>
                </div>

                <div className="meta-grid" style={{ marginBottom: 16 }}>
                  <div className="meta-item">
                    <span>Exhibit ID & Case</span>
                    <strong>
                      {result.exhibit.id} ({result.exhibit.caseNumber})
                    </strong>
                  </div>
                  <div className="meta-item">
                    <span>Original Filename</span>
                    <strong>{result.exhibit.originalFilename}</strong>
                  </div>
                  <div className="meta-item">
                    <span>Collecting Officer & Location</span>
                    <strong>
                      {result.exhibit.collectedByName} • {result.exhibit.collectionPlace}
                    </strong>
                  </div>
                  <div className="meta-item">
                    <span>Current Custodian & Custody Depth</span>
                    <strong>
                      {result.exhibit.currentHolderName} ({result.chainSummary.totalBlocks} sealed
                      blocks)
                    </strong>
                  </div>
                </div>

                <div className="hash-box" style={{ marginBottom: 0 }}>
                  <h4 style={{ display: "flex", alignItems: "center", gap: 7 }}>
                    <GitBranch size={14} /> Cryptographic Proof & Merkle Inclusion Path
                  </h4>
                  <div className="hash-row">
                    <span className="hash-label">Sealed Original SHA-256</span>
                    <span className="hash-val">{result.exhibit.sha256}</span>
                  </div>
                  {sha256 && (
                    <div className="hash-row">
                      <span className="hash-label">Submitted SHA-256</span>
                      <span
                        className="hash-val"
                        style={{
                          color: result.submittedHashMatches ? "#34d399" : "#f87171",
                        }}
                      >
                        {sha256} ({result.submittedHashMatches ? "EXACT MATCH" : "MISMATCH"})
                      </span>
                    </div>
                  )}
                  <div className="hash-row">
                    <span className="hash-label">Latest Chain Anchor</span>
                    <span className="hash-val">{result.chainSummary.latestAnchorHash}</span>
                  </div>
                  <div className="hash-row">
                    <span className="hash-label">Global Merkle Root</span>
                    <span className="hash-val" style={{ color: "#67e8f9" }}>
                      {result.merkle.globalRoot} (Leaf #{result.merkle.leafIndex + 1} of{" "}
                      {result.merkle.exhibitCount})
                    </span>
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );

  return standalone ? <div style={{ minHeight: "100vh" }}>{content}</div> : content;
}
