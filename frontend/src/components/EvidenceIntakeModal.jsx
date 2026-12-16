import { useState } from "react";

export function EvidenceIntakeModal({
  sectorTerms,
  cases,
  defaultCaseId,
  onClose,
  onUploaded,
}) {
  const openCases = cases.filter((c) => c.status === "OPEN");
  const [caseId, setCaseId] = useState(defaultCaseId || openCases[0]?.id || "");
  const [file, setFile] = useState(null);
  const [description, setDescription] = useState("");
  const [collectionPlace, setCollectionPlace] = useState("");
  const [collectionMethod, setCollectionMethod] = useState(
    "ISO/IEC 27037 Write-Blocked Forensic Acquisition"
  );
  const [deviceInfo, setDeviceInfo] = useState("");
  const [sealNumber, setSealNumber] = useState("");
  const [retentionUntilDate, setRetentionUntilDate] = useState("");
  const [acquisitionNotes, setAcquisitionNotes] = useState("");
  const [error, setError] = useState("");
  const [uploading, setUploading] = useState(false);

  function generateScelleSerial() {
    const yr = new Date().getFullYear();
    const rand = Math.random().toString(36).slice(2, 6).toUpperCase();
    const prefix = sectorTerms?.isEnterprise ? "SEAL-ENT" : "SCELLE-CM";
    setSealNumber(`${prefix}-${yr}-${rand}`);
  }

  async function handleSubmit(e) {
    e.preventDefault();
    if (!file) {
      setError("Select an evidence file to hash and encrypt.");
      return;
    }
    if (!caseId) {
      setError("Select an open case first.");
      return;
    }
    setError("");
    setUploading(true);
    try {
      const fd = new FormData();
      fd.append("caseId", caseId);
      fd.append("file", file);
      fd.append("description", description);
      fd.append("collectionPlace", collectionPlace);
      fd.append("collectionMethod", collectionMethod);
      if (deviceInfo) fd.append("deviceInfo", deviceInfo);
      if (sealNumber.trim()) fd.append("sealNumber", sealNumber.trim());
      if (retentionUntilDate) {
        const ts = Date.parse(`${retentionUntilDate}T23:59:59Z`);
        if (!Number.isNaN(ts)) fd.append("retentionUntil", String(ts));
      }
      if (acquisitionNotes) fd.append("acquisitionNotes", acquisitionNotes);

      await onUploaded(fd);
    } catch (err) {
      setError(err.message);
      setUploading(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h2>Register Digital Evidence (ISO/IEC 27037 Intake)</h2>
          <button className="btn btn-ghost btn-sm" onClick={onClose}>
            Close
          </button>
        </div>

        <form onSubmit={handleSubmit}>
          <div className="modal-body">
            {error && <div className="error-inline">{error}</div>}

            {openCases.length === 0 ? (
              <div className="error-inline">
                No open cases exist. Create or reopen a case before registering evidence.
              </div>
            ) : (
              <>
                <div className="field">
                  <label>Investigation case *</label>
                  <select
                    required
                    value={caseId}
                    onChange={(e) => setCaseId(e.target.value)}
                  >
                    {openCases.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.caseNumber} — {c.title}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="field">
                  <label>Evidence file (stream-hashed SHA-256/MD5 &amp; encrypted AES-256-GCM) *</label>
                  <input
                    type="file"
                    required
                    onChange={(e) => setFile(e.target.files?.[0] || null)}
                  />
                </div>

                <div className="field">
                  <label>Exhibit description *</label>
                  <input
                    required
                    minLength={3}
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    placeholder="Suspect Android WhatsApp database / USB dd image"
                  />
                </div>

                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
                  <div className="field">
                    <label>Collection place *</label>
                    <input
                      required
                      value={collectionPlace}
                      onChange={(e) => setCollectionPlace(e.target.value)}
                      placeholder="Akwa, Douala"
                    />
                  </div>
                  <div className="field">
                    <label>Acquisition method *</label>
                    <input
                      required
                      value={collectionMethod}
                      onChange={(e) => setCollectionMethod(e.target.value)}
                    />
                  </div>
                </div>

                <div className="field">
                  <label>Source device (make / model / IMEI / serial)</label>
                  <input
                    value={deviceInfo}
                    onChange={(e) => setDeviceInfo(e.target.value)}
                    placeholder="Samsung SM-A546B · IMEI 354891029384712"
                  />
                </div>

                <div style={{ display: "grid", gridTemplateColumns: "1.4fr 1fr", gap: 12 }}>
                  <div className="field">
                    <label style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <span>
                        {sectorTerms?.sealFieldLabel ||
                          "Physical Scellé Serial (2005 CPC Art. 96)"}
                      </span>
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        style={{ height: 20, padding: "0 6px", fontSize: 11 }}
                        onClick={generateScelleSerial}
                      >
                        Generate serial
                      </button>
                    </label>
                    <input
                      value={sealNumber}
                      onChange={(e) => setSealNumber(e.target.value)}
                      placeholder="SCELLE-CM-2026-A84F"
                    />
                  </div>
                  <div className="field">
                    <label>Retention Limit (Law 2024/017)</label>
                    <input
                      type="date"
                      value={retentionUntilDate}
                      onChange={(e) => setRetentionUntilDate(e.target.value)}
                    />
                  </div>
                </div>

                <div className="field">
                  <label>Acquisition notes</label>
                  <textarea
                    rows={2}
                    value={acquisitionNotes}
                    onChange={(e) => setAcquisitionNotes(e.target.value)}
                    placeholder="Faraday isolation; hardware write-blocker verified."
                  />
                </div>
              </>
            )}
          </div>

          <div className="modal-footer">
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={uploading || openCases.length === 0}
            >
              {uploading ? "Hashing & sealing..." : "Hash & seal exhibit"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
