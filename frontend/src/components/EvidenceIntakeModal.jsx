import { useState } from "react";
import { UploadCloud } from "lucide-react";

export function EvidenceIntakeModal({ cases, defaultCaseId, onClose, onUploaded }) {
  const openCases = cases.filter((c) => c.status === "OPEN");
  const [caseId, setCaseId] = useState(defaultCaseId || openCases[0]?.id || "");
  const [file, setFile] = useState(null);
  const [description, setDescription] = useState("");
  const [collectionPlace, setCollectionPlace] = useState("");
  const [collectionMethod, setCollectionMethod] = useState(
    "ISO/IEC 27037 Write-Blocked Forensic Acquisition"
  );
  const [deviceInfo, setDeviceInfo] = useState("");
  const [acquisitionNotes, setAcquisitionNotes] = useState("");
  const [error, setError] = useState("");
  const [uploading, setUploading] = useState(false);

  async function handleSubmit(e) {
    e.preventDefault();
    if (!file) {
      setError("Please select an evidence file (disk image, dump, document, media).");
      return;
    }
    if (!caseId) {
      setError("Please select an open case first.");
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
          <h2>ISO/IEC 27037 Digital Evidence Intake & AES-256-GCM Seal</h2>
          <button className="btn btn-secondary btn-sm" onClick={onClose}>
            ✕
          </button>
        </div>

        <form onSubmit={handleSubmit}>
          <div className="modal-body">
            {error && <div className="banner-error">{error}</div>}

            {openCases.length === 0 ? (
              <div className="banner-error">
                No OPEN cases exist. Create or reopen an investigation case first.
              </div>
            ) : (
              <>
                <div className="field">
                  <label>Investigation Case *</label>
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
                  <label>Evidence File (Stream-hashed SHA-256/MD5 & Encrypted AES-256-GCM) *</label>
                  <input
                    type="file"
                    required
                    onChange={(e) => setFile(e.target.files?.[0] || null)}
                  />
                </div>

                <div className="field">
                  <label>Evidence Description *</label>
                  <input
                    required
                    minLength={3}
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    placeholder="e.g. Suspect Android WhatsApp SQLite DB / USB dd image"
                  />
                </div>

                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
                  <div className="field">
                    <label>Collection Place *</label>
                    <input
                      required
                      value={collectionPlace}
                      onChange={(e) => setCollectionPlace(e.target.value)}
                      placeholder="e.g. Akwa, Douala"
                    />
                  </div>
                  <div className="field">
                    <label>Collection Method *</label>
                    <input
                      required
                      value={collectionMethod}
                      onChange={(e) => setCollectionMethod(e.target.value)}
                    />
                  </div>
                </div>

                <div className="field">
                  <label>Source Device Identification (Make / Model / Serial / IMEI)</label>
                  <input
                    value={deviceInfo}
                    onChange={(e) => setDeviceInfo(e.target.value)}
                    placeholder="e.g. Samsung SM-A546B | IMEI 354891029384712"
                  />
                </div>

                <div className="field">
                  <label>Forensic Acquisition Notes (Write-Blocker / Network Isolation)</label>
                  <textarea
                    rows={2}
                    value={acquisitionNotes}
                    onChange={(e) => setAcquisitionNotes(e.target.value)}
                    placeholder="e.g. Device placed in Faraday bag; Tableau hardware write-blocker verified."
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
              <UploadCloud size={15} />
              {uploading ? "Hashing & Encrypting..." : "Compute SHA-256 & Seal in Vault"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
