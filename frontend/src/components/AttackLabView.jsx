import { useEffect, useState } from "react";
import { RotateCcw, Download, Eye } from "lucide-react";
import { api } from "../api.js";

export function AttackLabView({ evidenceList, onMutated, onInspectEvidence }) {
  const [targetId, setTargetId] = useState(evidenceList[0]?.id || "");
  const [simStatus, setSimStatus] = useState(null);
  const [verification, setVerification] = useState(null);
  const [busy, setBusy] = useState(false);
  const [events, setEvents] = useState([
    {
      ts: new Date().toLocaleTimeString(),
      level: "info",
      text: "Tamper simulation workbench ready. Select an exhibit and run a fault injection test.",
    },
  ]);

  function logEvent(level, text) {
    setEvents((prev) => [
      { ts: new Date().toLocaleTimeString(), level, text },
      ...prev.slice(0, 24),
    ]);
  }

  async function refreshTarget(id) {
    if (!id) return;
    const [st, ver] = await Promise.all([
      api.getSimulationStatus(id),
      api.verifyEvidence(id, false),
    ]);
    setSimStatus(st);
    setVerification(ver.verification);
  }

  useEffect(() => {
    if (!targetId && evidenceList[0]) {
      setTargetId(evidenceList[0].id);
    }
  }, [evidenceList]);

  useEffect(() => {
    if (targetId) {
      refreshTarget(targetId).catch((e) => logEvent("error", e.message));
    }
  }, [targetId]);

  async function triggerAttack(type, label) {
    if (!targetId) return;
    setBusy(true);
    try {
      const res = await api.launchSimulatedAttack(targetId, type);
      logEvent("attack", `[${label}] ${res.message}`);
      await refreshTarget(targetId);
      onMutated();
    } catch (err) {
      logEvent("error", err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRestore() {
    if (!targetId) return;
    setBusy(true);
    try {
      const res = await api.restoreSimulation(targetId);
      logEvent("ok", `[RESTORE] ${res.message}`);
      await refreshTarget(targetId);
      onMutated();
    } catch (err) {
      logEvent("error", err.message);
    } finally {
      setBusy(false);
    }
  }

  async function testQuarantineDownload() {
    if (!targetId) return;
    try {
      await api.downloadOriginalEvidence(targetId);
      logEvent("ok", "[EXPORT CHECK] Exhibit is intact — authorized export succeeded.");
    } catch (err) {
      logEvent("attack", `[QUARANTINE ACTIVE] Export refused -> ${err.message}`);
    }
  }

  const active = simStatus?.activeAttacks || {};
  const anyActive =
    active.diskBitFlip || active.insiderLogEdit || active.stealthHashOverwrite;

  return (
    <div>
      <div className="status-strip warn">
        <span>
          <strong>Tamper Simulation Workbench</strong> — Controlled fault injection for live
          verification testing. All changes are backed up automatically and restored in one click.
        </span>
        {anyActive && (
          <button className="btn btn-primary btn-sm" onClick={handleRestore} disabled={busy}>
            <RotateCcw size={13} /> Restore snapshot
          </button>
        )}
      </div>

      {/* Target Exhibit & Live 3-Layer Verification */}
      <div className="panel" style={{ marginBottom: 20 }}>
        <div className="panel-header">
          <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
            <h2>Target Exhibit</h2>
            <select
              className="control-select mono"
              aria-label="Target exhibit"
              value={targetId}
              onChange={(e) => setTargetId(e.target.value)}
            >
              {evidenceList.map((ev) => (
                <option key={ev.id} value={ev.id}>
                  {ev.id} — {ev.originalFilename}
                </option>
              ))}
            </select>
          </div>

          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button
              className="btn btn-secondary btn-sm"
              onClick={testQuarantineDownload}
              disabled={!targetId || busy}
            >
              <Download size={13} /> Test export quarantine
            </button>
            <button
              className="btn btn-secondary btn-sm"
              onClick={() => targetId && onInspectEvidence(targetId)}
              disabled={!targetId}
            >
              <Eye size={13} /> Inspect chain
            </button>
            <button
              className="btn btn-primary btn-sm"
              onClick={handleRestore}
              disabled={!targetId || busy}
            >
              <RotateCcw size={13} /> Restore clean state
            </button>
          </div>
        </div>

        <div className="panel-body">
          {verification && (
            <div className="layer-grid" style={{ marginTop: 0 }}>
              <div className={`layer-cell ${verification.layers.file.intact ? "ok" : "bad"}`}>
                <strong>Layer 1 · AES-256-GCM Disk Vault</strong>
                <div>
                  {verification.layers.file.intact
                    ? "Intact — ciphertext SHA-256 and GCM auth tag valid"
                    : `Breach — ${verification.layers.file.status} (${verification.layers.file.reason})`}
                </div>
              </div>

              <div className={`layer-cell ${verification.layers.chain.valid ? "ok" : "bad"}`}>
                <strong>Layer 2 · HMAC-SHA-256 Hash Chain</strong>
                <div>
                  {verification.layers.chain.valid
                    ? `Intact — all ${verification.layers.chain.totalEntries} entries valid`
                    : `Breach — ${verification.layers.chain.reason} at entry #${verification.layers.chain.brokenAt}`}
                </div>
              </div>

              <div
                className={`layer-cell ${
                  verification.layers.chain.genesisHashMatch ? "ok" : "bad"
                }`}
              >
                <strong>Layer 3 · Genesis Cross-Check</strong>
                <div>
                  {verification.layers.chain.genesisHashMatch
                    ? "Intact — evidence.sha256 matches genesis block #1"
                    : "Breach — evidence.sha256 altered vs genesis block #1"}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* 3 Fault Injection Controls */}
      <div className="sim-grid">
        <div className={`sim-cell ${active.diskBitFlip ? "active" : ""}`}>
          <div>
            <h4>1. Encrypted file bit-flip</h4>
            <p>
              Flips 1 single bit inside the AES-256-GCM ciphertext on disk. Triggers Layer 1
              ciphertext mismatch, GCM auth failure, and HTTP 409 export quarantine.
            </p>
          </div>
          <button
            className="btn btn-danger btn-sm"
            disabled={!targetId || busy}
            onClick={() => triggerAttack("disk_bitflip", "DISK BIT-FLIP")}
          >
            {active.diskBitFlip ? "Re-run bit-flip" : "Run bit-flip"}
          </button>
        </div>

        <div className={`sim-cell ${active.insiderLogEdit ? "active" : ""}`}>
          <div>
            <h4>2. Insider DBA log mutation</h4>
            <p>
              Temporarily disables the append-only PostgreSQL trigger as superuser and alters a{" "}
              <code className="mono">custody_log</code> entry. Caught by Layer 2 external-key HMAC
              verification.
            </p>
          </div>
          <button
            className="btn btn-danger btn-sm"
            disabled={!targetId || busy}
            onClick={() => triggerAttack("db_log_edit", "INSIDER DBA EDIT")}
          >
            {active.insiderLogEdit ? "Re-run DBA edit" : "Run DBA log edit"}
          </button>
        </div>

        <div className={`sim-cell ${active.stealthHashOverwrite ? "active" : ""}`}>
          <div>
            <h4>3. Stealth hash overwrite</h4>
            <p>
              Overwrites <code className="mono">evidence.sha256</code> directly in the evidence
              table to mask a substituted file. Caught by Layer 3 cross-check against genesis block
              #1.
            </p>
          </div>
          <button
            className="btn btn-danger btn-sm"
            disabled={!targetId || busy}
            onClick={() => triggerAttack("db_hash_swap", "HASH OVERWRITE")}
          >
            {active.stealthHashOverwrite ? "Re-run hash overwrite" : "Run hash overwrite"}
          </button>
        </div>
      </div>

      {/* Console Event Output */}
      <div className="panel">
        <div className="panel-header">
          <h3>Verification Event Output</h3>
        </div>
        <div className="panel-body">
          <div className="console-log">
            {events.map((ev, i) => (
              <div className="console-line" key={i}>
                <span style={{ color: "#8c919a" }}>[{ev.ts}] </span>
                <span
                  style={{
                    color:
                      ev.level === "attack"
                        ? "#f97066"
                        : ev.level === "ok"
                        ? "#6ce9a6"
                        : ev.level === "error"
                        ? "#fec84b"
                        : "#e4e6ea",
                  }}
                >
                  {ev.text}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
