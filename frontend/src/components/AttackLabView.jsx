import { useEffect, useState } from "react";
import {
  Zap,
  ShieldAlert,
  ShieldCheck,
  RotateCcw,
  Terminal,
  Download,
  Eye,
} from "lucide-react";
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
      text: "Red-Team VAPT Attack Lab initialized. Select a sealed exhibit and trigger an attack to watch live cryptographic defenses react.",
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
      logEvent("ok", `[EXPORT TEST] Vault is intact — authorized raw export succeeded.`);
    } catch (err) {
      logEvent("attack", `[QUARANTINE ENFORCED] Export blocked -> ${err.message}`);
    }
  }

  const active = simStatus?.activeAttacks || {};
  const anyActive =
    active.diskBitFlip || active.insiderLogEdit || active.stealthHashOverwrite;

  return (
    <div>
      <div className="banner banner-warn">
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <Zap size={20} />
          <span>
            <strong>LIVE DEFENSE VAPT ATTACK LAB</strong> — Safely launch real disk & database
            tampering attacks against a sealed exhibit to demonstrate triple-layer detection,
            quarantine, and snapshot restoration in front of the jury.
          </span>
        </div>
        {anyActive && (
          <button className="btn btn-success btn-sm" onClick={handleRestore} disabled={busy}>
            <RotateCcw size={14} /> Restore Clean Snapshot
          </button>
        )}
      </div>

      {/* Target Selector + Live Telemetry Status */}
      <div className="card" style={{ marginBottom: 18 }}>
        <div className="card-header">
          <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
            <h3>Target Exhibit:</h3>
            <select
              value={targetId}
              onChange={(e) => setTargetId(e.target.value)}
              style={{
                padding: "7px 12px",
                borderRadius: 8,
                background: "#080f1f",
                color: "#67e8f9",
                border: "1px solid rgba(56,189,248,0.4)",
                fontFamily: "var(--mono)",
              }}
            >
              {evidenceList.map((ev) => (
                <option key={ev.id} value={ev.id}>
                  {ev.id} — {ev.originalFilename}
                </option>
              ))}
            </select>
          </div>

          <div style={{ display: "flex", gap: 8 }}>
            <button
              className="btn btn-secondary btn-sm"
              onClick={testQuarantineDownload}
              disabled={!targetId || busy}
            >
              <Download size={14} /> Test Export Quarantine
            </button>
            <button
              className="btn btn-primary btn-sm"
              onClick={() => targetId && onInspectEvidence(targetId)}
              disabled={!targetId}
            >
              <Eye size={14} /> View Visual Broken Chain
            </button>
            <button
              className="btn btn-success btn-sm"
              onClick={handleRestore}
              disabled={!targetId || busy}
            >
              <RotateCcw size={14} /> Restore Snapshot
            </button>
          </div>
        </div>

        <div className="modal-body">
          {verification && (
            <div className="verify-layers" style={{ marginTop: 0 }}>
              <div className={`layer-card ${verification.layers.file.intact ? "ok" : "bad"}`}>
                <strong>
                  {verification.layers.file.intact ? (
                    <ShieldCheck size={14} color="#34d399" />
                  ) : (
                    <ShieldAlert size={14} color="#f87171" />
                  )}{" "}
                  Layer 1: AES-256-GCM Vault
                </strong>
                <div>
                  {verification.layers.file.intact
                    ? "INTACT — Ciphertext SHA-256 & 128-bit GCM auth tag valid"
                    : `BREACHED — ${verification.layers.file.status} (${verification.layers.file.reason})`}
                </div>
              </div>

              <div className={`layer-card ${verification.layers.chain.valid ? "ok" : "bad"}`}>
                <strong>
                  {verification.layers.chain.valid ? (
                    <ShieldCheck size={14} color="#34d399" />
                  ) : (
                    <ShieldAlert size={14} color="#f87171" />
                  )}{" "}
                  Layer 2: HMAC-SHA256 Hash Chain
                </strong>
                <div>
                  {verification.layers.chain.valid
                    ? `INTACT — All ${verification.layers.chain.totalEntries} blocks linked`
                    : `BROKEN — ${verification.layers.chain.reason} at Block #${verification.layers.chain.brokenAt}`}
                </div>
              </div>

              <div
                className={`layer-card ${
                  verification.layers.chain.genesisHashMatch ? "ok" : "bad"
                }`}
              >
                <strong>
                  {verification.layers.chain.genesisHashMatch ? (
                    <ShieldCheck size={14} color="#34d399" />
                  ) : (
                    <ShieldAlert size={14} color="#f87171" />
                  )}{" "}
                  Layer 3: Genesis Cross-Check
                </strong>
                <div>
                  {verification.layers.chain.genesisHashMatch
                    ? "INTACT — evidence.sha256 matches Genesis Block #1"
                    : "BREACHED — evidence.sha256 altered vs Genesis Block #1!"}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* 3 One-Click Attack Launchers */}
      <div className="attack-grid">
        <div className={`attack-card ${active.diskBitFlip ? "active" : ""}`}>
          <div>
            <h4>1. Encrypted Vault Bit-Flip Attack</h4>
            <p>
              Modifies exactly <strong>1 single bit</strong> inside the AES-256-GCM encrypted file
              on disk. Tests Layer 1 ciphertext hashing, GCM authentication tag verification, and
              automatic HTTP 409 export quarantine.
            </p>
          </div>
          <button
            className="btn btn-danger"
            disabled={!targetId || busy}
            onClick={() => triggerAttack("disk_bitflip", "DISK BIT-FLIP")}
          >
            <Zap size={15} /> {active.diskBitFlip ? "Re-Trigger Bit-Flip" : "Launch Bit-Flip Attack"}
          </button>
        </div>

        <div className={`attack-card ${active.insiderLogEdit ? "active" : ""}`}>
          <div>
            <h4>2. Insider DBA Custody Log Forgery</h4>
            <p>
              Simulates a rogue superuser disabling the PostgreSQL <code>custody_log_no_update</code>{" "}
              trigger to secretly rewrite a custody record. Tests Layer 2 external-key{" "}
              <code>HMAC-SHA256</code> chain break detection.
            </p>
          </div>
          <button
            className="btn btn-danger"
            disabled={!targetId || busy}
            onClick={() => triggerAttack("db_log_edit", "INSIDER DBA FORGERY")}
          >
            <Zap size={15} />{" "}
            {active.insiderLogEdit ? "Re-Trigger DBA Attack" : "Launch Insider DBA Forgery"}
          </button>
        </div>

        <div className={`attack-card ${active.stealthHashOverwrite ? "active" : ""}`}>
          <div>
            <h4>3. Stealth Evidence Hash Overwrite</h4>
            <p>
              Simulates an insider overwriting <code>evidence.sha256</code> in PostgreSQL to cover
              up a swapped file. Tests Layer 3 cryptographic cross-check against Genesis Block #1
              sealed in the HMAC chain.
            </p>
          </div>
          <button
            className="btn btn-danger"
            disabled={!targetId || busy}
            onClick={() => triggerAttack("db_hash_swap", "STEALTH HASH SWAP")}
          >
            <Zap size={15} />{" "}
            {active.stealthHashOverwrite ? "Re-Trigger Hash Swap" : "Launch Stealth Hash Swap"}
          </button>
        </div>
      </div>

      {/* Live Forensic Telemetry Console */}
      <div className="card">
        <div className="card-header">
          <h3 style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <Terminal size={16} color="#22d3ee" /> Live Intrusion & Detection Telemetry Log
          </h3>
        </div>
        <div className="modal-body" style={{ padding: 14 }}>
          <div className="terminal-log">
            {events.map((ev, i) => (
              <div className="terminal-line" key={i}>
                <span style={{ color: "#64748b" }}>[{ev.ts}] </span>
                <span
                  style={{
                    color:
                      ev.level === "attack"
                        ? "#f87171"
                        : ev.level === "ok"
                        ? "#34d399"
                        : ev.level === "error"
                        ? "#fbbf24"
                        : "#67e8f9",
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
