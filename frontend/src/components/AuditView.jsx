import { useMemo, useState } from "react";
import {
  RefreshCw,
  Plus,
  Copy,
  Check,
  ArrowRightLeft,
  Search,
  Clock,
  ShieldCheck,
  ChevronDown,
  ChevronRight,
} from "lucide-react";
import { api } from "../api.js";

function formatShortTimestamp(ms) {
  if (!ms) return "—";
  const d = new Date(Number(ms));
  return d.toLocaleString([], {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

/**
 * Formats raw or legacy error strings into clear forensic phrasing + standardized error code
 * so even an older cached backend response never shows raw tokens like FILE_MISSING_FILE.
 */
function resolveForensicIssue(item) {
  if (item.humanSummary) {
    return {
      text: item.humanSummary,
      code: item.errorCodes?.join(", ") || item.summary,
    };
  }

  const raw = String(item.summary || "");
  if (raw.includes("MISSING_FILE") || raw.includes("ERR_FILE_MISSING")) {
    return { text: "Vault file missing", code: "ERR_FILE_MISSING" };
  }
  if (raw.includes("GCM_AUTH_TAG_FAILED")) {
    return { text: "Encrypted vault tampered (GCM auth failed)", code: "ERR_GCM_AUTH_FAILED" };
  }
  if (raw.includes("CIPHERTEXT_HASH_MISMATCH")) {
    return { text: "Encrypted vault hash mismatch", code: "ERR_CIPHERTEXT_MISMATCH" };
  }
  if (raw.includes("CHAIN_ENTRY_MODIFIED")) {
    return {
      text: `Custody log modified${item.brokenAt ? ` at entry #${item.brokenAt}` : ""}`,
      code: "ERR_CHAIN_ENTRY_MODIFIED",
    };
  }
  if (raw.includes("CHAIN_LINK_BROKEN")) {
    return {
      text: `Custody chain link broken${item.brokenAt ? ` at entry #${item.brokenAt}` : ""}`,
      code: "ERR_CHAIN_LINK_BROKEN",
    };
  }
  if (raw.includes("EVIDENCE_RECORD_SHA256_ALTERED")) {
    return {
      text: "Stored SHA-256 differs from genesis record",
      code: "ERR_GENESIS_HASH_MISMATCH",
    };
  }
  return { text: raw || "Verification failed", code: raw || "ERR_VERIFICATION_FAILED" };
}

export function AuditView({
  t,
  user,
  overview,
  pendingIncomingCount,
  loading,
  onRunAudit,
  onInspectEvidence,
  onOpenIntake,
  onGoToHandovers,
}) {
  const [copiedMerkle, setCopiedMerkle] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("ALL"); // "ALL" | "INTACT" | "TAMPERED"
  const [stampingMerkle, setStampingMerkle] = useState(false);
  const [tsaNotice, setTsaNotice] = useState("");
  const [showAccessLogs, setShowAccessLogs] = useState(false);
  const [accessLogs, setAccessLogs] = useState([]);
  const [loadingAccessLogs, setLoadingAccessLogs] = useState(false);

  const canViewAccessLogs = user.role === "ADMIN" || user.role === "AUDITOR";

  async function handleTimestampMerkle() {
    setStampingMerkle(true);
    setTsaNotice("");
    try {
      const res = await api.timestampMerkleRoot();
      setTsaNotice(
        `RFC 3161 UTC anchor sealed at ${res.timestamp.stampedAtUtc} (${res.timestamp.tsaProvider})`
      );
      onRunAudit();
    } catch (err) {
      setTsaNotice(err.message);
    } finally {
      setStampingMerkle(false);
    }
  }

  async function handleToggleAccessLogs() {
    const next = !showAccessLogs;
    setShowAccessLogs(next);
    if (next) {
      setLoadingAccessLogs(true);
      try {
        const res = await api.listAccessAuditLogs(null, 60);
        setAccessLogs(res.logs || []);
      } catch {
        setAccessLogs([]);
      } finally {
        setLoadingAccessLogs(false);
      }
    }
  }

  const totals = overview?.totals || {
    openCases: 0,
    cases: 0,
    evidenceItems: 0,
    intactItems: 0,
    tamperedItems: 0,
    custodyLogEntries: 0,
  };
  const items = overview?.items || [];
  const canIntake = user.role === "ADMIN" || user.role === "INVESTIGATOR";
  const healthy = overview ? overview.systemHealthy : true;

  const tamperedIds = useMemo(
    () => items.filter((i) => !i.overallValid).map((i) => i.evidenceId),
    [items]
  );

  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return items.filter((item) => {
      if (statusFilter === "INTACT" && !item.overallValid) return false;
      if (statusFilter === "TAMPERED" && item.overallValid) return false;
      if (!q) return true;
      return (
        item.evidenceId.toLowerCase().includes(q) ||
        String(item.caseNumber || "").toLowerCase().includes(q) ||
        String(item.originalFilename || "").toLowerCase().includes(q) ||
        String(item.currentHolderName || "").toLowerCase().includes(q)
      );
    });
  }, [items, searchQuery, statusFilter]);

  function copyMerkle() {
    if (!overview?.merkleRoot) return;
    navigator.clipboard?.writeText(overview.merkleRoot);
    setCopiedMerkle(true);
    setTimeout(() => setCopiedMerkle(false), 1500);
  }

  function toggleMetricFilter(target) {
    setStatusFilter((prev) => (prev === target ? "ALL" : target));
  }

  const lastVerifiedLabel = formatShortTimestamp(overview?.auditedAt);
  const failedPreview =
    tamperedIds.length <= 3
      ? tamperedIds.join(", ")
      : `${tamperedIds.slice(0, 3).join(", ")} +${tamperedIds.length - 3} more`;

  const breachBannerText =
    totals.tamperedItems === 1
      ? `Integrity failure detected — 1 of ${totals.evidenceItems} exhibits failed verification (${failedPreview}) and is quarantined from raw export.`
      : `Integrity failure detected — ${totals.tamperedItems} of ${totals.evidenceItems} exhibits failed verification (${failedPreview}) and are quarantined from raw export.`;

  return (
    <div>
      {pendingIncomingCount > 0 && (
        <div className="status-strip warn">
          <span>
            <ArrowRightLeft size={14} style={{ verticalAlign: "-2px", marginRight: 6 }} />
            {pendingIncomingCount} incoming dual-party custody handover(s) awaiting your
            countersignature.
          </span>
          <button className="btn btn-primary btn-sm" onClick={onGoToHandovers}>
            Review handovers
          </button>
        </div>
      )}

      {overview && (
        <div className={`status-strip ${healthy ? "ok" : "breach"}`}>
          <div>
            <div>{healthy ? t.systemHealthyBanner : breachBannerText}</div>
            <div className="mono" style={{ fontSize: 11, opacity: 0.85, marginTop: 3 }}>
              Last verified: {lastVerifiedLabel}
            </div>
          </div>
          <button className="btn btn-secondary btn-sm" onClick={onRunAudit} disabled={loading}>
            <RefreshCw size={13} />
            {loading ? t.auditing : t.runFullAudit}
          </button>
        </div>
      )}

      {/* Horizontal Swiss Metric Strip (Intact & Tampered cells act as filter toggles) */}
      <div className="metric-strip">
        <div className="metric-cell">
          <label>{t.kpiCases}</label>
          <strong>
            {totals.openCases} / {totals.cases}
          </strong>
        </div>
        <div className="metric-cell">
          <label>{t.kpiEvidence}</label>
          <strong>{totals.evidenceItems}</strong>
        </div>
        <button
          type="button"
          className={`metric-cell metric-btn ok ${
            statusFilter === "INTACT" ? "filter-active" : ""
          }`}
          aria-pressed={statusFilter === "INTACT"}
          title="Filter ledger to intact exhibits"
          onClick={() => toggleMetricFilter("INTACT")}
        >
          <label>{t.kpiIntact}</label>
          <strong>{totals.intactItems}</strong>
        </button>
        <button
          type="button"
          className={`metric-cell metric-btn ${totals.tamperedItems > 0 ? "breach" : ""} ${
            statusFilter === "TAMPERED" ? "filter-active" : ""
          }`}
          aria-pressed={statusFilter === "TAMPERED"}
          title="Filter ledger to tampered exhibits"
          onClick={() => toggleMetricFilter("TAMPERED")}
        >
          <label>{t.kpiTampered}</label>
          <strong>{totals.tamperedItems}</strong>
        </button>
        <div className="metric-cell">
          <label>{t.kpiLogs}</label>
          <strong>{totals.custodyLogEntries}</strong>
        </div>
      </div>

      {/* Global Merkle Root Card with Anchor Status Badge & Last Verified Timestamp */}
      <div className="merkle-bar">
        <div style={{ flex: 1, minWidth: 260 }}>
          <div className="merkle-bar-head-row">
            <span className="merkle-bar-label">Global Forensic Merkle Root (SHA-256)</span>
            {healthy ? (
              <span className="tag tag-ok">
                Anchored · {totals.evidenceItems} exhibit
                {totals.evidenceItems === 1 ? "" : "s"} verified
              </span>
            ) : (
              <span className="tag tag-breach">
                Anchored · {totals.tamperedItems} exhibit
                {totals.tamperedItems === 1 ? "" : "s"} quarantined
              </span>
            )}
            <span className="mono" style={{ fontSize: 11, color: "var(--ink-muted)" }}>
              Last verified: {lastVerifiedLabel}
            </span>
          </div>
          <div className="merkle-bar-hash">{overview?.merkleRoot || "0".repeat(64)}</div>
          {overview?.latestMerkleTimestamp && (
            <div className="mono" style={{ fontSize: 11, color: "var(--ink-muted)", marginTop: 4 }}>
              RFC 3161 Anchor: {overview.latestMerkleTimestamp.stampedAtUtc} ·{" "}
              {overview.latestMerkleTimestamp.tsaProvider}
            </div>
          )}
          {tsaNotice && (
            <div className="mono" style={{ fontSize: 11, color: "var(--status-ok)", marginTop: 4 }}>
              {tsaNotice}
            </div>
          )}
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button
            className="btn btn-secondary btn-sm"
            disabled={stampingMerkle}
            onClick={handleTimestampMerkle}
            title="Anchor the current global Merkle root with an RFC 3161 Trusted Timestamp"
          >
            <Clock size={13} />
            {stampingMerkle ? "Stamping..." : "Stamp RFC 3161"}
          </button>
          <button className="btn btn-secondary btn-sm" onClick={copyMerkle}>
            {copiedMerkle ? <Check size={13} /> : <Copy size={13} />}
            {copiedMerkle ? "Copied" : "Copy root"}
          </button>
        </div>
      </div>

      {/* Exhibit Integrity Ledger */}
      <div className="panel">
        <div className="panel-header">
          <h2>Exhibit Integrity Ledger</h2>
          {canIntake && (
            <button className="btn btn-primary btn-sm" onClick={() => onOpenIntake()}>
              <Plus size={13} /> {t.sealEvidenceBtn}
            </button>
          )}
        </div>

        {/* Compact Search & Status Filter Sub-Bar */}
        <div className="ledger-filter-bar">
          <div className="search-input-wrap">
            <Search size={14} className="search-icon" aria-hidden="true" />
            <input
              type="search"
              className="search-input-compact"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter by Exhibit ID, Case, File, or Custodian..."
              aria-label="Filter exhibits"
            />
          </div>

          <div className="filter-tabs" role="tablist" aria-label="Integrity status filter">
            <button
              type="button"
              className={`btn btn-sm ${statusFilter === "ALL" ? "btn-primary" : "btn-secondary"}`}
              onClick={() => setStatusFilter("ALL")}
            >
              {t.filterAll} ({items.length})
            </button>
            <button
              type="button"
              className={`btn btn-sm ${statusFilter === "INTACT" ? "btn-primary" : "btn-secondary"}`}
              onClick={() => setStatusFilter("INTACT")}
            >
              {t.intactBadge} ({totals.intactItems})
            </button>
            <button
              type="button"
              className={`btn btn-sm ${
                statusFilter === "TAMPERED" ? "btn-danger" : "btn-secondary"
              }`}
              onClick={() => setStatusFilter("TAMPERED")}
            >
              {t.tamperedBadge} ({totals.tamperedItems})
            </button>
          </div>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Exhibit ID</th>
                <th>Case</th>
                <th>Original File</th>
                <th>Custodian</th>
                <th className="col-center">Entries</th>
                <th>Last Verified</th>
                <th>Verification</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {filteredItems.length === 0 ? (
                <tr>
                  <td
                    colSpan={8}
                    style={{ textAlign: "center", padding: 32, color: "var(--ink-muted)" }}
                  >
                    {items.length === 0
                      ? t.noEvidenceYet
                      : "No exhibits match the current filter."}
                  </td>
                </tr>
              ) : (
                filteredItems.map((item) => {
                  const issue = item.overallValid ? null : resolveForensicIssue(item);
                  return (
                    <tr
                      key={item.evidenceId}
                      className={!item.overallValid ? "row-tampered" : ""}
                    >
                      <td className="mono" style={{ fontWeight: 600 }}>
                        {item.evidenceId}
                      </td>
                      <td className="mono">{item.caseNumber}</td>
                      <td>{item.originalFilename}</td>
                      <td>{item.currentHolderName}</td>
                      <td className="mono col-center">{item.totalEntries}</td>
                      <td className="mono" style={{ color: "var(--ink-muted)" }}>
                        {formatShortTimestamp(item.verifiedAt || overview?.auditedAt)}
                      </td>
                      <td>
                        {item.overallValid ? (
                          item.integrityStatus === "DISPOSED" ? (
                            <span className="tag" title="Law No. 2024/017 Crypto-Shredded Disposal">
                              DISPOSED
                            </span>
                          ) : (
                            <span className="tag tag-ok">{t.intactBadge}</span>
                          )
                        ) : (
                          <div>
                            <span className="tag tag-breach" title={issue.code}>
                              {t.tamperedBadge}
                            </span>
                            <div
                              title={`Error code: ${issue.code}`}
                              style={{
                                fontSize: 12,
                                color: "var(--status-breach)",
                                marginTop: 3,
                                cursor: "help",
                              }}
                            >
                              {issue.text}
                            </div>
                          </div>
                        )}
                      </td>
                      <td>
                        <button
                          className="btn btn-secondary btn-sm"
                          onClick={() => onInspectEvidence(item.evidenceId)}
                        >
                          {t.inspectDossier}
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Law No. 2024/017 Read & Access Audit Trail (Admin / Auditor) */}
      {canViewAccessLogs && (
        <div className="panel" style={{ marginTop: 20 }}>
          <div className="panel-header">
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              style={{ paddingLeft: 0, fontWeight: 700, fontSize: 14, color: "var(--ink-primary)" }}
              onClick={handleToggleAccessLogs}
            >
              {showAccessLogs ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
              <ShieldCheck size={14} />
              Access Audit Trail (Law No. 2024/017 — Personal Data Protection)
            </button>
            {showAccessLogs && (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={loadingAccessLogs}
                onClick={async () => {
                  setLoadingAccessLogs(true);
                  try {
                    const res = await api.listAccessAuditLogs(null, 60);
                    setAccessLogs(res.logs || []);
                  } finally {
                    setLoadingAccessLogs(false);
                  }
                }}
              >
                <RefreshCw size={12} /> {loadingAccessLogs ? "Loading..." : "Refresh logs"}
              </button>
            )}
          </div>
          {showAccessLogs && (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Officer</th>
                    <th>Role</th>
                    <th>Action</th>
                    <th>Exhibit</th>
                    <th>Source IP</th>
                    <th>Reason / Context</th>
                  </tr>
                </thead>
                <tbody>
                  {accessLogs.length === 0 ? (
                    <tr>
                      <td
                        colSpan={7}
                        style={{ textAlign: "center", padding: 24, color: "var(--ink-muted)" }}
                      >
                        {loadingAccessLogs
                          ? "Loading append-only access audit logs..."
                          : "No access events logged yet."}
                      </td>
                    </tr>
                  ) : (
                    accessLogs.map((row) => (
                      <tr key={row.id}>
                        <td className="mono">{formatShortTimestamp(row.timestampMs)}</td>
                        <td>{row.userName || "System"}</td>
                        <td>
                          <span className="tag">{row.userRole}</span>
                        </td>
                        <td>
                          <span className="tag">{row.action}</span>
                        </td>
                        <td className="mono">{row.evidenceId || "—"}</td>
                        <td className="mono" style={{ color: "var(--ink-muted)" }}>
                          {row.ipAddress || "—"}
                        </td>
                        <td style={{ fontSize: 12.5 }}>{row.reason || "—"}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
