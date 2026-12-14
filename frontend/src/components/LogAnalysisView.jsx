import { useEffect, useMemo, useState } from "react";
import { Play, Download, ShieldCheck, Search, Terminal, Check } from "lucide-react";
import { api } from "../api.js";

function getExtension(filename) {
  const idx = String(filename || "").lastIndexOf(".");
  return idx >= 0 ? filename.slice(idx).toLowerCase() : "";
}

function pickRecommendedTool(filename, tools) {
  const ext = getExtension(filename);
  if (!ext || tools.length === 0) return tools[0]?.id || "yara";
  if (ext === ".evtx") return "chainsaw";
  if (ext === ".json" || ext === ".jsonl") return "zircolite";
  if (ext === ".pcap" || ext === ".pcapng" || ext === ".cap") return "tshark";
  if (ext === ".log") return "zircolite";
  const match = tools.find((t) => t.supportedExtensions.includes(ext));
  return match?.id || "plaso";
}

function severityClass(sev) {
  const s = String(sev || "").toUpperCase();
  if (s === "CRITICAL" || s === "HIGH") return "tag-breach";
  if (s === "MEDIUM") return "tag-warn";
  return "";
}

export function LogAnalysisView({
  user,
  overview,
  evidenceList,
  initialEvidenceId,
  onMutated,
}) {
  const [tools, setTools] = useState([]);
  const [selectedEvidenceId, setSelectedEvidenceId] = useState(initialEvidenceId || "");
  const [selectedToolId, setSelectedToolId] = useState("plaso");
  const [running, setRunning] = useState(false);
  const [sealing, setSealing] = useState(false);
  const [sealedBlockId, setSealedBlockId] = useState(null);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  const [searchQuery, setSearchQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState("ALL");

  const intactIds = useMemo(() => {
    const items = overview?.items || [];
    return new Set(items.filter((i) => i.overallValid).map((i) => i.evidenceId));
  }, [overview]);

  const intactExhibits = useMemo(
    () => evidenceList.filter((ev) => intactIds.has(ev.id)),
    [evidenceList, intactIds]
  );

  const quarantinedCount = Math.max(0, evidenceList.length - intactExhibits.length);
  const selectedExhibit =
    intactExhibits.find((e) => e.id === selectedEvidenceId) || intactExhibits[0] || null;
  const selectedExt = getExtension(selectedExhibit?.originalFilename);
  const canExecute = user.role !== "AUDITOR";

  useEffect(() => {
    api
      .listAnalysisTools()
      .then((res) => setTools(res.tools || []))
      .catch((err) => setError(err.message));
  }, []);

  useEffect(() => {
    if (initialEvidenceId && intactIds.has(initialEvidenceId)) {
      setSelectedEvidenceId(initialEvidenceId);
    } else if (!selectedEvidenceId && intactExhibits[0]) {
      setSelectedEvidenceId(intactExhibits[0].id);
    }
  }, [initialEvidenceId, intactIds, intactExhibits]);

  // Auto-select compatible forensic engine when exhibit changes
  useEffect(() => {
    if (selectedExhibit && tools.length > 0) {
      setSelectedToolId(pickRecommendedTool(selectedExhibit.originalFilename, tools));
    }
  }, [selectedExhibit?.id, tools.length]);

  async function handleRunAnalysis() {
    if (!selectedExhibit || !selectedToolId) return;
    setError("");
    setSealedBlockId(null);
    setRunning(true);
    try {
      const outcome = await api.runLogAnalysis(selectedExhibit.id, selectedToolId);
      setResult(outcome);
      setSearchQuery("");
      setSeverityFilter("ALL");
      onMutated();
    } catch (err) {
      setError(err.message);
    } finally {
      setRunning(false);
    }
  }

  function handleExportJson() {
    if (!result?.report) return;
    const blob = new Blob([JSON.stringify(result.report, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `ForensicAnalysis_${result.report.evidenceId}_${result.report.tool.id}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  }

  async function handleSealReport() {
    if (!result?.report) return;
    setError("");
    setSealing(true);
    try {
      const res = await api.sealAnalysisReport({
        evidenceId: result.report.evidenceId,
        toolName: `${result.report.tool.name} v${result.report.tool.version}`,
        outputSha256: result.report.outputSha256,
        findingsCount: result.report.findings.length,
        notes: `${result.report.summary.totalEvents} events parsed, ${result.report.summary.criticalHighAlerts} critical/high alerts, ${result.report.summary.uniqueIocs} unique IOCs`,
      });
      setSealedBlockId(res.custodyEntry.id);
      onMutated();
    } catch (err) {
      setError(err.message);
    } finally {
      setSealing(false);
    }
  }

  const findings = result?.report?.findings || [];
  const filteredFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return findings.filter((f) => {
      if (severityFilter !== "ALL" && String(f.severity).toUpperCase() !== severityFilter) {
        return false;
      }
      if (!q) return true;
      return (
        String(f.ruleName || "").toLowerCase().includes(q) ||
        String(f.source || "").toLowerCase().includes(q) ||
        String(f.details || "").toLowerCase().includes(q) ||
        String(f.id || "").toLowerCase().includes(q)
      );
    });
  }, [findings, searchQuery, severityFilter]);

  return (
    <div>
      {error && <div className="error-inline">{error}</div>}

      {/* Step 1: Intact Exhibit Selector */}
      <div className="panel" style={{ marginBottom: 20 }}>
        <div className="panel-header">
          <div>
            <h2>Forensic Log Analysis Lab (ISO/IEC 27037 Ephemeral Sandbox)</h2>
            <div style={{ fontSize: 12.5, color: "var(--ink-muted)", marginTop: 2 }}>
              Exhibits are verified against vault SHA-256, decrypted into an ephemeral read-only
              directory, scanned, wiped in <code className="mono">finally</code>, and logged as{" "}
              <code className="mono">ANALYSIS_EXECUTED</code>.
            </div>
          </div>
          {quarantinedCount > 0 && (
            <span className="tag tag-breach">
              {quarantinedCount} quarantined exhibit{quarantinedCount === 1 ? "" : "s"} excluded
            </span>
          )}
        </div>

        <div className="panel-body">
          {intactExhibits.length === 0 ? (
            <div className="error-inline" style={{ marginBottom: 0 }}>
              No intact sealed exhibits are available for forensic log analysis. Verify vault
              integrity or register a new exhibit first.
            </div>
          ) : (
            <>
              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "1.4fr 1fr auto",
                  gap: 14,
                  alignItems: "end",
                  marginBottom: 20,
                }}
              >
                <div className="field" style={{ marginBottom: 0 }}>
                  <label htmlFor="analysis-exhibit-select">
                    Select Intact Exhibit ({intactExhibits.length} verified available)
                  </label>
                  <select
                    id="analysis-exhibit-select"
                    value={selectedExhibit?.id || ""}
                    onChange={(e) => {
                      setSelectedEvidenceId(e.target.value);
                      setResult(null);
                      setSealedBlockId(null);
                    }}
                  >
                    {intactExhibits.map((ev) => (
                      <option key={ev.id} value={ev.id}>
                        {ev.id} — {ev.originalFilename} ({ev.caseNumber})
                      </option>
                    ))}
                  </select>
                </div>

                <div className="field" style={{ marginBottom: 0 }}>
                  <label>Detected format &amp; sealed digest</label>
                  <div
                    className="mono"
                    style={{
                      height: 36,
                      display: "flex",
                      alignItems: "center",
                      gap: 8,
                      padding: "0 10px",
                      border: "1px solid var(--border)",
                      borderRadius: "var(--radius)",
                      background: "var(--bg-canvas)",
                      overflow: "hidden",
                    }}
                  >
                    <span className="tag" style={{ flexShrink: 0 }}>
                      {selectedExt || "raw"}
                    </span>
                    <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {selectedExhibit?.sha256.slice(0, 22)}…
                    </span>
                  </div>
                </div>

                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={!canExecute || !selectedExhibit || running}
                  title={
                    !canExecute
                      ? "Auditors have read-only access and cannot execute forensic scans"
                      : "Verify vault hash and run selected forensic engine"
                  }
                  onClick={handleRunAnalysis}
                >
                  <Play size={14} />
                  {running ? "Running isolated scan..." : "Run analysis"}
                </button>
              </div>

              {/* Step 2: Tool Selector Grid */}
              <div
                className="mono"
                style={{
                  fontSize: 11,
                  fontWeight: 600,
                  textTransform: "uppercase",
                  letterSpacing: "0.06em",
                  color: "var(--ink-muted)",
                  marginBottom: 8,
                }}
              >
                Select Open-Source Forensic Engine
              </div>
              <div className="tool-grid">
                {tools.map((tool) => {
                  const isSelected = selectedToolId === tool.id;
                  const isCompatible =
                    selectedExt && tool.supportedExtensions.includes(selectedExt);
                  return (
                    <button
                      key={tool.id}
                      type="button"
                      className={`tool-card ${isSelected ? "selected" : ""}`}
                      aria-pressed={isSelected}
                      onClick={() => setSelectedToolId(tool.id)}
                    >
                      <div className="tool-card-top">
                        <strong>{tool.name}</strong>
                        <span className="mono" style={{ fontSize: 10.5, color: "var(--ink-muted)" }}>
                          v{tool.version}
                        </span>
                      </div>
                      <div className="tool-card-cat">{tool.category}</div>
                      <p className="tool-card-desc">{tool.description}</p>
                      <div className="tool-card-footer">
                        <div className="mono" style={{ fontSize: 10.5, color: "var(--ink-muted)" }}>
                          {tool.supportedExtensions.slice(0, 5).join(" ")}
                        </div>
                        <div style={{ display: "flex", gap: 4 }}>
                          {isCompatible && <span className="tag tag-ok">Match</span>}
                          <span className="tag">
                            {tool.nativeAvailable ? "Native CLI" : "Built-in"}
                          </span>
                        </div>
                      </div>
                    </button>
                  );
                })}
              </div>
            </>
          )}
        </div>
      </div>

      {/* Step 3: Structured Results View */}
      {result?.report && (
        <>
          <div className="status-strip ok">
            <div>
              <strong>
                <Terminal size={14} style={{ verticalAlign: "-2px", marginRight: 6 }} />
                {result.report.tool.name} completed on {result.report.evidenceId}
              </strong>
              <div className="mono" style={{ fontSize: 11, marginTop: 3 }}>
                Ledger Block #{result.custodyEntry?.id} (ANALYSIS_EXECUTED) · Ephemeral plaintext
                wiped: {result.tempDirCleaned ? "Confirmed" : "Pending"} · Engine:{" "}
                {result.report.tool.engineMode}
              </div>
            </div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <button type="button" className="btn btn-secondary btn-sm" onClick={handleExportJson}>
                <Download size={13} /> Export JSON
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={!canExecute || sealing || Boolean(sealedBlockId)}
                onClick={handleSealReport}
              >
                {sealedBlockId ? <Check size={13} /> : <ShieldCheck size={13} />}
                {sealedBlockId
                  ? `Sealed (Block #${sealedBlockId})`
                  : sealing
                  ? "Sealing..."
                  : "Seal Report to Custody Ledger"}
              </button>
            </div>
          </div>

          {/* 4-Cell Summary KPI Strip */}
          <div className="metric-strip metric-strip-4">
            <div className="metric-cell">
              <label>Total Events Parsed</label>
              <strong>{result.report.summary.totalEvents}</strong>
            </div>
            <div
              className={`metric-cell ${
                result.report.summary.criticalHighAlerts > 0 ? "breach" : "ok"
              }`}
            >
              <label>Critical / High Alerts</label>
              <strong>{result.report.summary.criticalHighAlerts}</strong>
            </div>
            <div className="metric-cell">
              <label>Unique IOCs</label>
              <strong>{result.report.summary.uniqueIocs}</strong>
            </div>
            <div className="metric-cell">
              <label>Execution Time</label>
              <strong>{result.report.summary.executionMs} ms</strong>
            </div>
          </div>

          {/* Report SHA-256 Digest & Extracted IOCs */}
          <div className="merkle-bar">
            <div style={{ flex: 1 }}>
              <div className="merkle-bar-label">Analysis Output SHA-256 Digest (Logged in Chain)</div>
              <div className="merkle-bar-hash">{result.report.outputSha256}</div>
            </div>
            {result.report.iocs?.length > 0 && (
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                {result.report.iocs.slice(0, 6).map((ioc) => (
                  <span key={ioc} className="tag">
                    {ioc}
                  </span>
                ))}
              </div>
            )}
          </div>

          {/* Filterable & Searchable Findings Table */}
          <div className="panel">
            <div className="panel-header">
              <h2>Structured Forensic Findings ({filteredFindings.length})</h2>
            </div>

            <div className="ledger-filter-bar">
              <div className="search-input-wrap">
                <Search size={14} className="search-icon" aria-hidden="true" />
                <input
                  type="search"
                  className="search-input-compact"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search rules, IOCs, sources, or details..."
                  aria-label="Search findings"
                />
              </div>

              <div className="filter-tabs" role="tablist" aria-label="Severity filter">
                {["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map((sev) => (
                  <button
                    key={sev}
                    type="button"
                    className={`btn btn-sm ${
                      severityFilter === sev ? "btn-primary" : "btn-secondary"
                    }`}
                    onClick={() => setSeverityFilter(sev)}
                  >
                    {sev === "ALL" ? "All" : sev}
                  </button>
                ))}
              </div>
            </div>

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Severity</th>
                    <th>Rule / Event Name</th>
                    <th>Source</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredFindings.length === 0 ? (
                    <tr>
                      <td
                        colSpan={5}
                        style={{ textAlign: "center", padding: 28, color: "var(--ink-muted)" }}
                      >
                        No findings match the current filter.
                      </td>
                    </tr>
                  ) : (
                    filteredFindings.map((f) => (
                      <tr
                        key={f.id}
                        className={
                          f.severity === "CRITICAL" || f.severity === "HIGH"
                            ? "row-tampered"
                            : ""
                        }
                      >
                        <td className="mono" style={{ whiteSpace: "nowrap", color: "var(--ink-muted)" }}>
                          {new Date(f.timestamp).toLocaleString()}
                        </td>
                        <td>
                          <span className={`tag ${severityClass(f.severity)}`}>
                            {f.severity}
                          </span>
                        </td>
                        <td style={{ fontWeight: 600 }}>{f.ruleName}</td>
                        <td className="mono">{f.source}</td>
                        <td style={{ fontSize: 12.5, wordBreak: "break-word" }}>{f.details}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
