import { useEffect, useMemo, useState } from "react";
import {
  Play,
  Download,
  ShieldCheck,
  Search,
  Terminal,
  Check,
  Copy,
  RefreshCw,
  MapPin,
  Image as ImageIcon,
} from "lucide-react";
import { api } from "../api.js";

const IMAGE_EXTS = [
  ".jpg",
  ".jpeg",
  ".png",
  ".webp",
  ".tif",
  ".tiff",
  ".bmp",
  ".heic",
  ".dng",
];

function getExtension(filename) {
  const idx = String(filename || "").lastIndexOf(".");
  return idx >= 0 ? filename.slice(idx).toLowerCase() : "";
}

function isImageFilename(filename) {
  return IMAGE_EXTS.includes(getExtension(filename));
}

function pickRecommendedLogTool(filename, tools) {
  const ext = getExtension(filename);
  if (!ext || tools.length === 0) return tools[0]?.id || "yara";
  if (ext === ".evtx") return "chainsaw";
  if (ext === ".json" || ext === ".jsonl" || ext === ".log") return "zircolite";
  if (ext === ".pcap" || ext === ".pcapng" || ext === ".cap") return "tshark";
  const match = tools.find((t) => t.supportedExtensions.includes(ext));
  return match?.id || "plaso";
}

function severityClass(sev) {
  const s = String(sev || "").toUpperCase();
  if (s === "CRITICAL" || s === "HIGH") return "tag-breach";
  if (s === "MEDIUM") return "tag-warn";
  return "";
}

function downloadJsonFile(obj, filename) {
  const blob = new Blob([JSON.stringify(obj, null, 2)], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function downloadDataUrl(dataUrl, filename) {
  const a = document.createElement("a");
  a.href = dataUrl;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
}

export function LogAnalysisView({
  user,
  overview,
  evidenceList,
  initialEvidenceId,
  onMutated,
}) {
  const [logTools, setLogTools] = useState([]);
  const [imgTools, setImgTools] = useState([]);
  const [selectedEvidenceId, setSelectedEvidenceId] = useState(initialEvidenceId || "");
  const [labMode, setLabMode] = useState("logs"); // "logs" | "image"
  const [selectedLogToolId, setSelectedLogToolId] = useState("plaso");
  const [selectedImgToolId, setSelectedImgToolId] = useState("ela");

  // ELA live controls
  const [elaQuality, setElaQuality] = useState(95);
  const [elaScale, setElaScale] = useState(15);
  const [elaColorMode, setElaColorMode] = useState("rgb"); // "rgb" | "false-color" | "grayscale"
  const [elaCompareMode, setElaCompareMode] = useState("slider"); // "slider" | "side-by-side"
  const [sliderPos, setSliderPos] = useState(50);

  // Execution & results state
  const [running, setRunning] = useState(false);
  const [sealing, setSealing] = useState(false);
  const [sealedBlockId, setSealedBlockId] = useState(null);
  const [error, setError] = useState("");
  const [logResult, setLogResult] = useState(null);
  const [imgResult, setImgResult] = useState(null); // { type: "exiftool" | "ela" | "trailer", data }

  // Table search & filter states
  const [searchQuery, setSearchQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [exifSearch, setExifSearch] = useState("");
  const [copiedGps, setCopiedGps] = useState(false);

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
  const selectedIsImage = isImageFilename(selectedExhibit?.originalFilename);
  const canExecute = user.role !== "AUDITOR";

  useEffect(() => {
    Promise.all([api.listAnalysisTools(), api.listImageForensicsTools()])
      .then(([lRes, iRes]) => {
        setLogTools(lRes.tools || []);
        setImgTools(iRes.tools || []);
      })
      .catch((err) => setError(err.message));
  }, []);

  useEffect(() => {
    if (initialEvidenceId && intactIds.has(initialEvidenceId)) {
      setSelectedEvidenceId(initialEvidenceId);
    } else if (!selectedEvidenceId && intactExhibits[0]) {
      setSelectedEvidenceId(intactExhibits[0].id);
    }
  }, [initialEvidenceId, intactIds, intactExhibits]);

  // Auto-select Image Forensics vs Log Analysis mode & compatible engine when exhibit changes
  useEffect(() => {
    if (!selectedExhibit) return;
    if (isImageFilename(selectedExhibit.originalFilename)) {
      setLabMode("image");
      setSelectedImgToolId("ela");
    } else {
      setLabMode("logs");
      if (logTools.length > 0) {
        setSelectedLogToolId(pickRecommendedLogTool(selectedExhibit.originalFilename, logTools));
      }
    }
  }, [selectedExhibit?.id, logTools.length]);

  async function handleRunActiveTool(overrideElaParams = null) {
    if (!selectedExhibit) return;
    setError("");
    setSealedBlockId(null);
    setRunning(true);
    try {
      if (labMode === "logs") {
        const outcome = await api.runLogAnalysis(selectedExhibit.id, selectedLogToolId);
        setLogResult(outcome);
        setImgResult(null);
        setSearchQuery("");
        setSeverityFilter("ALL");
        onMutated();
      } else {
        setLogResult(null);
        if (selectedImgToolId === "exiftool") {
          const data = await api.runExifTool(selectedExhibit.id);
          setImgResult({ type: "exiftool", data });
          setExifSearch("");
        } else if (selectedImgToolId === "ela") {
          const params = overrideElaParams || {
            quality: elaQuality,
            scale: elaScale,
            colorMode: elaColorMode,
          };
          const data = await api.runEla({
            evidenceId: selectedExhibit.id,
            ...params,
          });
          setImgResult({ type: "ela", data });
        } else {
          const data = await api.runTrailerCheck(selectedExhibit.id);
          setImgResult({ type: "trailer", data });
        }
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setRunning(false);
    }
  }

  async function handleSealLogReport() {
    if (!logResult?.report) return;
    setError("");
    setSealing(true);
    try {
      const res = await api.sealAnalysisReport({
        evidenceId: logResult.report.evidenceId,
        toolName: `${logResult.report.tool.name} v${logResult.report.tool.version}`,
        outputSha256: logResult.report.outputSha256,
        findingsCount: logResult.report.findings.length,
        notes: `${logResult.report.summary.totalEvents} events parsed, ${logResult.report.summary.criticalHighAlerts} critical/high alerts, ${logResult.report.summary.uniqueIocs} unique IOCs`,
      });
      setSealedBlockId(res.custodyEntry.id);
      onMutated();
    } catch (err) {
      setError(err.message);
    } finally {
      setSealing(false);
    }
  }

  async function handleSealImageReport() {
    if (!imgResult?.data?.report) return;
    const r = imgResult.data.report;
    setError("");
    setSealing(true);
    try {
      let summaryNotes = "";
      if (imgResult.type === "exiftool") {
        summaryNotes = `${r.summary.totalTags} tags extracted; ${r.summary.anomalyCount} metadata anomaly flag(s)`;
      } else if (imgResult.type === "ela") {
        summaryNotes = `ELA q=${r.tool.parameters.quality}, scale=${r.tool.parameters.scale}x, meanErr=${r.metrics.mean_error_level}, highVar=${r.metrics.high_variance_pixel_percent}%`;
      } else {
        summaryNotes = `Format ${r.inspection.detectedFormat}, trailingBytes=${r.inspection.trailingBytesCount}, verdict=${r.verdict}`;
      }

      const res = await api.sealImageForensics({
        evidenceId: r.evidenceId,
        toolId: r.tool.id,
        toolName: r.tool.name,
        toolVersion: r.tool.version,
        parameters: r.tool.parameters || {},
        outputSha256: r.outputSha256,
        summaryNotes,
      });
      setSealedBlockId(res.custodyEntry.id);
      onMutated();
    } catch (err) {
      setError(err.message);
    } finally {
      setSealing(false);
    }
  }

  function handleCopyGps(coords) {
    navigator.clipboard?.writeText(coords);
    setCopiedGps(true);
    setTimeout(() => setCopiedGps(false), 1500);
  }

  const findings = logResult?.report?.findings || [];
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
        String(f.details || "").toLowerCase().includes(q)
      );
    });
  }, [findings, searchQuery, severityFilter]);

  return (
    <div>
      {error && <div className="error-inline">{error}</div>}

      {/* Top Exhibit & Engine Selector Panel */}
      <div className="panel" style={{ marginBottom: 20 }}>
        <div className="panel-header">
          <div>
            <h2>Forensic Lab — Log Analysis &amp; Image Forensics</h2>
            <div style={{ fontSize: 12.5, color: "var(--ink-muted)", marginTop: 2 }}>
              ISO/IEC 27037 read-only sandbox: exhibits are SHA-256 verified, decrypted to an
              ephemeral directory, inspected without modifying masters, and wiped in{" "}
              <code className="mono">finally</code>.
            </div>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            {quarantinedCount > 0 && (
              <span className="tag tag-breach">
                {quarantinedCount} quarantined exhibit{quarantinedCount === 1 ? "" : "s"} blocked
              </span>
            )}
            <div className="filter-tabs" role="tablist" aria-label="Forensic Lab discipline">
              <button
                type="button"
                className={`btn btn-sm ${labMode === "image" ? "btn-primary" : "btn-secondary"}`}
                onClick={() => {
                  setLabMode("image");
                  setLogResult(null);
                  setSealedBlockId(null);
                }}
              >
                <ImageIcon size={13} /> Image Forensics (3)
              </button>
              <button
                type="button"
                className={`btn btn-sm ${labMode === "logs" ? "btn-primary" : "btn-secondary"}`}
                onClick={() => {
                  setLabMode("logs");
                  setImgResult(null);
                  setSealedBlockId(null);
                }}
              >
                <Terminal size={13} /> Log Analysis (5)
              </button>
            </div>
          </div>
        </div>

        <div className="panel-body">
          {intactExhibits.length === 0 ? (
            <div className="error-inline" style={{ marginBottom: 0 }}>
              No intact sealed exhibits are available. Register an exhibit or resolve quarantined
              vault failures first.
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
                  <label htmlFor="lab-exhibit-select">
                    Select Intact Exhibit ({intactExhibits.length} verified available)
                  </label>
                  <select
                    id="lab-exhibit-select"
                    value={selectedExhibit?.id || ""}
                    onChange={(e) => {
                      setSelectedEvidenceId(e.target.value);
                      setLogResult(null);
                      setImgResult(null);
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
                  <label>Detected format &amp; sealed SHA-256</label>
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
                    <span className={`tag ${selectedIsImage ? "tag-ok" : ""}`} style={{ flexShrink: 0 }}>
                      {selectedExt || "raw"}
                    </span>
                    <span
                      style={{
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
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
                      ? "Read-only Auditors cannot execute forensic lab engines"
                      : "Verify vault SHA-256 and run selected forensic tool"
                  }
                  onClick={() => handleRunActiveTool()}
                >
                  <Play size={14} />
                  {running ? "Running..." : "Run tool"}
                </button>
              </div>

              {/* Tool Selector Grid */}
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
                {labMode === "image"
                  ? "Select Image Forensics Engine"
                  : "Select Open-Source Log Analysis Engine"}
              </div>

              <div className="tool-grid">
                {(labMode === "image" ? imgTools : logTools).map((tool) => {
                  const isSelected =
                    labMode === "image"
                      ? selectedImgToolId === tool.id
                      : selectedLogToolId === tool.id;
                  const isCompatible =
                    selectedExt && tool.supportedExtensions.includes(selectedExt);
                  return (
                    <button
                      key={tool.id}
                      type="button"
                      className={`tool-card ${isSelected ? "selected" : ""}`}
                      aria-pressed={isSelected}
                      onClick={() =>
                        labMode === "image"
                          ? setSelectedImgToolId(tool.id)
                          : setSelectedLogToolId(tool.id)
                      }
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
                          {isCompatible && <span className="tag tag-ok">Compatible</span>}
                          <span className="tag">
                            {tool.nativeAvailable ? "Ready" : "Fallback"}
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

      {/* ====================================================================
          IMAGE FORENSICS RESULTS: 1) Error Level Analysis (ELA) Interactive Viewer
          ==================================================================== */}
      {imgResult?.type === "ela" && imgResult.data?.report && (
        <div>
          {imgResult.data.report.losslessNotice && (
            <div className="status-strip warn">{imgResult.data.report.losslessNotice}</div>
          )}

          <div className="status-strip ok">
            <div>
              <strong>
                ELA completed on {imgResult.data.report.evidenceId} (
                {imgResult.data.report.metrics.width}×{imgResult.data.report.metrics.height}px)
              </strong>
              <div className="mono" style={{ fontSize: 11, marginTop: 3 }}>
                Quality {imgResult.data.report.tool.parameters.quality} · Scale{" "}
                {imgResult.data.report.tool.parameters.scale}x · Output SHA-256:{" "}
                {imgResult.data.report.outputSha256.slice(0, 20)}… · Temp wiped:{" "}
                {imgResult.data.tempDirCleaned ? "Confirmed" : "Pending"}
              </div>
            </div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() =>
                  downloadJsonFile(
                    {
                      ...imgResult.data.report,
                      originalPreviewDataUrl: undefined,
                      elaHeatmapDataUrl: undefined,
                    },
                    `ELA_Report_${imgResult.data.report.evidenceId}.json`
                  )
                }
              >
                <Download size={13} /> Export JSON Report
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() =>
                  downloadDataUrl(
                    imgResult.data.report.elaHeatmapDataUrl,
                    `ELA_Heatmap_${imgResult.data.report.evidenceId}_q${imgResult.data.report.tool.parameters.quality}_s${imgResult.data.report.tool.parameters.scale}x.png`
                  )
                }
              >
                <Download size={13} /> Download ELA Heatmap PNG
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={!canExecute || sealing || Boolean(sealedBlockId)}
                onClick={handleSealImageReport}
              >
                {sealedBlockId ? <Check size={13} /> : <ShieldCheck size={13} />}
                {sealedBlockId
                  ? `Sealed (Block #${sealedBlockId})`
                  : sealing
                  ? "Sealing..."
                  : "Seal Analysis to Custody Ledger"}
              </button>
            </div>
          </div>

          <div className="metric-strip metric-strip-4">
            <div className="metric-cell">
              <label>Mean Error Level</label>
              <strong>{imgResult.data.report.metrics.mean_error_level}</strong>
            </div>
            <div className="metric-cell">
              <label>Max Error Level</label>
              <strong>{imgResult.data.report.metrics.max_error_level}</strong>
            </div>
            <div className="metric-cell">
              <label>Std Deviation</label>
              <strong>{imgResult.data.report.metrics.std_deviation}</strong>
            </div>
            <div
              className={`metric-cell ${
                imgResult.data.report.metrics.high_variance_pixel_percent > 5 ? "breach" : ""
              }`}
            >
              <label>High-Variance Pixels</label>
              <strong>{imgResult.data.report.metrics.high_variance_pixel_percent}%</strong>
            </div>
          </div>

          <div className="panel">
            <div className="panel-header">
              <h2>Interactive ELA Comparison Viewer</h2>
              <div className="filter-tabs">
                <button
                  type="button"
                  className={`btn btn-sm ${
                    elaCompareMode === "slider" ? "btn-primary" : "btn-secondary"
                  }`}
                  onClick={() => setElaCompareMode("slider")}
                >
                  Drag Slider
                </button>
                <button
                  type="button"
                  className={`btn btn-sm ${
                    elaCompareMode === "side-by-side" ? "btn-primary" : "btn-secondary"
                  }`}
                  onClick={() => setElaCompareMode("side-by-side")}
                >
                  Side-by-Side
                </button>
              </div>
            </div>

            {/* Live ELA Parameter Controls */}
            <div className="ela-controls-bar">
              <label className="ela-slider-control">
                <span className="mono">JPEG Quality: <strong>{elaQuality}</strong></span>
                <input
                  type="range"
                  min={75}
                  max={98}
                  value={elaQuality}
                  onChange={(e) => setElaQuality(Number(e.target.value))}
                />
              </label>

              <label className="ela-slider-control">
                <span className="mono">Amplification Scale: <strong>{elaScale}x</strong></span>
                <input
                  type="range"
                  min={5}
                  max={30}
                  value={elaScale}
                  onChange={(e) => setElaScale(Number(e.target.value))}
                />
              </label>

              <select
                className="control-select"
                aria-label="ELA heatmap color mode"
                value={elaColorMode}
                onChange={(e) => setElaColorMode(e.target.value)}
              >
                <option value="rgb">RGB Difference</option>
                <option value="false-color">False-Color Heatmap</option>
                <option value="grayscale">Grayscale Luminance</option>
              </select>

              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={running}
                onClick={() =>
                  handleRunActiveTool({
                    quality: elaQuality,
                    scale: elaScale,
                    colorMode: elaColorMode,
                  })
                }
              >
                <RefreshCw size={13} /> {running ? "Recomputing..." : "Re-run ELA"}
              </button>
            </div>

            <div className="panel-body">
              {elaCompareMode === "slider" ? (
                <div className="ela-stage-wrap">
                  <div className="ela-compare-stage">
                    <img
                      src={imgResult.data.report.elaHeatmapDataUrl}
                      alt="Generated ELA Heatmap"
                      className="ela-img-base"
                    />
                    <div
                      className="ela-img-overlay"
                      style={{ clipPath: `inset(0 ${100 - sliderPos}% 0 0)` }}
                    >
                      <img
                        src={imgResult.data.report.originalPreviewDataUrl}
                        alt="Original Sealed Exhibit"
                      />
                    </div>
                    <div className="ela-divider-line" style={{ left: `${sliderPos}%` }} />
                    <span className="ela-corner-label left">Original (Read-Only)</span>
                    <span className="ela-corner-label right">
                      ELA Heatmap ({imgResult.data.report.tool.parameters.scale}x)
                    </span>
                    <input
                      type="range"
                      min={0}
                      max={100}
                      value={sliderPos}
                      aria-label="Compare Original vs ELA Heatmap"
                      className="ela-range-overlay"
                      onChange={(e) => setSliderPos(Number(e.target.value))}
                    />
                  </div>
                </div>
              ) : (
                <div className="ela-side-by-side">
                  <figure className="ela-figure">
                    <figcaption className="mono">Original Sealed Exhibit (Read-Only)</figcaption>
                    <img
                      src={imgResult.data.report.originalPreviewDataUrl}
                      alt="Original Sealed Exhibit"
                    />
                  </figure>
                  <figure className="ela-figure">
                    <figcaption className="mono">
                      ELA Heatmap (Quality {imgResult.data.report.tool.parameters.quality}, Scale{" "}
                      {imgResult.data.report.tool.parameters.scale}x)
                    </figcaption>
                    <img
                      src={imgResult.data.report.elaHeatmapDataUrl}
                      alt="Generated ELA Heatmap"
                    />
                  </figure>
                </div>
              )}

              <div className="legal-disclaimer" style={{ marginTop: 14 }}>
                Forensic Note: Bright/uniformly contrasting regions in ELA may indicate localized
                editing or re-saving, but must be corroborated with metadata and chain-of-custody
                evidence.
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ====================================================================
          IMAGE FORENSICS RESULTS: 2) ExifTool Deep Metadata Extractor
          ==================================================================== */}
      {imgResult?.type === "exiftool" && imgResult.data?.report && (
        <div>
          {/* Top Anomaly Alerts Strip */}
          {imgResult.data.report.anomalies.length > 0 ? (
            <div className="panel" style={{ marginBottom: 18, borderColor: "var(--status-breach-border)" }}>
              <div className="panel-header" style={{ background: "var(--status-breach-bg)" }}>
                <h2 style={{ color: "var(--status-breach)" }}>
                  Metadata Anomaly Alerts ({imgResult.data.report.anomalies.length})
                </h2>
              </div>
              <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                {imgResult.data.report.anomalies.map((a) => (
                  <div
                    key={a.code}
                    className={`status-strip ${a.severity === "HIGH" ? "breach" : "warn"}`}
                    style={{ marginBottom: 0 }}
                  >
                    <div>
                      <strong>{a.title}</strong>
                      <div style={{ fontSize: 12, marginTop: 2 }}>{a.detail}</div>
                    </div>
                    <span className={`tag ${severityClass(a.severity)}`}>{a.code}</span>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="status-strip ok">
              <span>
                No metadata tampering anomalies flagged across {imgResult.data.report.summary.totalTags}{" "}
                extracted tags.
              </span>
            </div>
          )}

          {/* Export / Seal Action Bar + GPS Card */}
          <div className="merkle-bar">
            <div style={{ flex: 1 }}>
              <div className="merkle-bar-label">
                ExifTool Output SHA-256 ({imgResult.data.report.tool.engineMode}) ·{" "}
                {imgResult.data.report.summary.totalTags} tags ·{" "}
                {imgResult.data.report.summary.dimensions}
              </div>
              <div className="merkle-bar-hash">{imgResult.data.report.outputSha256}</div>
            </div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() =>
                  downloadJsonFile(
                    imgResult.data.report,
                    `ExifTool_${imgResult.data.report.evidenceId}.json`
                  )
                }
              >
                <Download size={13} /> Export JSON Report
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={!canExecute || sealing || Boolean(sealedBlockId)}
                onClick={handleSealImageReport}
              >
                {sealedBlockId ? <Check size={13} /> : <ShieldCheck size={13} />}
                {sealedBlockId
                  ? `Sealed (Block #${sealedBlockId})`
                  : sealing
                  ? "Sealing..."
                  : "Seal Analysis to Custody Ledger"}
              </button>
            </div>
          </div>

          {imgResult.data.report.gps && (
            <div className="merkle-bar" style={{ background: "var(--bg-canvas)" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <MapPin size={16} />
                <div>
                  <div className="merkle-bar-label">Embedded GPS Coordinates (Offline — No External Map Ping)</div>
                  <div className="merkle-bar-hash">{imgResult.data.report.gps.decimalString}</div>
                </div>
              </div>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => handleCopyGps(imgResult.data.report.gps.decimalString)}
              >
                {copiedGps ? <Check size={13} /> : <Copy size={13} />}
                {copiedGps ? "Copied" : "Copy coordinates"}
              </button>
            </div>
          )}

          {/* Searchable Grouped Metadata Table */}
          <div className="panel">
            <div className="panel-header">
              <h2>Structured Metadata Breakdown</h2>
              <div className="search-input-wrap" style={{ maxWidth: 320 }}>
                <Search size={14} className="search-icon" aria-hidden="true" />
                <input
                  type="search"
                  className="search-input-compact"
                  value={exifSearch}
                  onChange={(e) => setExifSearch(e.target.value)}
                  placeholder="Search EXIF, XMP, ICC, software tags..."
                  aria-label="Search metadata tags"
                />
              </div>
            </div>

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th style={{ width: 210 }}>Category</th>
                    <th style={{ width: 240 }}>Tag Name</th>
                    <th>Extracted Value</th>
                  </tr>
                </thead>
                <tbody>
                  {Object.entries(imgResult.data.report.groups).flatMap(([groupName, rows]) => {
                    const q = exifSearch.trim().toLowerCase();
                    const visible = rows.filter(
                      (r) =>
                        !q ||
                        r.key.toLowerCase().includes(q) ||
                        String(r.value).toLowerCase().includes(q) ||
                        groupName.toLowerCase().includes(q)
                    );
                    return visible.map((r) => (
                      <tr key={`${groupName}-${r.key}`}>
                        <td>
                          <span className="tag">{groupName}</span>
                        </td>
                        <td className="mono" style={{ fontWeight: 600 }}>
                          {r.key}
                        </td>
                        <td className="mono" style={{ wordBreak: "break-word" }}>
                          {r.value}
                        </td>
                      </tr>
                    ));
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* ====================================================================
          IMAGE FORENSICS RESULTS: 3) Binary & Appended-Data Trailer Inspector
          ==================================================================== */}
      {imgResult?.type === "trailer" && imgResult.data?.report && (
        <div>
          <div
            className={`status-strip ${
              imgResult.data.report.verdict === "CLEAN_STRUCTURE" ? "ok" : "breach"
            }`}
          >
            <div>
              <strong>
                {imgResult.data.report.verdict === "CLEAN_STRUCTURE"
                  ? "Clean binary container — header matches extension and zero trailing bytes found"
                  : `Binary / trailer anomaly detected on ${imgResult.data.report.evidenceId}`}
              </strong>
              <div className="mono" style={{ fontSize: 11, marginTop: 3 }}>
                Output SHA-256: {imgResult.data.report.outputSha256.slice(0, 24)}… · Temp wiped:{" "}
                {imgResult.data.tempDirCleaned ? "Confirmed" : "Pending"}
              </div>
            </div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() =>
                  downloadJsonFile(
                    imgResult.data.report,
                    `TrailerInspection_${imgResult.data.report.evidenceId}.json`
                  )
                }
              >
                <Download size={13} /> Export JSON Report
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={!canExecute || sealing || Boolean(sealedBlockId)}
                onClick={handleSealImageReport}
              >
                {sealedBlockId ? <Check size={13} /> : <ShieldCheck size={13} />}
                {sealedBlockId
                  ? `Sealed (Block #${sealedBlockId})`
                  : sealing
                  ? "Sealing..."
                  : "Seal Analysis to Custody Ledger"}
              </button>
            </div>
          </div>

          <div className="metric-strip metric-strip-4">
            <div className="metric-cell">
              <label>Detected Format</label>
              <strong>{imgResult.data.report.inspection.detectedFormat}</strong>
            </div>
            <div
              className={`metric-cell ${
                imgResult.data.report.inspection.extensionMatchesMagic ? "ok" : "breach"
              }`}
            >
              <label>Header vs Extension</label>
              <strong>
                {imgResult.data.report.inspection.extensionMatchesMagic ? "MATCH" : "MISMATCH"}
              </strong>
            </div>
            <div className="metric-cell">
              <label>End Marker Offset</label>
              <strong>
                0x{imgResult.data.report.inspection.imageEndOffset.toString(16).toUpperCase()}
              </strong>
            </div>
            <div
              className={`metric-cell ${
                imgResult.data.report.inspection.trailingBytesCount > 0 ? "breach" : "ok"
              }`}
            >
              <label>Trailing Bytes</label>
              <strong>{imgResult.data.report.inspection.trailingBytesCount} B</strong>
            </div>
          </div>

          <div className="panel">
            <div className="panel-header">
              <h2>Binary Header &amp; Trailer Inspection Details</h2>
              <span className="mono" style={{ color: "var(--ink-muted)" }}>
                Magic: {imgResult.data.report.inspection.magicBytesHex} · Marker:{" "}
                {imgResult.data.report.inspection.trailerMarker}
              </span>
            </div>
            <div className="panel-body">
              {imgResult.data.report.findings.length > 0 && (
                <div style={{ display: "flex", flexDirection: "column", gap: 8, marginBottom: 16 }}>
                  {imgResult.data.report.findings.map((f, i) => (
                    <div key={i} className="status-strip breach" style={{ marginBottom: 0 }}>
                      <span>{f.message}</span>
                      <span className="tag tag-breach">{f.code}</span>
                    </div>
                  ))}
                </div>
              )}

              {imgResult.data.report.inspection.detectedEmbeddedSignatures.length > 0 && (
                <div style={{ marginBottom: 14 }}>
                  <div className="merkle-bar-label" style={{ marginBottom: 6 }}>
                    Detected Signatures Inside Appended Trailing Bytes
                  </div>
                  <div className="citation-chip-row">
                    {imgResult.data.report.inspection.detectedEmbeddedSignatures.map((sig) => (
                      <span key={sig} className="tag tag-breach">
                        {sig}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {imgResult.data.report.inspection.trailingBytesCount > 0 ? (
                <div className="console-log">
                  <div style={{ color: "#8c919a", marginBottom: 6 }}>
                    HEX PREVIEW (first {Math.min(256, imgResult.data.report.inspection.trailingBytesCount)} trailing bytes):
                  </div>
                  <div style={{ wordBreak: "break-all", marginBottom: 10 }}>
                    {imgResult.data.report.inspection.hexPreview}
                  </div>
                  <div style={{ color: "#8c919a", marginBottom: 4 }}>ASCII PREVIEW:</div>
                  <div style={{ wordBreak: "break-all", color: "#fec84b" }}>
                    {imgResult.data.report.inspection.asciiPreview}
                  </div>
                </div>
              ) : (
                <div style={{ fontSize: 13, color: "var(--ink-muted)" }}>
                  No hidden data detected after {imgResult.data.report.inspection.trailerMarker}.
                  Total file size ({imgResult.data.report.inspection.fileSizeBytes} bytes) matches
                  the primary image container boundary.
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ====================================================================
          LOG ANALYSIS RESULTS (Chainsaw / Zircolite / Plaso / TShark / YARA)
          ==================================================================== */}
      {logResult?.report && (
        <>
          <div className="status-strip ok">
            <div>
              <strong>
                <Terminal size={14} style={{ verticalAlign: "-2px", marginRight: 6 }} />
                {logResult.report.tool.name} completed on {logResult.report.evidenceId}
              </strong>
              <div className="mono" style={{ fontSize: 11, marginTop: 3 }}>
                Ledger Block #{logResult.custodyEntry?.id} (ANALYSIS_EXECUTED) · Ephemeral plaintext
                wiped: {logResult.tempDirCleaned ? "Confirmed" : "Pending"} · Engine:{" "}
                {logResult.report.tool.engineMode}
              </div>
            </div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() =>
                  downloadJsonFile(
                    logResult.report,
                    `ForensicAnalysis_${logResult.report.evidenceId}_${logResult.report.tool.id}.json`
                  )
                }
              >
                <Download size={13} /> Export JSON
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={!canExecute || sealing || Boolean(sealedBlockId)}
                onClick={handleSealLogReport}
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

          <div className="metric-strip metric-strip-4">
            <div className="metric-cell">
              <label>Total Events Parsed</label>
              <strong>{logResult.report.summary.totalEvents}</strong>
            </div>
            <div
              className={`metric-cell ${
                logResult.report.summary.criticalHighAlerts > 0 ? "breach" : "ok"
              }`}
            >
              <label>Critical / High Alerts</label>
              <strong>{logResult.report.summary.criticalHighAlerts}</strong>
            </div>
            <div className="metric-cell">
              <label>Unique IOCs</label>
              <strong>{logResult.report.summary.uniqueIocs}</strong>
            </div>
            <div className="metric-cell">
              <label>Execution Time</label>
              <strong>{logResult.report.summary.executionMs} ms</strong>
            </div>
          </div>

          <div className="merkle-bar">
            <div style={{ flex: 1 }}>
              <div className="merkle-bar-label">Analysis Output SHA-256 Digest (Logged in Chain)</div>
              <div className="merkle-bar-hash">{logResult.report.outputSha256}</div>
            </div>
            {logResult.report.iocs?.length > 0 && (
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                {logResult.report.iocs.slice(0, 6).map((ioc) => (
                  <span key={ioc} className="tag">
                    {ioc}
                  </span>
                ))}
              </div>
            )}
          </div>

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
                        <td
                          className="mono"
                          style={{ whiteSpace: "nowrap", color: "var(--ink-muted)" }}
                        >
                          {new Date(f.timestamp).toLocaleString()}
                        </td>
                        <td>
                          <span className={`tag ${severityClass(f.severity)}`}>{f.severity}</span>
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
