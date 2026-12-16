import { useEffect, useRef, useState } from "react";
import {
  Plus,
  Scale,
  ChevronDown,
  ChevronUp,
  RefreshCw,
  Check,
  X,
} from "lucide-react";
import { api } from "../api.js";

export function CasesView({
  t,
  lang = "en",
  user,
  sectorTerms,
  cases,
  onCreateCase,
  onChangeStatus,
  onOpenEvidenceForCase,
  onOpenIntakeForCase,
}) {
  const isEnterprise = Boolean(sectorTerms?.isEnterprise || user?.sectorMode === "ENTERPRISE_PRIVATE");
  const [filter, setFilter] = useState("");
  const [showCreate, setShowCreate] = useState(false);
  const [title, setTitle] = useState("");
  const [caseScope, setCaseScope] = useState(
    isEnterprise ? "FINANCIAL_MOMO_FRAUD" : "CRIMINAL_JUDICIAL"
  );
  const [description, setDescription] = useState("");
  const [citedArticles, setCitedArticles] = useState([]);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  // Cameroon Law Recognitive Agent state
  const [agentLang, setAgentLang] = useState(lang);
  const [variation, setVariation] = useState(0);
  const [suggesting, setSuggesting] = useState(false);
  const [suggestion, setSuggestion] = useState(null);
  const [assistantCollapsed, setAssistantCollapsed] = useState(false);
  const [breakdownOpen, setBreakdownOpen] = useState(false);
  const [insertedFlash, setInsertedFlash] = useState(false);
  const debounceRef = useRef(null);

  const canManage = user.role === "ADMIN" || user.role === "INVESTIGATOR";
  const visibleCases = cases.filter((c) => !filter || c.status === filter);

  useEffect(() => {
    setAgentLang(lang);
  }, [lang]);

  async function fetchSuggestion(targetTitle, targetLang, nextVariation = 0) {
    if (targetTitle.trim().length < 4) return;
    setSuggesting(true);
    try {
      const res = await api.suggestLegalDescription({
        caseTitle: targetTitle.trim(),
        language: targetLang,
        variation: nextVariation,
      });
      setSuggestion(res);
      setAssistantCollapsed(false);
    } catch {
      // keep manual flow smooth if suggestion call fails
    } finally {
      setSuggesting(false);
    }
  }

  // Debounced auto-recognition (600ms, minimum 4 chars) when modal is open
  useEffect(() => {
    if (!showCreate) return;
    clearTimeout(debounceRef.current);
    if (title.trim().length < 4) {
      setSuggestion(null);
      return;
    }
    debounceRef.current = setTimeout(() => {
      setVariation(0);
      fetchSuggestion(title, agentLang, 0);
    }, 600);
    return () => clearTimeout(debounceRef.current);
  }, [title, agentLang, showCreate]);

  function handleRegenerate() {
    const nextVar = variation + 1;
    setVariation(nextVar);
    fetchSuggestion(title, agentLang, nextVar);
  }

  function handleInsertSuggestion() {
    if (!suggestion) return;
    setDescription(suggestion.suggested_description);
    setCitedArticles(
      suggestion.matched_laws.map((law) => ({
        id: law.id,
        law_name: law.law_name,
        short_citation: law.short_citation,
        article_number: law.article_number,
        offense_title: law.offense_title,
      }))
    );
    setInsertedFlash(true);
    setTimeout(() => setInsertedFlash(false), 1800);
  }

  function removeCitation(id) {
    setCitedArticles((prev) => prev.filter((c) => c.id !== id));
  }

  function closeModal() {
    setShowCreate(false);
    setError("");
    setSuggestion(null);
    setBreakdownOpen(false);
  }

  async function submitCreate(e) {
    e.preventDefault();
    setError("");
    setSaving(true);
    try {
      await onCreateCase({
        title,
        description,
        citedArticles,
        caseScope: isEnterprise ? caseScope : "CRIMINAL_JUDICIAL",
      });
      setTitle("");
      setDescription("");
      setCitedArticles([]);
      setSuggestion(null);
      setBreakdownOpen(false);
      setShowCreate(false);
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  }

  const confidencePct = suggestion ? Math.round(suggestion.confidence_score * 100) : 0;

  return (
    <div>
      <div className="panel">
        <div className="panel-header">
          <div className="filter-tabs" role="tablist" aria-label="Case status filter">
            {["", "OPEN", "CLOSED", "ARCHIVED"].map((st) => (
              <button
                key={st || "ALL"}
                className={`btn btn-sm ${filter === st ? "btn-primary" : "btn-secondary"}`}
                onClick={() => setFilter(st)}
              >
                {st || t.filterAll}
              </button>
            ))}
          </div>
          {canManage && (
            <button className="btn btn-primary btn-sm" onClick={() => setShowCreate(true)}>
              <Plus size={13} /> {t.newCaseBtn}
            </button>
          )}
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Case Number</th>
                <th>Title &amp; Statutory Qualification</th>
                <th>{sectorTerms?.leadActorCol || "Lead Officer"}</th>
                <th>Status</th>
                <th>Opened</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {visibleCases.length === 0 ? (
                <tr>
                  <td
                    colSpan={6}
                    style={{ textAlign: "center", padding: 32, color: "var(--ink-muted)" }}
                  >
                    {t.noCasesYet}
                  </td>
                </tr>
              ) : (
                visibleCases.map((c) => (
                  <tr key={c.id}>
                    <td className="mono" style={{ fontWeight: 600 }}>
                      {c.caseNumber}
                    </td>
                    <td>
                      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                        <span style={{ fontWeight: 600 }}>{c.title}</span>
                        {c.caseScope && c.caseScope !== "CRIMINAL_JUDICIAL" && (
                          <span className="tag">{c.caseScope}</span>
                        )}
                        {c.escalatedToOrgId && (
                          <span className="tag tag-warn">
                            ESCALATED TO LAW ENFORCEMENT
                          </span>
                        )}
                      </div>
                      {c.description && (
                        <div style={{ fontSize: 12, color: "var(--ink-muted)", marginTop: 2 }}>
                          {c.description}
                        </div>
                      )}
                      {c.citedArticles?.length > 0 && (
                        <div className="citation-chip-row" style={{ marginTop: 6 }}>
                          {c.citedArticles.map((art, i) => (
                            <span
                              key={`${art.id || art.article_number}-${i}`}
                              className="tag"
                              title={`${art.law_name} — ${art.offense_title}`}
                            >
                              {art.short_citation || `${art.law_name} ${art.article_number}`}
                            </span>
                          ))}
                        </div>
                      )}
                    </td>
                    <td>{c.createdByName}</td>
                    <td>
                      <span className={`tag ${c.status === "OPEN" ? "tag-ok" : ""}`}>
                        {c.status}
                      </span>
                    </td>
                    <td className="mono">{new Date(c.createdAt).toLocaleDateString()}</td>
                    <td>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                        <button
                          className="btn btn-secondary btn-sm"
                          onClick={() => onOpenEvidenceForCase(c.id)}
                        >
                          Exhibits
                        </button>
                        {canManage && c.status === "OPEN" && (
                          <button
                            className="btn btn-primary btn-sm"
                            onClick={() => onOpenIntakeForCase(c.id)}
                          >
                            Register evidence
                          </button>
                        )}
                        {canManage && (
                          <select
                            className="control-select"
                            aria-label="Case status"
                            value={c.status}
                            onChange={(e) => onChangeStatus(c.id, e.target.value)}
                          >
                            <option value="OPEN">OPEN</option>
                            <option value="CLOSED">CLOSED</option>
                            <option value="ARCHIVED">ARCHIVED</option>
                          </select>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {showCreate && (
        <div className="modal-backdrop" onClick={closeModal}>
          <div
            className="modal"
            style={{ maxWidth: 740 }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <h2>Register Investigation Case</h2>
              <button className="btn btn-ghost btn-sm" onClick={closeModal}>
                Close
              </button>
            </div>
            <form onSubmit={submitCreate}>
              <div className="modal-body">
                {error && <div className="error-inline">{error}</div>}

                <div className="field">
                  <label htmlFor="case-title">Case title *</label>
                  <input
                    id="case-title"
                    required
                    minLength={3}
                    value={title}
                    onChange={(e) => setTitle(e.target.value)}
                    placeholder="e.g. Mobile Money Phishing Ring, Unauthorized Bank Server Access, WhatsApp Blackmail"
                  />
                </div>

                {isEnterprise && (
                  <div className="field">
                    <label htmlFor="case-scope">
                      Enterprise Governance &amp; Regulatory Scope *
                    </label>
                    <select
                      id="case-scope"
                      value={caseScope}
                      onChange={(e) => setCaseScope(e.target.value)}
                    >
                      <option value="FINANCIAL_MOMO_FRAUD">
                        FINANCIAL_MOMO_FRAUD — Banking / Mobile Money Fraud (COBAC &amp; ANIF Readiness)
                      </option>
                      <option value="DATA_BREACH">
                        DATA_BREACH — Personal Data Breach / Cyber Intrusion (Law No. 2024/017 &amp; ANTIC)
                      </option>
                      <option value="INTERNAL_CIVIL_HR">
                        INTERNAL_CIVIL_HR — Internal Civil / HR / Contract Dispute (General Counsel Legal Hold Only)
                      </option>
                      <option value="REGULATORY_REQUISITION">
                        REGULATORY_REQUISITION — Judicial / Statutory Requisition Preservation
                      </option>
                    </select>
                  </div>
                )}

                {/* Collapsible Cameroon Law Legal Recognition Assistant */}
                {(suggesting || suggestion) && (
                  <div className="legal-assistant">
                    <div className="legal-assistant-head">
                      <button
                        type="button"
                        className="legal-assistant-toggle"
                        onClick={() => setAssistantCollapsed((prev) => !prev)}
                      >
                        <Scale size={14} />
                        <span>Legal Recognition Assistant (Cameroon Law)</span>
                        {assistantCollapsed ? <ChevronDown size={14} /> : <ChevronUp size={14} />}
                      </button>

                      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                        {suggestion && (
                          <>
                            <span className="tag tag-ok">{suggestion.detected_category}</span>
                            <span className="tag">{confidencePct}% match</span>
                          </>
                        )}
                        <div className="lang-switch" role="group" aria-label="Legal suggestion language">
                          <button
                            type="button"
                            className={agentLang === "en" ? "active" : ""}
                            onClick={() => setAgentLang("en")}
                          >
                            EN
                          </button>
                          <button
                            type="button"
                            className={agentLang === "fr" ? "active" : ""}
                            onClick={() => setAgentLang("fr")}
                          >
                            FR
                          </button>
                        </div>
                      </div>
                    </div>

                    {!assistantCollapsed && (
                      <div className="legal-assistant-body">
                        {suggesting && !suggestion ? (
                          <div className="mono" style={{ color: "var(--ink-muted)", padding: "8px 0" }}>
                            Analyzing Cameroon Law No. 2010/012 &amp; Penal Code statutes...
                          </div>
                        ) : suggestion ? (
                          <>
                            <div className="legal-preview">
                              {suggestion.suggested_description}
                            </div>

                            <div className="legal-actions-row">
                              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                                <button
                                  type="button"
                                  className="btn btn-primary btn-sm"
                                  onClick={handleInsertSuggestion}
                                >
                                  {insertedFlash ? <Check size={13} /> : null}
                                  {insertedFlash ? "Inserted" : "Insert into Description"}
                                </button>
                                <button
                                  type="button"
                                  className="btn btn-secondary btn-sm"
                                  disabled={suggesting}
                                  onClick={handleRegenerate}
                                >
                                  <RefreshCw size={12} />{" "}
                                  {suggesting ? "Updating..." : "Regenerate"}
                                </button>
                              </div>

                              <button
                                type="button"
                                className="btn btn-ghost btn-sm"
                                onClick={() => setBreakdownOpen((prev) => !prev)}
                              >
                                {breakdownOpen
                                  ? "Hide Full Legal Breakdown"
                                  : `Full Legal Breakdown (${suggestion.matched_laws.length})`}
                                {breakdownOpen ? (
                                  <ChevronUp size={13} />
                                ) : (
                                  <ChevronDown size={13} />
                                )}
                              </button>
                            </div>

                            {breakdownOpen && (
                              <div className="legal-breakdown">
                                {suggestion.matched_laws.map((law) => (
                                  <div className="legal-law-card" key={law.id}>
                                    <div className="legal-law-head">
                                      <div>
                                        <div className="mono" style={{ fontWeight: 600, color: "var(--accent)" }}>
                                          {law.law_name} — {law.article_number}
                                        </div>
                                        <strong style={{ fontSize: 13 }}>{law.offense_title}</strong>
                                      </div>
                                      <span className="tag">{law.short_citation}</span>
                                    </div>

                                    <div className="legal-detail-section">
                                      <span>Plain-language meaning</span>
                                      <p>{law.legal_definition}</p>
                                    </div>

                                    <div className="legal-detail-grid">
                                      <div className="legal-detail-section">
                                        <span>Constitutive elements to prove</span>
                                        <ul>
                                          {law.constitutive_elements.map((el, idx) => (
                                            <li key={idx}>{el}</li>
                                          ))}
                                        </ul>
                                      </div>

                                      <div className="legal-detail-section">
                                        <span>Statutory penalties</span>
                                        <p className="tabular">
                                          <strong>Imprisonment:</strong>{" "}
                                          {law.statutory_penalties.imprisonment}
                                        </p>
                                        <p className="tabular">
                                          <strong>Fine:</strong> {law.statutory_penalties.fine_fcfa}
                                        </p>
                                      </div>
                                    </div>

                                    <div className="legal-detail-section">
                                      <span>Recommended forensic evidence &amp; procedure</span>
                                      <ul>
                                        {law.forensic_requirements.map((req, idx) => (
                                          <li key={idx}>{req}</li>
                                        ))}
                                      </ul>
                                    </div>
                                  </div>
                                ))}
                              </div>
                            )}

                            <div className="legal-disclaimer">
                              AI-assisted legal reference based on Cameroon Law No. 2010/012 &amp;
                              Penal Code. Verify final qualification with a Magistrate or Legal
                              Officer.
                            </div>
                          </>
                        ) : null}
                      </div>
                    )}
                  </div>
                )}

                <div className="field">
                  <div className="field-label-row">
                    <label htmlFor="case-desc">Investigation summary &amp; legal qualification</label>
                    <button
                      type="button"
                      className="link-subtle"
                      disabled={title.trim().length < 4 || suggesting}
                      onClick={() => fetchSuggestion(title, agentLang, variation)}
                    >
                      {suggesting
                        ? "Recognizing offense..."
                        : "Suggest Legal Description (Cameroon Law)"}
                    </button>
                  </div>
                  <textarea
                    id="case-desc"
                    rows={5}
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    placeholder="Type a Case Title above to auto-recognize Cameroon Law No. 2010/012 offenses, or write the investigation summary manually..."
                  />
                </div>

                {citedArticles.length > 0 && (
                  <div className="field" style={{ marginBottom: 0 }}>
                    <label>Cited Cameroon statutory articles (saved to Case &amp; Court PDF)</label>
                    <div className="citation-chip-row">
                      {citedArticles.map((art) => (
                        <span key={art.id || art.article_number} className="tag tag-ok">
                          {art.short_citation || `${art.law_name} ${art.article_number}`}
                          <button
                            type="button"
                            aria-label={`Remove ${art.short_citation}`}
                            onClick={() => removeCitation(art.id)}
                            style={{
                              border: "none",
                              background: "none",
                              padding: 0,
                              marginLeft: 4,
                              cursor: "pointer",
                              color: "inherit",
                              display: "inline-flex",
                            }}
                          >
                            <X size={11} />
                          </button>
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
              <div className="modal-footer">
                <button type="button" className="btn btn-secondary" onClick={closeModal}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={saving}>
                  {saving ? "Creating..." : "Create case"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
