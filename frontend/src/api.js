const TOKEN_KEY = "deccs_auth_token";

export function getSavedToken() {
  return localStorage.getItem(TOKEN_KEY);
}

export function saveToken(token) {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
}

async function request(
  path,
  { method = "GET", body, isFormData = false, auth = true } = {}
) {
  const headers = {};
  if (auth) {
    const token = getSavedToken();
    if (token) headers.Authorization = `Bearer ${token}`;
  }
  if (body && !isFormData) headers["Content-Type"] = "application/json";

  const res = await fetch(path, {
    method,
    headers,
    body: body ? (isFormData ? body : JSON.stringify(body)) : undefined,
  });

  const contentType = res.headers.get("content-type") || "";
  const data = contentType.includes("application/json") ? await res.json() : null;

  if (!res.ok) {
    const err = new Error(data?.error || `Request failed (${res.status})`);
    err.status = res.status;
    throw err;
  }
  return data;
}

async function downloadAuthenticatedBlob(path, fallbackFilename) {
  const headers = {};
  const token = getSavedToken();
  if (token) headers.Authorization = `Bearer ${token}`;

  const res = await fetch(path, { headers });
  if (!res.ok) {
    let msg = `Download failed (${res.status})`;
    try {
      const errJson = await res.json();
      if (errJson?.error) msg = errJson.error;
    } catch {
      // ignore non-json error body
    }
    throw new Error(msg);
  }

  const blob = await res.blob();
  const disposition = res.headers.get("content-disposition") || "";
  const match = disposition.match(/filename="([^"]+)"/);
  const filename = match ? match[1] : fallbackFilename;

  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

export const api = {
  getAuthConfig: () => request("/api/auth/config", { auth: false }),
  login: (email, password) =>
    request("/api/auth/login", { method: "POST", body: { email, password }, auth: false }),
  register: (payload) =>
    request("/api/auth/register", { method: "POST", body: payload, auth: false }),
  loginWithGoogle: (payload) =>
    request("/api/auth/google", { method: "POST", body: payload, auth: false }),
  logout: () => request("/api/auth/logout", { method: "POST" }),
  me: () => request("/api/auth/me"),

  // Multi-Tenant Organizations & Workspaces
  listOrganizations: (sectorMode = "") =>
    request(
      `/api/organizations${sectorMode ? `?sectorMode=${encodeURIComponent(sectorMode)}` : ""}`,
      { auth: false }
    ),
  createOrganization: (payload) =>
    request("/api/organizations", { method: "POST", body: payload }),

  // Public zero-login courtroom verifier
  getPublicMerkleRoot: () => request("/api/public/merkle-root", { auth: false }),
  publicVerifyExhibit: (payload) =>
    request("/api/public/verify", { method: "POST", body: payload, auth: false }),

  // System-wide cryptographic audit & Law No. 2024/017 access logs
  getAuditOverview: () => request("/api/audit/overview"),
  timestampMerkleRoot: () =>
    request("/api/audit/timestamp-merkle", { method: "POST" }),
  listAccessAuditLogs: (evidenceId = null, limit = 100) => {
    const params = new URLSearchParams();
    if (evidenceId) params.set("evidenceId", evidenceId);
    if (limit) params.set("limit", String(limit));
    const qs = params.toString();
    return request(`/api/audit/access-logs${qs ? `?${qs}` : ""}`);
  },

  // Cases & Cameroon Law Recognitive Agent
  listCases: (status) =>
    request(`/api/cases${status ? `?status=${encodeURIComponent(status)}` : ""}`),
  createCase: (payload) =>
    request("/api/cases", { method: "POST", body: payload }),
  updateCaseStatus: (id, status) =>
    request(`/api/cases/${id}/status`, { method: "PATCH", body: { status } }),
  suggestLegalDescription: (payload) =>
    request("/api/cases/suggest-legal-description", { method: "POST", body: payload }),

  // Evidence vault & custody chain
  listEvidence: ({ caseId, status } = {}) => {
    const params = new URLSearchParams();
    if (caseId) params.set("caseId", caseId);
    if (status) params.set("status", status);
    const qs = params.toString();
    return request(`/api/evidence${qs ? `?${qs}` : ""}`);
  },
  getEvidence: (id) => request(`/api/evidence/${encodeURIComponent(id)}`),
  uploadEvidence: (formData) =>
    request("/api/evidence", { method: "POST", body: formData, isFormData: true }),
  transferEvidence: (id, payload) =>
    request(`/api/evidence/${encodeURIComponent(id)}/transfer`, {
      method: "POST",
      body: payload,
    }),
  analyzeEvidence: (id, payload) =>
    request(`/api/evidence/${encodeURIComponent(id)}/analyze`, {
      method: "POST",
      body: payload,
    }),
  verifyEvidence: (id, recordInLog = false) =>
    request(`/api/evidence/${encodeURIComponent(id)}/verify`, {
      method: "POST",
      body: { recordInLog },
    }),
  downloadPdfReport: (id) =>
    downloadAuthenticatedBlob(
      `/api/evidence/${encodeURIComponent(id)}/report.pdf`,
      `ChainOfCustody_${id}.pdf`
    ),
  downloadCourtPackage: (id, { mode = "auto", includeEscalationAnnex = false } = {}) => {
    const params = new URLSearchParams();
    if (mode && mode !== "auto") params.set("mode", mode);
    if (includeEscalationAnnex) params.set("includeEscalationAnnex", "true");
    const qs = params.toString();
    const fallback =
      mode === "enterprise" ? `CorporatePackage_${id}.zip` : `CourtPackage_${id}.zip`;
    return downloadAuthenticatedBlob(
      `/api/evidence/${encodeURIComponent(id)}/court-package.zip${qs ? `?${qs}` : ""}`,
      fallback
    );
  },
  getJudicialEscalation: (id) =>
    request(`/api/evidence/${encodeURIComponent(id)}/escalation`),
  initiateJudicialEscalation: (id, payload) =>
    request(`/api/evidence/${encodeURIComponent(id)}/escalate-judicial`, {
      method: "POST",
      body: payload,
    }),
  countersignJudicialEscalation: (id) =>
    request(`/api/evidence/${encodeURIComponent(id)}/escalate-judicial/countersign`, {
      method: "POST",
    }),
  downloadLawEnforcementDossier: (id) =>
    downloadAuthenticatedBlob(
      `/api/evidence/${encodeURIComponent(id)}/law-enforcement-dossier.zip`,
      `LawEnforcementHandover_${id}.zip`
    ),
  disposeEvidence: (id, payload) =>
    request(`/api/evidence/${encodeURIComponent(id)}/dispose`, {
      method: "POST",
      body: payload,
    }),
  recoverEvidenceReplica: (id, reason) =>
    request(`/api/evidence/${encodeURIComponent(id)}/recover-replica`, {
      method: "POST",
      body: { reason },
    }),
  releaseEvidenceExternal: (id, payload) =>
    request(`/api/evidence/${encodeURIComponent(id)}/external-release`, {
      method: "POST",
      body: payload,
    }),
  reintegrateEvidence: (id, bodyOrFormData) =>
    request(`/api/evidence/${encodeURIComponent(id)}/reintegrate`, {
      method: "POST",
      body: bodyOrFormData,
      isFormData: bodyOrFormData instanceof FormData,
    }),
  decommissionEvidence: (id, reason) =>
    request(`/api/evidence/${encodeURIComponent(id)}/decommission`, {
      method: "POST",
      body: { reason },
    }),
  downloadProofBundle: (id) =>
    downloadAuthenticatedBlob(
      `/api/evidence/${encodeURIComponent(id)}/proof-bundle.json`,
      `ForensicProof_${id}.deccs.json`
    ),
  downloadOriginalEvidence: (id, filename) =>
    downloadAuthenticatedBlob(
      `/api/evidence/${encodeURIComponent(id)}/download`,
      filename || `${id}.bin`
    ),

  // Dual-party custody handovers
  listHandovers: (status) =>
    request(`/api/handovers${status ? `?status=${encodeURIComponent(status)}` : ""}`),
  initiateHandover: (payload) =>
    request("/api/handovers", { method: "POST", body: payload }),
  acceptHandover: (id) =>
    request(`/api/handovers/${encodeURIComponent(id)}/accept`, { method: "POST" }),
  rejectHandover: (id, reason) =>
    request(`/api/handovers/${encodeURIComponent(id)}/reject`, {
      method: "POST",
      body: { reason },
    }),

  // Interactive Red-Team Attack Simulator
  getSimulationStatus: (id) =>
    request(`/api/simulation/status/${encodeURIComponent(id)}`),
  launchSimulatedAttack: (id, type) =>
    request(`/api/simulation/attack/${encodeURIComponent(id)}`, {
      method: "POST",
      body: { type },
    }),
  restoreSimulation: (id) =>
    request(`/api/simulation/restore/${encodeURIComponent(id)}`, {
      method: "POST",
    }),

  // Isolated Forensic Log Analysis Lab
  listAnalysisTools: () => request("/api/analysis/tools"),
  runLogAnalysis: (evidenceId, toolId) =>
    request("/api/analysis/run", {
      method: "POST",
      body: { evidenceId, toolId },
    }),
  sealAnalysisReport: (payload) =>
    request("/api/analysis/seal", { method: "POST", body: payload }),

  // Isolated Image Forensics Lab (ExifTool, ELA, Binary/Trailer)
  listImageForensicsTools: () => request("/api/forensics/tools"),
  runExifTool: (evidenceId) =>
    request("/api/forensics/exiftool", { method: "POST", body: { evidenceId } }),
  runEla: (payload) =>
    request("/api/forensics/ela", { method: "POST", body: payload }),
  runTrailerCheck: (evidenceId) =>
    request("/api/forensics/trailer-check", { method: "POST", body: { evidenceId } }),
  sealImageForensics: (payload) =>
    request("/api/forensics/seal", { method: "POST", body: payload }),

  // Officers & Roles
  listCustodians: () => request("/api/users/custodians"),
  listUsers: () => request("/api/users"),
  createUser: (payload) =>
    request("/api/users", { method: "POST", body: payload }),
  updateUser: (id, payload) =>
    request(`/api/users/${id}`, { method: "PATCH", body: payload }),

  // ANTIC-Compatible X.509 PKI & Certificate Revocation List (CRL)
  getPkiStatus: () => request("/api/pki/status"),
  getPkiCrl: () => request("/api/pki/crl"),
  downloadPkiCaBundle: () =>
    downloadAuthenticatedBlob(
      "/api/pki/ca-bundle.pem",
      "ANTIC_DECCS_CA_Bundle.pem"
    ),
  issueOfficerCertificate: (userId, validityDays = 365) =>
    request(`/api/pki/issue/${encodeURIComponent(userId)}`, {
      method: "POST",
      body: { validityDays },
    }),
  revokeOfficerCertificate: (userId, reason = "KEY_COMPROMISE") =>
    request(`/api/pki/revoke/${encodeURIComponent(userId)}`, {
      method: "POST",
      body: { reason },
    }),
  verifyPkiCertificate: (certPem) =>
    request("/api/pki/verify-cert", {
      method: "POST",
      body: { certPem },
    }),

  // CISA / Cameroon-Law Governance, Continuous Detection & Incident Response
  getSecurityEntities: () => request("/api/security/entities"),
  runSecuritySweep: () => request("/api/security/sweep", { method: "POST" }),
  getComplianceReport: () => request("/api/security/compliance-report"),
  listSecurityAlerts: (status = "") =>
    request(`/api/security/alerts${status ? `?status=${encodeURIComponent(status)}` : ""}`),
  updateSecurityAlert: (id, status) =>
    request(`/api/security/alerts/${id}`, { method: "PATCH", body: { status } }),
  escalateSecurityAlert: (id, payload = {}) =>
    request(`/api/security/alerts/${id}/escalate`, { method: "POST", body: payload }),
  listSecurityIncidents: (status = "") =>
    request(`/api/security/incidents${status ? `?status=${encodeURIComponent(status)}` : ""}`),
  getSecurityIncident: (id) => request(`/api/security/incidents/${encodeURIComponent(id)}`),
  createSecurityIncident: (payload) =>
    request("/api/security/incidents", { method: "POST", body: payload }),
  updateSecurityIncident: (id, payload) =>
    request(`/api/security/incidents/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: payload,
    }),
};
