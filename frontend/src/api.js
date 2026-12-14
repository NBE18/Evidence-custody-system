const TOKEN_KEY = "deccs_auth_token";

export function getSavedToken() {
  return localStorage.getItem(TOKEN_KEY);
}

export function saveToken(token) {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
}

async function request(path, { method = "GET", body, isFormData = false } = {}) {
  const headers = {};
  const token = getSavedToken();
  if (token) headers.Authorization = `Bearer ${token}`;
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
  login: (email, password) =>
    request("/api/auth/login", { method: "POST", body: { email, password } }),
  me: () => request("/api/auth/me"),

  getAuditOverview: () => request("/api/audit/overview"),

  listCases: (status) =>
    request(`/api/cases${status ? `?status=${encodeURIComponent(status)}` : ""}`),
  createCase: (payload) =>
    request("/api/cases", { method: "POST", body: payload }),
  updateCaseStatus: (id, status) =>
    request(`/api/cases/${id}/status`, { method: "PATCH", body: { status } }),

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
  downloadOriginalEvidence: (id, filename) =>
    downloadAuthenticatedBlob(
      `/api/evidence/${encodeURIComponent(id)}/download`,
      filename || `${id}.bin`
    ),

  listCustodians: () => request("/api/users/custodians"),
  listUsers: () => request("/api/users"),
  createUser: (payload) =>
    request("/api/users", { method: "POST", body: payload }),
  updateUser: (id, payload) =>
    request(`/api/users/${id}`, { method: "PATCH", body: payload }),
};
