/**
 * API client architecture: the web app only ever talks to the versioned API
 * (/api/v1). Launch Safety A7: the access token is kept ONLY in memory
 * (module state) and sent as a Bearer header; nothing auth-related is
 * persisted in the browser. The long-lived session credential rides in an
 * HttpOnly cookie (set by the API at login); when a request meets a 401,
 * the client attempts ONE silent refresh against POST /auth/refresh —
 * which rotates the cookie credential — and retries once. Every request
 * carries an x-request-id for tracing.
 */
const BASE = process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:4000/api/v1";

let memoryToken: string | null = null;

export function getToken(): string | null {
  return memoryToken;
}
export function setToken(token: string): void {
  memoryToken = token;
}
export function clearToken(): void {
  memoryToken = null;
}

let refreshInFlight: Promise<boolean> | null = null;

/** Exchange the HttpOnly session cookie for a fresh access token.
 *  Concurrent callers share a single in-flight refresh: the credential
 *  rotates on every refresh, so parallel refreshes would invalidate each
 *  other. Resolves true when a new access token is in memory. */
export function refreshAccessToken(): Promise<boolean> {
  if (typeof window === "undefined") return Promise.resolve(false);
  refreshInFlight ??= (async () => {
    try {
      const res = await fetch(`${BASE}/auth/refresh`, {
        method: "POST",
        credentials: "include",
        headers: { "x-request-id": crypto.randomUUID() },
      });
      if (!res.ok) return false;
      const body = (await res.json()) as { accessToken?: string };
      if (!body.accessToken) return false;
      memoryToken = body.accessToken;
      return true;
    } catch {
      return false;
    } finally {
      refreshInFlight = null;
    }
  })();
  return refreshInFlight;
}

export class ApiError extends Error {
  constructor(public readonly status: number, message: string) { super(message); }
}

/** Paths whose 401s are answers, not session expiry (bad credentials,
 *  failed refresh) — never trigger a refresh attempt for them. */
const NO_REFRESH_PATHS = ["/auth/login", "/auth/register", "/auth/refresh"];

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const attempt = () => fetch(`${BASE}${path}`, {
    ...init,
    credentials: "include",
    headers: {
      "content-type": "application/json",
      "x-request-id": crypto.randomUUID(),
      ...(memoryToken ? { authorization: `Bearer ${memoryToken}` } : {}),
      ...(init.headers ?? {}),
    },
  });
  let res = await attempt();
  if (res.status === 401 && typeof window !== "undefined" && !NO_REFRESH_PATHS.some((p) => path.startsWith(p))) {
    // The access token expired (tokens live 1h) or the session moved on:
    // try the cookie once and retry once before giving up on the session.
    if (await refreshAccessToken()) res = await attempt();
  }
  if (res.status === 401 && typeof window !== "undefined" && window.location.pathname !== "/login") {
    // The session is over (revoked, expired, or logged out elsewhere).
    // Return to the sign-in page instead of leaving every screen failing
    // quietly — gated pages like the admin plane otherwise look "gone"
    // until a manual logout/login cycle.
    clearToken();
    window.location.assign("/login");
    throw new ApiError(401, "Session expired — please sign in again.");
  }
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const body = (await res.json()) as { message?: string };
      if (body.message) message = Array.isArray(body.message) ? body.message.join(", ") : body.message;
    } catch { /* keep default message */ }
    throw new ApiError(res.status, message);
  }
  return (await res.json()) as T;
}

export const api = {
  health: () => apiFetch("/health"),
  me: () => apiFetch("/auth/me"),
  login: (email: string, password: string) =>
    apiFetch<{ accessToken: string }>("/auth/login", { method: "POST", body: JSON.stringify({ email, password }) }),
  register: (name: string, email: string, password: string, organizationName: string, ageConfirmed: boolean) =>
    // F26 consent record: submitting the sign-up form is the acceptance
    // (the form states "By signing up you agree to the Terms of Service
    // and Privacy Policy"); the version accepted is sent explicitly so
    // the API can persist exactly what was agreed to. Keep in sync with
    // CURRENT_TERMS_VERSION in @zerosweep/validation. The 18+ age
    // confirmation comes from the form's own checkbox — never assumed.
    apiFetch<{ accessToken: string }>("/auth/register", { method: "POST", body: JSON.stringify({ name, email, password, organizationName, termsAccepted: true, termsVersion: "2026-10-10", ageConfirmed }) }),
  targets: () => apiFetch("/targets"),
  assessments: () => apiFetch("/assessments"),
  scans: () => apiFetch("/scans"),
  findings: () => apiFetch("/findings"),
  reports: () => apiFetch("/reports"),
  tools: () => apiFetch("/tools"),
  auditLogs: () => apiFetch("/audit-logs"),
  // Prompt 4 orchestration
  planPreview: (assessmentId: string) =>
    apiFetch(`/assessments/${assessmentId}/plan`, { method: "POST", body: JSON.stringify({}) }),
  startScan: (assessmentId: string) =>
    apiFetch<{ scanId: string; status: string; simulation: boolean }>(`/assessments/${assessmentId}/scans`, { method: "POST", body: JSON.stringify({}) }),
  scanDetails: (scanId: string) => apiFetch(`/scans/${scanId}/details`),
  scanEvents: (scanId: string) => apiFetch(`/scans/${scanId}/events?pageSize=100`),
  pauseScan: (scanId: string) => apiFetch(`/scans/${scanId}/pause`, { method: "POST", body: JSON.stringify({}) }),
  resumeScan: (scanId: string) => apiFetch(`/scans/${scanId}/resume`, { method: "POST", body: JSON.stringify({}) }),
  cancelScan: (scanId: string) => apiFetch(`/scans/${scanId}/cancel`, { method: "POST", body: JSON.stringify({}) }),
  stopScan: (scanId: string) => apiFetch(`/scans/${scanId}/stop`, { method: "POST", body: JSON.stringify({}) }),
  // Prompt 5 recon inventory
  assets: (query = "") => apiFetch(`/assets${query}`),
  asset: (id: string) => apiFetch(`/assets/${id}`),
  assetServices: (id: string) => apiFetch(`/assets/${id}/services`),
  assetEndpoints: (id: string) => apiFetch(`/assets/${id}/endpoints`),
  endpoints: (query = "") => apiFetch(`/endpoints${query}`),
  scanAssets: (scanId: string) => apiFetch(`/scans/${scanId}/assets`),
  scanEndpoints: (scanId: string) => apiFetch(`/scans/${scanId}/endpoints`),
  reconSummary: (scanId: string) => apiFetch(`/scans/${scanId}/recon-summary`),
  webSurface: (scanId: string) => apiFetch(`/scans/${scanId}/web-surface`),
  assetWebSurface: (id: string) => apiFetch(`/assets/${id}/web-surface`),
  endpoint: (id: string) => apiFetch(`/endpoints/${id}`),
  endpointParameters: (id: string) => apiFetch(`/endpoints/${id}/parameters`),
  toolHealth: (slug: string) => apiFetch(`/tools/${slug}/health`),
  // Prompt 7 findings + governance
  finding: (id: string) => apiFetch(`/findings/${id}`),
  findingEvidence: (id: string) => apiFetch(`/findings/${id}/evidence`),
  findingsSummary: () => apiFetch("/findings/summary"),
  reviewFinding: (id: string, status: string, notes: string) =>
    apiFetch(`/findings/${id}/review`, { method: "POST", body: JSON.stringify({ status, notes }) }),
  scanFindings: (scanId: string) => apiFetch(`/scans/${scanId}/findings`),
  scanFindingsSummary: (scanId: string) => apiFetch(`/scans/${scanId}/findings-summary`),
  templatePolicy: () => apiFetch("/tools/template-policy"),
};
