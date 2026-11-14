import { formatBytes, formatCount } from "./format";
import type { Tone } from "./primitives";

/**
 * Facts about the commercial plane that the admin screens show but the API
 * does not return. Each constant names the code it mirrors, because a copy
 * of a fact drifts: when that code changes, this file changes with it.
 */

export const PRODUCT_MODES = ["COMMUNITY", "SELF_HOSTED", "SAAS", "ENTERPRISE"] as const;

/** WEB_VAPT → "Web VAPT": a feature key in words, keeping the acronyms upper-case. */
const ACRONYMS = new Set(["AI", "API", "VAPT", "SAST", "SSO", "PDF", "DOCX"]);
export function featureLabel(key: string): string {
  return key
    .split("_")
    .filter(Boolean)
    .map((w, i) => (ACRONYMS.has(w) ? w : i === 0 ? w[0] + w.slice(1).toLowerCase() : w.toLowerCase()))
    .join(" ");
}

/** "SAAS" reads "SaaS", not the "Saas" a generic title-caser gives. */
export function modeLabel(mode: string | null | undefined): string {
  switch (mode) {
    case "SAAS": return "SaaS";
    case "SELF_HOSTED": return "Self-hosted";
    case "ENTERPRISE": return "Enterprise";
    case "COMMUNITY": return "Community";
    case undefined:
    case null:
    case "": return "unknown";
    default: return mode;
  }
}
export const PLAN_STATUSES = ["DRAFT", "ACTIVE", "DEPRECATED", "RETIRED"] as const;
export const SUBSCRIPTION_STATUSES = ["TRIALING", "ACTIVE", "PAST_DUE", "SUSPENDED", "CANCELLED", "EXPIRED"] as const;

/** Subscription states the platform treats as live (QuotaEnforcementService.getLimit, EntitlementService). */
export const LIVE_SUBSCRIPTION_STATUSES: ReadonlySet<string> = new Set(["TRIALING", "ACTIVE", "PAST_DUE"]);

/** The ten quota dimensions (security-sdk QUOTA_DIMENSIONS); the only ones getLimit ever reads. */
export const QUOTA_DIMENSIONS = [
  "ASSETS", "USERS", "WORKSPACES", "CONCURRENT_SCANS", "MONTHLY_SCANS",
  "AI_REQUESTS", "STORAGE_BYTES", "REPORTS", "INTEGRATIONS", "CLIENT_USERS",
] as const;

/**
 * Dimensions the API actually checks. ProductGateService.assertScanAllowed is
 * the only caller of QuotaEnforcementService.check, and it checks these two,
 * at scan start, for organizations that carry product state (a subscription,
 * a trial or a license).
 */
export const ENFORCED_QUOTAS: ReadonlySet<string> = new Set(["MONTHLY_SCANS", "CONCURRENT_SCANS"]);

export const QUOTA_ENFORCEMENT_NOTE =
  "Only MONTHLY_SCANS and CONCURRENT_SCANS are checked by the API today — when a scan starts, for organizations that have a subscription, trial or license. The other eight dimensions are stored and shown, but nothing checks them.";

/**
 * Features the scan-start gate checks: featureForProfile() in
 * product-gate.service.ts maps a scan profile to exactly these nine. The other
 * ten registry features are never passed to requireFeature().
 */
export const SCAN_GATED_FEATURES: ReadonlySet<string> = new Set([
  "WEB_VAPT", "API_VAPT", "NETWORK_VAPT", "MOBILE_VAPT", "BINARY_ANALYSIS",
  "KUBERNETES_SECURITY", "CONTAINER_SECURITY", "CLOUD_SECURITY", "SAST",
]);

/** The plan a new signup receives, by product mode (ProvisioningService.signup). */
export function signupPlanCode(productMode: string | null | undefined): string | null {
  if (!productMode) return null;
  if (productMode === "SAAS" || productMode === "ENTERPRISE") return "TRIAL";
  if (productMode === "COMMUNITY") return "COMMUNITY";
  return "SELF_HOSTED";
}

export function formatQuota(dimension: string, value: number | null | undefined): string {
  if (value === undefined) return "Not set";
  if (value === null) return "Unlimited";
  return dimension === "STORAGE_BYTES" ? formatBytes(value) : formatCount(value);
}

// ---- status tones ----------------------------------------------------------
// An unrecognised status is NEUTRAL, never green.

export function planStatusTone(status: string): Tone {
  switch (status) {
    case "ACTIVE": return "ok";
    case "DRAFT": return "info";
    case "DEPRECATED": return "warn";
    default: return "neutral";
  }
}

/** What each plan status does today. The API treats DEPRECATED and RETIRED identically. */
export const PLAN_STATUS_EFFECT: Record<string, string> = {
  DRAFT: "Hidden from the tenant plan catalog and from signup.",
  ACTIVE: "Listed in the tenant plan catalog, and used for signup when it is the default plan.",
  DEPRECATED: "Hidden from the tenant plan catalog and from signup. Subscriptions already on it keep working.",
  RETIRED: "Hidden from the tenant plan catalog and from signup. Subscriptions already on it keep working. (The API treats this the same as Deprecated.)",
};

export function subscriptionTone(status: string): Tone {
  switch (status) {
    case "ACTIVE": return "ok";
    case "TRIALING": return "info";
    case "PAST_DUE": return "warn";
    case "SUSPENDED": return "err";
    default: return "neutral";
  }
}

export function trialTone(status: string): Tone {
  switch (status) {
    case "ACTIVE": return "info";
    case "CONVERTED": return "ok";
    default: return "neutral";
  }
}

export function billingTone(status: string): Tone {
  switch (status) {
    case "CONFIGURED": return "ok";
    case "TEST_ONLY": return "warn";
    default: return "neutral";
  }
}

export function billingLabel(status: string): string {
  switch (status) {
    case "CONFIGURED": return "Configured";
    case "TEST_ONLY": return "Test only";
    case "NOT_CONFIGURED": return "Not configured";
    default: return status;
  }
}

// ---- licenses --------------------------------------------------------------

const DAY_MS = 86_400_000;
/** evaluateLicense() flags a license EXPIRING this many days before its end (expiringWindowDays ?? 30). */
const EXPIRING_WINDOW_DAYS = 30;

export interface EffectiveLicense { status: string; tone: Tone; daysLeft: number | null }

/**
 * A license's status recalculated from its dates, the way evaluateLicense()
 * does. The API stores the status from the last time a tenant opened its
 * license view, so the stored value can lag the dates. INVALID and REVOKED
 * come from the signature and issuer checks, which need the key, so they are
 * taken as stored.
 */
export function effectiveLicense(
  stored: string, validFrom: string | undefined, expiresAt: string | null, now: number = Date.now(),
): EffectiveLicense {
  const end = expiresAt ? Date.parse(expiresAt) : NaN;
  const start = validFrom ? Date.parse(validFrom) : NaN;
  if (stored === "INVALID" || stored === "REVOKED" || !Number.isFinite(end)) {
    return { status: stored, tone: licenseTone(stored), daysLeft: Number.isFinite(end) ? Math.floor((end - now) / DAY_MS) : null };
  }
  const daysLeft = Math.floor((end - now) / DAY_MS);
  let status: string;
  if (Number.isFinite(start) && now < start) status = "NOT_YET_VALID";
  else if (now > end) status = "EXPIRED";
  else if (daysLeft <= EXPIRING_WINDOW_DAYS) status = "EXPIRING";
  else status = "VALID";
  return { status, tone: licenseTone(status), daysLeft };
}

export function licenseTone(status: string): Tone {
  switch (status) {
    case "VALID": return "ok";
    case "EXPIRING": return "warn";
    case "NOT_YET_VALID": return "info";
    case "EXPIRED":
    case "INVALID":
    case "REVOKED": return "err";
    default: return "neutral";
  }
}

export function licenseLabel(status: string): string {
  switch (status) {
    case "VALID": return "Valid";
    case "EXPIRING": return "Expiring";
    case "EXPIRED": return "Expired";
    case "NOT_YET_VALID": return "Not yet valid";
    case "INVALID": return "Invalid";
    case "REVOKED": return "Revoked";
    default: return status;
  }
}
