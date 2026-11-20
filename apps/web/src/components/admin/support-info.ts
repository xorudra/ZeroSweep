import type { Tone } from "./primitives";

/**
 * Support access sessions. A session is a time-boxed record of operator access
 * to one organization: an operator requests it, an OWNER or ADMIN of that
 * organization approves it from their own side, and it ends when the operator
 * ends it or its window closes (PlatformControlService, §100–§103).
 */

export const SESSION_STATES = ["PENDING_APPROVAL", "ACTIVE", "ENDED"] as const;

/**
 * The state a session actually has right now. The API never rewrites a session
 * to EXPIRED: once expiresAt passes, a session stored as PENDING_APPROVAL or
 * ACTIVE grants nothing (requireActiveSupportSession checks the clock), but
 * stays stored as it was. So "expired" is judged from the time, not the column.
 */
export function effectiveSession(
  status: string, expiresAt: string, now: number = Date.now(),
): { state: string; stale: boolean } {
  const end = Date.parse(expiresAt);
  if ((status === "PENDING_APPROVAL" || status === "ACTIVE") && Number.isFinite(end) && end <= now) {
    return { state: "EXPIRED", stale: true };
  }
  return { state: status, stale: false };
}

export function sessionTone(state: string): Tone {
  switch (state) {
    case "ACTIVE": return "ok";
    case "PENDING_APPROVAL": return "warn";
    case "REVOKED": return "err";
    default: return "neutral";
  }
}

export function sessionLabel(state: string): string {
  switch (state) {
    case "PENDING_APPROVAL": return "Awaiting approval";
    case "ACTIVE": return "Active";
    case "ENDED": return "Ended";
    case "EXPIRED": return "Expired";
    case "REVOKED": return "Revoked";
    default: return state;
  }
}

/** Moves between stored states, and who makes them. EXPIRED and REVOKED exist in the database enum but nothing sets them. */
export const SESSION_MOVES: Record<string, Array<{ to: string; note: string }>> = {
  PENDING_APPROVAL: [
    { to: "ACTIVE", note: "An OWNER or ADMIN of the organization approves, from their own side." },
    { to: "ENDED", note: "The operator withdraws the request." },
  ],
  ACTIVE: [{ to: "ENDED", note: "The operator ends the session." }],
  ENDED: [],
};

/** The same call does all three; only the words differ with the state the session is in. */
export function endActionLabels(effective: string): { button: string; title: string; confirm: string; text: string } {
  if (effective === "PENDING_APPROVAL") {
    return {
      button: "Withdraw request…", title: "Withdraw this request?", confirm: "Withdraw request",
      text: "The request is closed and can no longer be approved. Nothing was ever granted. Request again if access is still needed.",
    };
  }
  if (effective === "EXPIRED") {
    return {
      button: "Close record…", title: "Close this record?", confirm: "Close record",
      text: "The window has already closed, so this session grants nothing. Closing it moves the stored state to Ended and writes the audit row, so the record matches reality.",
    };
  }
  return {
    button: "End session…", title: "End this session now?", confirm: "End session",
    text: "Access stops immediately. A session cannot be reopened: request a new one if access is needed again.",
  };
}

/** Area labels offered as suggestions in the request form. The API treats areas as free text and enforces none of them. */
export const AREA_SUGGESTIONS = [
  "Scan configuration", "Findings (metadata)", "Assets", "Reports", "Integrations", "Billing and plan", "Audit log",
] as const;

export const DURATION_PRESETS = [1, 4, 8, 24, 72, 168] as const;

export const SUPPORT_ACTION_TONE: Record<string, Tone> = {
  SUPPORT_ACCESS_STARTED: "info",
  SUPPORT_ACCESS_APPROVED: "ok",
  SUPPORT_ACCESS_ENDED: "neutral",
};

export const SUPPORT_ACTION_LABEL: Record<string, string> = {
  SUPPORT_ACCESS_STARTED: "Requested",
  SUPPORT_ACCESS_APPROVED: "Approved",
  SUPPORT_ACCESS_ENDED: "Ended",
};
