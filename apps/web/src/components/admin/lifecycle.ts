import type { Tone } from "./primitives";

/**
 * Organization lifecycle, as the platform enforces it. This DRAWS the state
 * machine; the API decides what is allowed and refuses anything else with its
 * own message, so a drift here can only ever show a button the server then
 * declines.
 *
 * Mirrors LIFECYCLE_TRANSITIONS in packages/security-sdk/src/product/lifecycle.ts,
 * and "who moves each step" in the controllers and OrganizationLifecycleService.
 */
export const LIFECYCLE_STATES = [
  "ACTIVE", "SUSPENDED", "CANCELLATION_PENDING", "CANCELLED", "RETENTION", "DELETION_PENDING", "DELETED",
] as const;
export type LifecycleState = (typeof LIFECYCLE_STATES)[number];

export const LIFECYCLE_TRANSITIONS: Record<LifecycleState, LifecycleState[]> = {
  ACTIVE: ["SUSPENDED", "CANCELLATION_PENDING"],
  SUSPENDED: ["ACTIVE", "CANCELLATION_PENDING"],
  CANCELLATION_PENDING: ["ACTIVE", "CANCELLED"],
  CANCELLED: ["RETENTION", "ACTIVE"],
  RETENTION: ["DELETION_PENDING", "ACTIVE"],
  DELETION_PENDING: ["DELETED", "RETENTION"],
  DELETED: [],
};

/** Who performs each move, keyed "FROM>TO". */
export const MOVE_NOTES: Record<string, string> = {
  "ACTIVE>SUSPENDED": "Operator. Suspend, on this page.",
  "ACTIVE>CANCELLATION_PENDING": "Tenant. A billing admin cancels (POST /product/organization/cancel).",
  "SUSPENDED>ACTIVE": "Operator. Reactivate, on this page.",
  "SUSPENDED>CANCELLATION_PENDING": "Tenant. A billing admin cancels (POST /product/organization/cancel).",
  "CANCELLATION_PENDING>ACTIVE": "Operator. Reactivate, on this page.",
  "CANCELLATION_PENDING>CANCELLED": "Operator finalization. No API route or job calls it yet.",
  "CANCELLED>RETENTION": "Done by the same finalization step, which also sets the retention deadline (default 90 days).",
  "CANCELLED>ACTIVE": "Operator. Reactivate, on this page.",
  "RETENTION>DELETION_PENDING": "Tenant. A billing admin types the exact slug. Blocked while a legal hold is set.",
  "RETENTION>ACTIVE": "Operator. Reactivate, on this page.",
  "DELETION_PENDING>DELETED": "Operator purge process outside the API, with its own audit record.",
  "DELETION_PENDING>RETENTION": "No route. Not reachable from this plane.",
};

/** States the operator can reactivate from (the API's reactivate moves to ACTIVE). */
export const REACTIVATABLE: LifecycleState[] = ["SUSPENDED", "CANCELLATION_PENDING", "CANCELLED", "RETENTION"];

export function isLifecycleState(value: string): value is LifecycleState {
  return (LIFECYCLE_STATES as readonly string[]).includes(value);
}

/** An unknown state is neutral, never green. */
export function lifecycleTone(state: string): Tone {
  switch (state) {
    case "ACTIVE": return "ok";
    case "SUSPENDED":
    case "DELETION_PENDING": return "err";
    case "CANCELLATION_PENDING":
    case "CANCELLED":
    case "RETENTION": return "warn";
    default: return "neutral";
  }
}
