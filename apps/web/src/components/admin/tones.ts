import { humanize } from "./format";
import type { Tone } from "./primitives";

/**
 * Status → tone/label mappings shared by the admin screens. The rule:
 * an unknown status is NEUTRAL, never green — a value the console does not
 * recognise must not read as healthy.
 */

/** Deployments, backups, restores and restore validations. */
export function runStatusTone(status: string): Tone {
  switch (status) {
    case "COMPLETED": return "ok";
    case "FAILED": return "err";
    case "STARTED": return "info";
    case "ROLLBACK_STARTED":
    case "ROLLED_BACK": return "warn";
    default: return "neutral";
  }
}

/** The three results the API's evaluateSli can produce. */
export function sloTone(status: string): Tone {
  return status === "OK" ? "ok" : status === "BREACHED" ? "err" : "neutral";
}
export function sloLabel(status: string): string {
  switch (status) {
    case "OK": return "Meeting target";
    case "BREACHED": return "Breached";
    case "INSUFFICIENT_DATA": return "Not enough data";
    default: return humanize(status);
  }
}

/** "ok" | "down" | "skipped" health check statuses. */
export function storageTone(status: string): { tone: Tone; label: string } {
  if (status === "ok") return { tone: "ok", label: "Reachable" };
  if (status === "down") return { tone: "err", label: "Unreachable" };
  return { tone: "warn", label: "Not configured" };
}

/** Worker status as the API derives it from heartbeat age. */
export function workerTone(status: string): Tone {
  return status === "ONLINE" ? "ok" : status === "STALE" ? "warn" : status === "OFFLINE" ? "err" : "neutral";
}
