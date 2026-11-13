import type { KillSwitchName } from "./types";

/**
 * What each operator control does TODAY, as opposed to what it is meant to
 * do. This matters on a screen whose job is to be trusted during an
 * incident: an operator who flips a switch must not be told that work has
 * stopped when it has not.
 *
 * `enforced` is true only where an API code path actually consults the
 * switch. Today that is exactly one place: starting a scan calls
 * PlatformControlService.checkWork("SCAN_START")
 * (apps/api/src/modules/orchestration/orchestration.service.ts, startScan).
 * The other three switches — and maintenance mode for every work class but
 * scan starts — are persisted, audited and shown, but no AI, integration or
 * report code path reads them yet.
 *
 * When a new gate is added, flip `enforced` here and update the copy: this
 * file is the single place the admin plane describes enforcement.
 */
export interface SwitchInfo {
  label: string;
  /** The work the switch is meant to halt, in plain words. */
  work: string;
  enforced: boolean;
  /** One line shown under the switch name. */
  effect: string;
}

export const SWITCH_INFO: Record<KillSwitchName, SwitchInfo> = {
  SCAN_STARTS: {
    label: "Scan starts",
    work: "new scan starts",
    enforced: true,
    effect: "Refuses new scan starts, logged as policy denials. Scans that are already running are not stopped.",
  },
  AI_WORKFLOWS: {
    label: "AI workflows",
    work: "AI copilot requests",
    enforced: false,
    effect: "Meant to halt AI copilot workflows. It is recorded and audited, but nothing checks it yet, so AI requests still run.",
  },
  INTEGRATION_SYNC: {
    label: "Integration sync",
    work: "integration sync jobs",
    enforced: false,
    effect: "Meant to halt integration sync jobs. It is recorded and audited, but nothing checks it yet, so syncs still run.",
  },
  REPORT_JOBS: {
    label: "Report jobs",
    work: "report generation jobs",
    enforced: false,
    effect: "Meant to halt report generation. It is recorded and audited, but nothing checks it yet, so reports still generate.",
  },
};

export const MAINTENANCE_EFFECT =
  "Refuses new scan starts. AI requests, integration sync and report jobs fall under the same rule but do not check it yet.";

export const ENFORCEMENT_NOTE =
  "Only scan starts are blocked today. Maintenance mode and the scan-starts switch are checked whenever a scan is started. " +
  "The other three switches are saved and audited, but nothing reads them yet, so turning one on does not stop that work.";

/** Shown wherever an operator is about to turn a switch on. */
export const CAPABILITY_NOTE =
  "While any kill switch is on, the capability list organizations see marks every feature as temporarily disabled by platform operations.";

/** The audit action the API writes for a change (see PlatformControlService). */
export function auditAction(target: KillSwitchName | "MAINTENANCE", enabled: boolean): { code: string; switchInMetadata: boolean } {
  if (target === "SCAN_STARTS") {
    return { code: enabled ? "SCAN_KILL_SWITCH_ENABLED" : "SCAN_KILL_SWITCH_DISABLED", switchInMetadata: false };
  }
  return { code: enabled ? "PLATFORM_MAINTENANCE_ENABLED" : "PLATFORM_MAINTENANCE_DISABLED", switchInMetadata: target !== "MAINTENANCE" };
}
