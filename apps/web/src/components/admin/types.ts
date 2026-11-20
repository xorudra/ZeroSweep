/**
 * Response shapes of the /platform/* API, as the services return them
 * (apps/api/src/modules/platform-ops and platform-control). Only fields the
 * admin screens read are declared; extra fields are ignored.
 */

// ---- shared ---------------------------------------------------------------

export interface HealthCheckEntry { status: string; detail?: string }
export type HealthChecks = Record<string, HealthCheckEntry>;

export const KILL_SWITCHES = ["SCAN_STARTS", "AI_WORKFLOWS", "INTEGRATION_SYNC", "REPORT_JOBS"] as const;
export type KillSwitchName = (typeof KILL_SWITCHES)[number];

export interface KillSwitchState { enabled: boolean; reason?: string; setById?: string; setAt?: string }
export interface ControlState {
  maintenanceMode: boolean;
  maintenanceMessage?: string;
  killSwitches: Partial<Record<KillSwitchName, KillSwitchState>>;
}

// ---- GET /platform/dashboard ----------------------------------------------

export interface WindowStat { cur: number; prev: number; deltaPct: number | null }
export interface RecentUser {
  id: string; name: string; email: string; organization: string | null; role: string | null;
  status: string; isPlatformAdmin: boolean; createdAt: string; lastLoginAt: string | null;
}
export interface DashboardData {
  generatedAt: string;
  counts: { organizations: number; users: number; workspaces: number; targets: number; scans: number; findings: number };
  windows: { users: WindowStat; scans: WindowStat; findings: WindowStat; organizations: WindowStat };
  series14d: { days: string[]; scans: number[]; findings: number[] };
  findingsBySeverity: Array<{ severity: string; count: number }>;
  scansByStatus: Record<string, number>;
  recentUsers: RecentUser[];
  health: { status: string; checks: HealthChecks };
}

// ---- GET /platform/overview, /slos, /deployments ---------------------------

export interface QueueRow {
  name: string; waiting: number; active: number; completed: number; failed: number; delayed: number;
  paused: boolean; oldestWaitingAgeMs: number | null;
  /**
   * false when the API could not read this queue (its counts are then
   * placeholders, not zeros that were measured). Absent on API versions that
   * predate the flag; absent means "treat as readable".
   */
  available?: boolean;
}
export interface WorkerRow {
  id: string; workerId: string; hostname: string; version: string; workerType: string;
  capabilities: string[]; activeJobs: number; status: "ONLINE" | "STALE" | "OFFLINE";
  heartbeatAgeMs: number; lastHeartbeat: string;
}
export interface ConfigViolation { group?: string; rule?: string; message?: string }
export interface DeploymentRecord {
  id: string; version: string; commit: string; build?: string | null; migrationVersion?: string | null;
  environment: string; status: string; notes?: string | null; startedAt: string; completedAt?: string | null;
}
export interface PlatformOverview {
  status: string;
  checks: HealthChecks;
  release: {
    version: string; commit: string; environment: string;
    recordedDeployment: { version: string; commit: string; status: string; migrationVersion: string | null; startedAt: string } | null;
  };
  control: ControlState;
  productionConfig: { mode: string; violations: ConfigViolation[]; legacyViolations: string[]; ok: boolean };
  queues: QueueRow[];
  workers: WorkerRow[];
  storage: { endpoint: string; status: string; note: string };
  ai: { status: string; serviceUrl: string };
  backups: { latest: { id: string; kind: string; status: string; startedAt: string; encrypted: boolean } | null };
  generatedAt: string;
}
/** Exactly the statuses the API's evaluateSli can return — there is no "at risk" tier. */
export type SloStatus = "OK" | "BREACHED" | "INSUFFICIENT_DATA";
export interface SloItem {
  name: string; kind: string; target: number; windowDays: number;
  result: {
    status: SloStatus | string; ratio: number | null; successes: number; total: number;
    windowDays: number;
    /** Fraction of the allowed failures still unspent; negative once breached; null when unmeasured. */
    errorBudgetRemaining: number | null;
  };
}

// ---- backups ---------------------------------------------------------------

export interface BackupRow {
  id: string; kind: string; status: string; sizeBytes: string | null; durationMs: number | null;
  checksumSha256: string | null; encrypted: boolean; startedAt: string; completedAt: string | null;
  retentionExpiresAt: string | null; errorSummary: string | null;
}
export type RestoreChecks = Partial<Record<
  "databaseConsistent" | "objectReferencesValid" | "reportAccessValid" | "findingHistoryPresent" | "tenantIsolationIntact",
  boolean
>>;
export interface RestoreRow {
  id: string; backupId: string; status: string; targetDatabase: string; isRestoreTest: boolean;
  startedAt: string; completedAt: string | null; errorSummary: string | null; validation: RestoreChecks | null;
}
export interface FailedJob {
  id: string; kind: string; attemptsMade: number; failedReason: string;
  /** Whether the API will accept an operator retry for this job kind. Absent on older API versions. */
  retryable?: boolean;
}

// ---- product control plane --------------------------------------------------

export interface OrgRow {
  id: string; name: string; slug: string; status: string; lifecycleStatus: string; legalHold: boolean;
  isDemo: boolean; region: string | null; createdAt: string; plan: { code: string | null; status: string } | null;
}
export interface OrgDetail extends OrgRow {
  workspaceCount: number; memberCount: number;
  trial: { status: string; expiresAt: string } | null;
  onboarding: { status: string; currentStep: string } | null;
}
export interface PlanEntitlementRow {
  featureKey: string; enabled: boolean; limit: number | null; configuration?: Record<string, unknown> | null;
}
export interface PlanVersionRow {
  id: string; version: number; createdAt?: string; quotas: Record<string, number | null> | null;
  /** Only present when the API returns a version's entitlements with the plan list (older API versions do not). */
  entitlements?: PlanEntitlementRow[];
}
export interface PlanRow {
  id: string; code: string; name: string; description?: string | null; productMode: string; status: string;
  createdAt?: string; latestVersion: PlanVersionRow | null;
}
export interface SubscriptionRow {
  id: string; organizationId: string; status: string; planVersionId: string;
  startedAt?: string; currentPeriodStart?: string | null; currentPeriodEnd: string | null;
  trialEndsAt?: string | null; cancelAtPeriodEnd?: boolean; cancelledAt?: string | null;
  externalBillingReference?: string | null;
  planVersion?: { version?: number; plan?: { code: string; name?: string } } | null;
}
export interface TrialRow {
  id: string; organizationId: string; planVersionId?: string; status: string;
  startedAt?: string; expiresAt: string; conversionStatus?: string;
}
export interface LicenseRow {
  id: string; licenseId: string; organization?: string; edition: string; issuer?: string; status: string;
  organizationId: string | null; installedAt: string; validFrom?: string; expiresAt: string | null;
  entitlements?: Array<{ featureKey: string; enabled?: boolean }> | null;
}
export interface UsageRow { organizationId: string; metric: string; quantity: number; periodStart?: string; granularity?: string }
export interface FeatureRow {
  key: string; displayName: string; description: string; productDependency: string | null;
  technicalDependency: string; meteringStrategy: string; enforcementStrategy: string;
}
export interface BillingStatus { status: string; provider?: string | null; reason?: string }
export interface ReleaseInfo {
  version: string; productMode: string; billing: BillingStatus; licensingEnabled: boolean;
}
export interface SupportSession {
  id: string; organizationId: string; operatorId: string; reason: string; scope: { areas?: string[] } | null;
  status: string; tenantApproved: boolean; approvedById: string | null;
  startedAt: string | null; expiresAt: string; endedAt: string | null; createdAt: string;
}
export interface AuditRow {
  id: string; actorId: string | null; organizationId: string | null; action: string;
  resourceType: string; resourceId: string | null; metadata: Record<string, unknown> | null; createdAt: string;
}
