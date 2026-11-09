import { EXAMPLE_PLANS } from "@zerosweep/security-sdk";
import { AuditService } from "../audit/audit.service";
import { CustomerProvisioningService } from "./provisioning/provisioning.service";
import { QuotaEnforcementService } from "./quotas/quota.service";
import { SubscriptionService } from "./subscriptions/subscription.service";
import { makeTxDb } from "./tx.fake";

/* eslint-disable @typescript-eslint/no-explicit-any */

/**
 * Signup and plan changes write several rows that only make sense
 * together: the subscription, the quota policies derived from its plan and
 * the audit record. These tests run them against a database double with
 * REAL rollback semantics (tx.fake.ts) and inject the failure a real
 * database produces part-way through — here a value that does not fit a
 * 32-bit column, i.e. what an un-migrated database does with the example
 * plans' 5 GiB+ storage quotas.
 */
const INT32_MAX = 2_147_483_647;
const quotasOf = (code: string) => EXAMPLE_PLANS.find((p) => p.code === code)!.quotas;
const TRIAL = quotasOf("TRIAL");
const PRO = quotasOf("SAAS_PRO");

const TABLES = [
  "user", "emailVerificationToken", "organization", "membership", "workspace", "productTrial", "subscription",
  "organizationOnboarding", "quotaPolicy", "planVersion", "auditLog", "scan",
];

function setup() {
  const flags = { rejectWideLimits: false, rejectAudit: false };
  const db = makeTxDb(TABLES, {
    failWhen: (table, op, data) => {
      if (flags.rejectWideLimits && table === "quotaPolicy" && typeof data.limit === "number" && data.limit > INT32_MAX) {
        return "Unable to fit integer value into an INT4 (32-bit signed integer).";
      }
      if (flags.rejectAudit && table === "auditLog" && op === "create") return "audit write rejected";
      return undefined;
    },
  });
  const audit = new AuditService(db);
  const quotas = new QuotaEnforcementService(db, audit, {} as any);
  (quotas as any).getCurrentUsage = async () => 0; // downgrade preview reads usage; irrelevant here
  const invalidated: Array<{ orgId: string; planVersionIdThen: string | undefined }> = [];
  const entitlements = {
    invalidate: (orgId: string) => invalidated.push({ orgId, planVersionIdThen: (db.__state.subscription as any[])[0]?.planVersionId }),
    getEffectiveEntitlements: async () => ({ entitlements: [] }),
  };
  const subscriptions = new SubscriptionService(db, audit, entitlements as any, quotas);
  const state = (t: string) => db.__state[t] as any[];
  const policyLimits = () => Object.fromEntries(state("quotaPolicy").map((r) => [r.dimension, r.limit]));
  const snapshot = () => JSON.parse(JSON.stringify(Object.fromEntries(TABLES.map((t) => [t, db.__state[t]]))));

  db.__state.planVersion.push(
    { id: "pv-trial", planId: "p-trial", version: 1, quotas: TRIAL, entitlements: [] },
    { id: "pv-pro", planId: "p-pro", version: 1, quotas: PRO, entitlements: [] },
  );
  return { db, flags, audit, quotas, subscriptions, invalidated, state, policyLimits, snapshot };
}

/** An organization already on the TRIAL plan, with its policies materialised. */
async function onTrial(s: ReturnType<typeof setup>) {
  s.state("subscription").push({ id: "sub-1", organizationId: "org-1", planVersionId: "pv-trial", status: "TRIALING" });
  await s.quotas.materializePolicies("org-1", TRIAL, "PLAN");
}

describe("materializePolicies is all-or-nothing", () => {
  it("writes every dimension, creating and updating as needed", async () => {
    const s = setup();
    await s.quotas.materializePolicies("org-1", { ASSETS: 10, USERS: 2 }, "PLAN");
    await s.quotas.materializePolicies("org-1", { ASSETS: 25, USERS: 3, STORAGE_BYTES: 5_368_709_120 }, "PLAN");
    expect(s.policyLimits()).toEqual({ ASSETS: 25, USERS: 3, STORAGE_BYTES: 5_368_709_120 });
  });

  it("a failure on the last dimension leaves the earlier ones exactly as they were", async () => {
    const s = setup();
    await s.quotas.materializePolicies("org-1", { ASSETS: 10, USERS: 2 }, "PLAN");
    s.flags.rejectWideLimits = true;
    await expect(
      s.quotas.materializePolicies("org-1", { ASSETS: 25, USERS: 3, STORAGE_BYTES: 5_368_709_120 }, "PLAN"),
    ).rejects.toThrow(/INT4/);
    expect(s.policyLimits()).toEqual({ ASSETS: 10, USERS: 2 }); // a half-applied plan was the old behaviour
  });

  it("joins the caller's transaction instead of committing on its own", async () => {
    const s = setup();
    await expect(
      s.db.$transaction(async (tx: any) => {
        await s.quotas.materializePolicies("org-1", { ASSETS: 25 }, "PLAN", tx);
        throw new Error("caller aborted");
      }),
    ).rejects.toThrow(/caller aborted/);
    expect(s.state("quotaPolicy")).toEqual([]);
  });
});

describe("plan changes commit the subscription, its quota policies and its audit row together", () => {
  it("upgrade: moves the subscription, every limit and the audit row; invalidates the cache after commit", async () => {
    const s = setup();
    await onTrial(s);
    await s.subscriptions.upgrade("op-1", "org-1", "pv-pro");
    expect(s.state("subscription")[0]).toMatchObject({ planVersionId: "pv-pro", status: "ACTIVE" });
    expect(s.policyLimits()).toEqual(PRO);
    expect(s.state("auditLog").map((a) => a.action)).toEqual(["SUBSCRIPTION_UPDATED"]);
    expect(s.state("auditLog")[0].metadata).toMatchObject({ change: "UPGRADE", toPlanVersionId: "pv-pro" });
    // invalidated once, and by then the new plan was already committed
    expect(s.invalidated).toEqual([{ orgId: "org-1", planVersionIdThen: "pv-pro" }]);
  });

  it("upgrade: a failure while writing limits leaves the old plan, old limits, no audit row, no cache flush", async () => {
    const s = setup();
    await onTrial(s);
    const before = s.snapshot();
    s.flags.rejectWideLimits = true; // PRO's 100 GiB storage quota is the 7th dimension: six writes precede the failure
    await expect(s.subscriptions.upgrade("op-1", "org-1", "pv-pro")).rejects.toThrow(/INT4/);
    expect(s.snapshot()).toEqual(before);
    expect(s.invalidated).toEqual([]);
  });

  it("upgrade: an audit failure rolls the whole change back", async () => {
    const s = setup();
    await onTrial(s);
    const before = s.snapshot();
    s.flags.rejectAudit = true;
    await expect(s.subscriptions.upgrade("op-1", "org-1", "pv-pro")).rejects.toThrow(/audit write rejected/);
    expect(s.snapshot()).toEqual(before);
  });

  it("downgrade: same guarantee, and the impact preview is still required", async () => {
    const s = setup();
    s.state("subscription").push({ id: "sub-1", organizationId: "org-1", planVersionId: "pv-pro", status: "ACTIVE" });
    await s.quotas.materializePolicies("org-1", PRO, "PLAN");
    await expect(s.subscriptions.downgrade("op-1", "org-1", "pv-trial", false)).rejects.toThrow(/impact preview/);
    const before = s.snapshot();
    s.flags.rejectWideLimits = true;
    await expect(s.subscriptions.downgrade("op-1", "org-1", "pv-trial", true)).rejects.toThrow(/INT4/);
    expect(s.snapshot()).toEqual(before);
    s.flags.rejectWideLimits = false;
    const result = await s.subscriptions.downgrade("op-1", "org-1", "pv-trial", true);
    expect(result.subscription.planVersionId).toBe("pv-trial");
    expect(s.policyLimits()).toEqual(TRIAL);
    expect(s.state("auditLog").map((a) => a.metadata.change)).toEqual(["DOWNGRADE"]);
  });

  it("create: a failure leaves no subscription behind", async () => {
    const s = setup();
    s.flags.rejectWideLimits = true;
    await expect(s.subscriptions.create("op-1", { organizationId: "org-1", planVersionId: "pv-trial" })).rejects.toThrow(/INT4/);
    expect(s.state("subscription")).toEqual([]);
    expect(s.state("quotaPolicy")).toEqual([]);
    expect(s.state("auditLog")).toEqual([]);
    expect(s.invalidated).toEqual([]);

    s.flags.rejectWideLimits = false;
    const sub = await s.subscriptions.create("op-1", { organizationId: "org-1", planVersionId: "pv-trial" });
    expect(sub.status).toBe("ACTIVE");
    expect(s.policyLimits()).toEqual(TRIAL);
    expect(s.state("auditLog").map((a) => a.action)).toEqual(["SUBSCRIPTION_CREATED"]);
  });
});

describe("signup is one transaction, quota policies and audit rows included (§62)", () => {
  const config = { productMode: () => "SAAS", isPlatformAdminEmail: () => false, trialDays: () => 14, nodeEnv: () => "test" };
  let ipSeq = 0;
  const input = (email: string, slug: string) => ({ name: "Rudra", email, password: "long-password-1", organizationName: "Acme", slug });
  // a fresh client address per call: the per-IP signup limiter is shared across the test process
  const signup = (s: ReturnType<typeof setup>, email: string, slug: string) => {
    const plans = { latestActiveVersion: async () => ({ id: "pv-trial", quotas: TRIAL }) };
    const svc = new CustomerProvisioningService(s.db, s.audit, config as any, plans as any, s.quotas);
    return svc.signup(input(email, slug), `203.0.113.${++ipSeq}`);
  };
  const empty = (s: ReturnType<typeof setup>) =>
    Object.fromEntries(
      ["user", "emailVerificationToken", "organization", "membership", "workspace", "productTrial", "subscription", "organizationOnboarding", "quotaPolicy", "auditLog"]
        .map((t) => [t, s.state(t).length]),
    );

  it("commits the account, the plan's real quotas (5 GiB storage included) and both audit rows together", async () => {
    const s = setup();
    const res = await signup(s, "new@example.com", "acme-security");
    expect(res.planCode).toBe("TRIAL");
    expect(s.policyLimits()).toEqual(TRIAL);
    expect(s.state("quotaPolicy").every((r) => r.organizationId === res.organization.id && r.source === "PLAN")).toBe(true);
    expect(s.state("auditLog").map((a) => a.action)).toEqual(["ORGANIZATION_PROVISIONED", "TRIAL_STARTED"]);
  });

  it("a quota write that the database rejects leaves NO account — and the same email can sign up again", async () => {
    const s = setup();
    s.flags.rejectWideLimits = true;
    await expect(signup(s, "new@example.com", "acme-security")).rejects.toThrow(/INT4/);
    expect(Object.values(empty(s)).every((n) => n === 0)).toBe(true); // before: a committed user + org + subscription and a 500

    s.flags.rejectWideLimits = false;
    const retry = await signup(s, "new@example.com", "acme-security"); // before: 409 "account already exists"
    expect(retry.organization.slug).toBe("acme-security");
  });

  it("an audit write that fails rolls the whole signup back", async () => {
    const s = setup();
    s.flags.rejectAudit = true;
    await expect(signup(s, "new@example.com", "acme-security")).rejects.toThrow(/audit write rejected/);
    expect(Object.values(empty(s)).every((n) => n === 0)).toBe(true);
  });
});
