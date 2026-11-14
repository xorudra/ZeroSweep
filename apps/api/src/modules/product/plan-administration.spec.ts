import { AuditService } from "../audit/audit.service";
import { PlansService } from "./plans/plans.service";
import { makeProductDb, seedPlan } from "./product.fake";
import { makeTxDb } from "./tx.fake";

/* eslint-disable @typescript-eslint/no-explicit-any */

/**
 * Plan administration (§6–§9) as the platform console drives it.
 *
 * A plan is several rows — the plan, a version, that version's entitlements —
 * plus an audit row. The atomic tests run against a database double with REAL
 * rollback semantics (tx.fake.ts) and inject the failure a real database can
 * produce part-way through, to prove the writes commit together or not at
 * all. The listing and the status-audit tests run on the ordinary product
 * double, which supports `include`.
 */
const WEB = { featureKey: "WEB_VAPT", enabled: true };
const SSO = { featureKey: "SSO", enabled: true };
const API = { featureKey: "API_VAPT", enabled: false };

const TABLES = ["productPlan", "planVersion", "planEntitlement", "auditLog"];

function setup() {
  const flags = { rejectEntitlement: undefined as string | undefined, rejectAudit: false };
  const db = makeTxDb(TABLES, {
    failWhen: (table, op, data) => {
      if (table === "planEntitlement" && op === "create" && data.featureKey === flags.rejectEntitlement) return "entitlement write rejected";
      if (table === "auditLog" && op === "create" && flags.rejectAudit) return "audit write rejected";
      return undefined;
    },
  });
  const plans = new PlansService(db, new AuditService(db));
  const state = (t: string) => db.__state[t] as any[];
  const snapshot = () => JSON.parse(JSON.stringify(Object.fromEntries(TABLES.map((t) => [t, db.__state[t]]))));
  const entitlementKeys = (planVersionId: string) => state("planEntitlement").filter((e) => e.planVersionId === planVersionId).map((e) => e.featureKey);
  const lastAudit = () => state("auditLog")[state("auditLog").length - 1];
  return { db, flags, plans, state, snapshot, entitlementKeys, lastAudit };
}

const newPlan = (over: Record<string, unknown> = {}) => ({ code: "PRO", name: "Pro", productMode: "SAAS", entitlements: [WEB, SSO], quotas: { ASSETS: 10 }, ...over });

describe("createPlan commits the plan, its first version, its entitlements and its audit row together", () => {
  it("writes all of them", async () => {
    const s = setup();
    const plan = await s.plans.createPlan("op-1", newPlan());
    expect(s.state("productPlan").map((p) => [p.code, p.status])).toEqual([["PRO", "DRAFT"]]);
    const versions = s.state("planVersion");
    expect(versions.map((v) => [v.planId, v.version, v.quotas])).toEqual([[plan.id, 1, { ASSETS: 10 }]]);
    expect(s.entitlementKeys(versions[0].id)).toEqual(["WEB_VAPT", "SSO"]);
    expect(s.state("auditLog").map((a) => [a.actorId, a.action, a.resourceId, a.metadata])).toEqual([
      ["op-1", "PLAN_CREATED", plan.id, { code: "PRO", productMode: "SAAS" }],
    ]);
  });

  it("a rejected entitlement write leaves nothing behind — no plan without a version, no half-written entitlements — and the code is free again", async () => {
    const s = setup();
    s.flags.rejectEntitlement = "SSO"; // the second of two: WEB_VAPT was already written when this fails
    await expect(s.plans.createPlan("op-1", newPlan())).rejects.toThrow(/entitlement write rejected/);
    expect(s.snapshot()).toEqual({ productPlan: [], planVersion: [], planEntitlement: [], auditLog: [] });
    s.flags.rejectEntitlement = undefined;
    await expect(s.plans.createPlan("op-1", newPlan())).resolves.toMatchObject({ code: "PRO" }); // not blocked by a half-created plan
  });

  it("a rejected audit write rolls the whole creation back", async () => {
    const s = setup();
    s.flags.rejectAudit = true;
    await expect(s.plans.createPlan("op-1", newPlan())).rejects.toThrow(/audit write rejected/);
    expect(s.snapshot()).toEqual({ productPlan: [], planVersion: [], planEntitlement: [], auditLog: [] });
  });

  it("still refuses a duplicate code and a safety invariant before writing anything", async () => {
    const s = setup();
    await s.plans.createPlan("op-1", newPlan());
    const before = s.snapshot();
    await expect(s.plans.createPlan("op-1", newPlan())).rejects.toThrow(/already exists/);
    await expect(s.plans.createPlan("op-1", newPlan({ code: "EVIL", entitlements: [{ featureKey: "SCANNER_SAFETY", enabled: false }] }))).rejects.toThrow(/safety invariant/);
    expect(s.snapshot()).toEqual(before);
  });
});

describe("updatePlan commits the new version, its entitlements, any rename and its audit row together", () => {
  it("adds version 2 beside version 1, renames the plan and records the new version", async () => {
    const s = setup();
    const plan = await s.plans.createPlan("op-1", newPlan({ entitlements: [WEB] }));
    const v2 = await s.plans.updatePlan("op-2", plan.id, { name: "Pro Plus", entitlements: [WEB, SSO], quotas: { ASSETS: 20 } });
    expect(v2.version).toBe(2);
    const versions = s.state("planVersion");
    expect(versions.map((v) => v.version)).toEqual([1, 2]);
    expect(s.entitlementKeys(versions[0].id)).toEqual(["WEB_VAPT"]); // history is not rewritten
    expect(s.entitlementKeys(versions[1].id)).toEqual(["WEB_VAPT", "SSO"]);
    expect(s.state("productPlan")[0].name).toBe("Pro Plus");
    expect(s.lastAudit()).toMatchObject({ actorId: "op-2", action: "PLAN_UPDATED", resourceId: plan.id, metadata: { newVersion: 2 } });
  });

  it("keeps the previous quotas when the request omits them", async () => {
    const s = setup();
    const plan = await s.plans.createPlan("op-1", newPlan({ quotas: { ASSETS: 10, USERS: 2 } }));
    const v2 = await s.plans.updatePlan("op-1", plan.id, { entitlements: [WEB] });
    expect(v2.quotas).toEqual({ ASSETS: 10, USERS: 2 });
  });

  it("a rejected entitlement write leaves the plan exactly as it was: no version 2, no stray entitlement, no rename, no audit row", async () => {
    const s = setup();
    const plan = await s.plans.createPlan("op-1", newPlan());
    const before = s.snapshot();
    s.flags.rejectEntitlement = "SSO"; // WEB_VAPT, written first, must go too
    await expect(s.plans.updatePlan("op-1", plan.id, { name: "Renamed", entitlements: [WEB, SSO] })).rejects.toThrow(/entitlement write rejected/);
    expect(s.snapshot()).toEqual(before);
  });

  it("a rejected audit write rolls the whole update back", async () => {
    const s = setup();
    const plan = await s.plans.createPlan("op-1", newPlan());
    const before = s.snapshot();
    s.flags.rejectAudit = true;
    await expect(s.plans.updatePlan("op-1", plan.id, { name: "Renamed", entitlements: [WEB] })).rejects.toThrow(/audit write rejected/);
    expect(s.snapshot()).toEqual(before);
  });

  it("an unknown plan is a 404 and writes nothing", async () => {
    const s = setup();
    await expect(s.plans.updatePlan("op-1", "nope", { entitlements: [WEB] })).rejects.toThrow(/Plan not found/);
    expect(s.snapshot()).toEqual({ productPlan: [], planVersion: [], planEntitlement: [], auditLog: [] });
  });
});

describe("setPlanStatus audits every change, with its status write", () => {
  it("activating is PLAN_ACTIVATED, with the plan code and the status it came from", async () => {
    const s = setup();
    const plan = await s.plans.createPlan("op-1", newPlan());
    await s.plans.setPlanStatus("op-2", plan.id, "ACTIVE");
    expect(s.state("productPlan")[0].status).toBe("ACTIVE");
    expect(s.lastAudit()).toMatchObject({ actorId: "op-2", action: "PLAN_ACTIVATED", resourceType: "ProductPlan", resourceId: plan.id });
    expect(s.lastAudit().metadata).toEqual({ code: "PRO", from: "DRAFT" });
  });

  for (const to of ["DEPRECATED", "RETIRED", "DRAFT"]) {
    it(`${to} is audited as PLAN_UPDATED with the old and the new status (it was not audited at all before)`, async () => {
      const s = setup();
      const plan = await s.plans.createPlan("op-1", newPlan());
      await s.plans.setPlanStatus("op-1", plan.id, "ACTIVE");
      const auditedBefore = s.state("auditLog").length;
      await s.plans.setPlanStatus("op-2", plan.id, to);
      expect(s.state("productPlan")[0].status).toBe(to);
      expect(s.state("auditLog")).toHaveLength(auditedBefore + 1);
      expect(s.lastAudit()).toMatchObject({ actorId: "op-2", action: "PLAN_UPDATED", resourceType: "ProductPlan", resourceId: plan.id });
      expect(s.lastAudit().metadata).toEqual({ code: "PRO", status: { from: "ACTIVE", to } });
    });
  }

  it("a rejected audit write leaves the status as it was", async () => {
    const s = setup();
    const plan = await s.plans.createPlan("op-1", newPlan());
    await s.plans.setPlanStatus("op-1", plan.id, "ACTIVE");
    const before = s.snapshot();
    s.flags.rejectAudit = true;
    await expect(s.plans.setPlanStatus("op-1", plan.id, "RETIRED")).rejects.toThrow(/audit write rejected/);
    expect(s.snapshot()).toEqual(before);
    expect(s.state("productPlan")[0].status).toBe("ACTIVE"); // not retired without a record
  });

  it("an invalid status or an unknown plan is refused and nothing is audited", async () => {
    const s = setup();
    const plan = await s.plans.createPlan("op-1", newPlan());
    const before = s.snapshot();
    await expect(s.plans.setPlanStatus("op-1", plan.id, "PAUSED")).rejects.toThrow(/Invalid plan status/);
    await expect(s.plans.setPlanStatus("op-1", "nope", "ACTIVE")).rejects.toThrow(/Plan not found/);
    expect(s.snapshot()).toEqual(before);
  });
});

describe("listPlans returns each plan's newest version together with its entitlements", () => {
  function stack() {
    const db = makeProductDb();
    return { db, plans: new PlansService(db as never, new AuditService(db as never)) };
  }

  it("carries the entitlements of the newest version only — not those of an older one", async () => {
    const { db, plans } = stack();
    const { plan } = await seedPlan(db, "A_PLAN", "SAAS", [{ featureKey: "WEB_VAPT", enabled: true }]);
    await plans.updatePlan("op-1", plan.id, { entitlements: [WEB, SSO, API] }); // version 2
    const row = (await plans.listPlans()).find((p) => p.code === "A_PLAN");
    expect(row.latestVersion.version).toBe(2);
    expect(row.latestVersion.entitlements.map((e: any) => [e.featureKey, e.enabled]).sort()).toEqual([["API_VAPT", false], ["SSO", true], ["WEB_VAPT", true]]);
  });

  it("a version that switches nothing on has an empty list, so a missing list can only mean an older API", async () => {
    const { db, plans } = stack();
    await seedPlan(db, "B_EMPTY", "SAAS", []);
    const row = (await plans.listPlans()).find((p) => p.code === "B_EMPTY");
    expect(row.latestVersion.entitlements).toEqual([]);
  });

  it("a plan row with no version at all lists with a null latestVersion", async () => {
    const { db, plans } = stack();
    await db.productPlan.create({ data: { code: "C_BARE", name: "C", status: "DRAFT", productMode: "SAAS" } });
    const row = (await plans.listPlans()).find((p) => p.code === "C_BARE");
    expect(row.latestVersion).toBeNull();
  });

  it("is ordered by code", async () => {
    const { db, plans } = stack();
    for (const code of ["B_PLAN", "C_PLAN", "A_PLAN"]) await seedPlan(db, code, "SAAS", []);
    expect((await plans.listPlans()).map((p) => p.code)).toEqual(["A_PLAN", "B_PLAN", "C_PLAN"]);
  });
});
