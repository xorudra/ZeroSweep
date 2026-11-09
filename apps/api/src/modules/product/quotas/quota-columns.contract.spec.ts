import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { EXAMPLE_PLANS } from "@zerosweep/security-sdk";
import { AuditService } from "../../audit/audit.service";
import { createPlanSchema, manualInvoiceSchema, quotaOverrideSchema } from "../dto/product.dto";
import { makeTxDb } from "../tx.fake";
import { QuotaEnforcementService } from "./quota.service";

/* eslint-disable @typescript-eslint/no-explicit-any */

/**
 * The in-memory fakes accept any number, so a quota that does not fit its
 * column passes every unit test and only fails in production — where it
 * failed AFTER the organization had been created. These tests read the
 * Prisma schema and pin the column widths to the values the platform
 * itself hands out.
 */
const INT32_MAX = 2_147_483_647;
const repoRoot = resolve(__dirname, "../../../../../..");
const schema = readFileSync(join(repoRoot, "packages/database/prisma/schema.prisma"), "utf8");

/** The Prisma type of `model.field`, e.g. "Int?" or "Float". Empty if not found. */
function columnType(model: string, field: string): string {
  const body = new RegExp(`\\nmodel ${model} \\{([\\s\\S]*?)\\n\\}`).exec(schema)?.[1] ?? "";
  const line = body
    .split("\n")
    .map((l) => l.replace(/\/\/.*$/, "").trim())
    .find((l) => l.split(/\s+/)[0] === field);
  return line?.split(/\s+/)[1] ?? "";
}

const isWide = (type: string) => /^(Float|BigInt|Decimal)\??$/.test(type);

const planQuotaValues = EXAMPLE_PLANS.flatMap((plan) => Object.values(plan.quotas)).filter((v): v is number => v !== null);
const largestPlanQuota = Math.max(...planQuotaValues);

describe("quota and invoice columns can hold the values the platform produces", () => {
  it("the example plans really do carry quotas beyond 32 bits (the premise of this contract)", () => {
    expect(planQuotaValues.length).toBeGreaterThan(20);
    expect(largestPlanQuota).toBeGreaterThan(INT32_MAX); // e.g. STORAGE_BYTES: 5 GiB and up
  });

  it("QuotaPolicy.limit holds every plan quota, including the 5 GiB+ storage limits", () => {
    const type = columnType("QuotaPolicy", "limit");
    expect(type).not.toBe(""); // the model was found
    expect(isWide(type) || largestPlanQuota <= INT32_MAX).toBe(true);
  });

  it("QuotaOverride.newLimit is as wide as the policy it overrides", () => {
    const type = columnType("QuotaOverride", "newLimit");
    expect(type).not.toBe("");
    expect(isWide(type)).toBe(true);
  });

  it("BillingInvoiceReference.amountCents does not overflow at 21.4M major units", () => {
    const type = columnType("BillingInvoiceReference", "amountCents");
    expect(type).not.toBe("");
    expect(isWide(type)).toBe(true);
  });
});

describe("request validators agree with the columns", () => {
  const override = { organizationId: "6f1c1d2e-5b0a-4d53-9a43-0a9a4d8f2f11", metric: "STORAGE_BYTES", reason: "contract uplift" };

  it("accepts a 100 GiB storage override and rejects what no column can hold exactly", () => {
    expect(quotaOverrideSchema.safeParse({ ...override, newLimit: 107_374_182_400 }).success).toBe(true);
    expect(quotaOverrideSchema.safeParse({ ...override, newLimit: Number.MAX_SAFE_INTEGER }).success).toBe(true);
    expect(quotaOverrideSchema.safeParse({ ...override, newLimit: Number.MAX_SAFE_INTEGER + 1 }).success).toBe(false);
    expect(quotaOverrideSchema.safeParse({ ...override, newLimit: 1e300 }).success).toBe(false);
    expect(quotaOverrideSchema.safeParse({ ...override, newLimit: -1 }).success).toBe(false);
    expect(quotaOverrideSchema.safeParse({ ...override, newLimit: 1.5 }).success).toBe(false);
  });

  it("plan quotas accept byte-sized limits and null (unlimited), refuse negatives", () => {
    const plan = { code: "BIG", name: "Big", productMode: "SAAS" as const, entitlements: [] };
    expect(createPlanSchema.safeParse({ ...plan, quotas: { STORAGE_BYTES: 5_368_709_120, ASSETS: null } }).success).toBe(true);
    expect(createPlanSchema.safeParse({ ...plan, quotas: { ASSETS: -5 } }).success).toBe(false);
    expect(createPlanSchema.safeParse({ ...plan, quotas: { STORAGE_BYTES: Number.MAX_SAFE_INTEGER + 1 } }).success).toBe(false);
  });

  it("an entitlement limit is a 32-bit column: out-of-range is a 400, not a database error", () => {
    const withLimit = (limit: number) => ({
      code: "X1", name: "X", productMode: "SAAS" as const, entitlements: [{ featureKey: "WEB_VAPT", enabled: true, limit }],
    });
    expect(createPlanSchema.safeParse(withLimit(INT32_MAX)).success).toBe(true);
    expect(createPlanSchema.safeParse(withLimit(INT32_MAX + 1)).success).toBe(false);
    expect(createPlanSchema.safeParse(withLimit(-1)).success).toBe(false);
  });

  it("invoice amounts above 32 bits are accepted, unsafe ones are not", () => {
    const invoice = { organizationId: "6f1c1d2e-5b0a-4d53-9a43-0a9a4d8f2f11", externalInvoiceId: "in_1", status: "paid" };
    expect(manualInvoiceSchema.safeParse({ ...invoice, amountCents: 5_000_000_000 }).success).toBe(true);
    expect(manualInvoiceSchema.safeParse({ ...invoice, amountCents: 2 ** 60 }).success).toBe(false);
  });
});

describe("createOverride guards the value it stores", () => {
  function setup() {
    const db = makeTxDb(["quotaOverride", "auditLog"]);
    const quotas = new QuotaEnforcementService(db, new AuditService(db), {} as any);
    return { db, quotas, rows: () => db.__state.quotaOverride as any[] };
  }
  const base = { organizationId: "org-1", metric: "STORAGE_BYTES", reason: "contract uplift" };

  it("stores a limit beyond 32 bits exactly", async () => {
    const { quotas, rows } = setup();
    await quotas.createOverride({ id: "op-1" }, { ...base, newLimit: 107_374_182_400 });
    expect(rows()[0].newLimit).toBe(107_374_182_400);
  });

  it("refuses fractions, negatives, NaN and numbers a double cannot hold exactly — before writing anything", async () => {
    const { db, quotas, rows } = setup();
    for (const newLimit of [1.5, -1, Number.NaN, Number.MAX_SAFE_INTEGER + 1, Number.POSITIVE_INFINITY]) {
      await expect(quotas.createOverride({ id: "op-1" }, { ...base, newLimit })).rejects.toThrow(/whole number/);
    }
    expect(rows()).toEqual([]);
    expect(db.__state.auditLog).toEqual([]);
  });
});
