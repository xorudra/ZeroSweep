import { AuditService } from "../audit/audit.service";
import { makeProductDb } from "../product/product.fake";
import { PlatformControlDataService } from "./platform-control.service";

/* eslint-disable @typescript-eslint/no-explicit-any */

function setup() {
  const db = makeProductDb();
  return { db, svc: new PlatformControlDataService(db, new AuditService(db)) };
}

const at = (n: number) => new Date(Date.UTC(2026, 0, 1, 0, 0, n));
const event = (n: number, organizationId = "org-1", resourceType = "SupportAccessSession") =>
  ({ id: `a${n}`, organizationId, resourceType, action: "SUPPORT_ACCESS_STARTED", createdAt: at(n) });

describe("supportAuditTrail (§225)", () => {
  it("returns the NEWEST 500 events, oldest first — not the oldest 500", async () => {
    const { db, svc } = setup();
    for (let n = 1; n <= 520; n++) await db.auditLog.create({ data: event(n) });
    const trail = await svc.supportAuditTrail("org-1");
    expect(trail).toHaveLength(500);
    expect(trail[0].id).toBe("a21"); // events 1–20 are the ones that fall off the window
    expect(trail[499].id).toBe("a520"); // the latest event is always there
    const times = trail.map((t: any) => t.createdAt.getTime());
    expect(times).toEqual([...times].sort((a, b) => a - b)); // still chronological
  });

  it("returns every event, oldest first, when there are fewer than 500", async () => {
    const { db, svc } = setup();
    for (const n of [3, 1, 2]) await db.auditLog.create({ data: event(n) });
    expect((await svc.supportAuditTrail("org-1")).map((t: any) => t.id)).toEqual(["a1", "a2", "a3"]);
  });

  it("covers one organization's support-access events only", async () => {
    const { db, svc } = setup();
    await db.auditLog.create({ data: event(1) });
    await db.auditLog.create({ data: event(2, "org-2") });
    await db.auditLog.create({ data: event(3, "org-1", "Organization") });
    expect((await svc.supportAuditTrail("org-1")).map((t: any) => t.id)).toEqual(["a1"]);
  });

  it("refuses a missing organizationId instead of returning every tenant's events", async () => {
    const { db, svc } = setup();
    await db.auditLog.create({ data: event(1, "org-2") });
    await expect(svc.supportAuditTrail(undefined as any)).rejects.toThrow(/organizationId is required/);
    await expect(svc.supportAuditTrail("")).rejects.toThrow(/organizationId is required/);
  });
});
