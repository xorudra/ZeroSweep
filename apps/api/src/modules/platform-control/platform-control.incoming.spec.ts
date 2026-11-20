import { AuditService } from "../audit/audit.service";
import { makeTxDb } from "../product/tx.fake";
import { PlatformControlDataService } from "./platform-control.service";

/* eslint-disable @typescript-eslint/no-explicit-any */

/**
 * The tenant-side inbox (§100–§103): an OWNER/ADMIN approval screen can
 * only work if the tenant can LIST the sessions asked of their own
 * organization. These tests pin the two properties that make the list
 * safe: it is scoped to the caller's organization (never a parameter),
 * and it names the operator so the approver knows who is asking.
 */
function setup() {
  const db = makeTxDb(["supportAccessSession", "auditLog", "user"], {});
  const future = new Date(Date.now() + 3_600_000);
  db.__state.user.push(
    { id: "u-op", name: "Operator One", email: "op@example.com" },
    { id: "u-owner", name: "Olivia Owner", email: "owner@example.com" },
  );
  db.__state.supportAccessSession.push(
    { id: "s1", organizationId: "org-1", operatorId: "u-op", status: "PENDING_APPROVAL", tenantApproved: false, approvedById: null, expiresAt: future, createdAt: new Date() },
    { id: "s2", organizationId: "org-1", operatorId: "u-op", status: "ACTIVE", tenantApproved: true, approvedById: "u-owner", expiresAt: future, createdAt: new Date() },
    { id: "s3", organizationId: "org-2", operatorId: "u-op", status: "PENDING_APPROVAL", tenantApproved: false, approvedById: null, expiresAt: future, createdAt: new Date() },
  );
  const svc = new PlatformControlDataService(db, new AuditService(db));
  return { svc };
}

describe("listIncomingSupportSessions: the tenant approval inbox", () => {
  it("returns only the caller's own organization sessions", async () => {
    const { svc } = setup();
    const items = await svc.listIncomingSupportSessions("org-1");
    expect(items.map((s: any) => s.id).sort()).toEqual(["s1", "s2"]);
    expect(items.every((s: any) => s.organizationId === "org-1")).toBe(true);
  });

  it("resolves the operator and approver to names and emails", async () => {
    const { svc } = setup();
    const items = await svc.listIncomingSupportSessions("org-1");
    const pending = items.find((s: any) => s.id === "s1");
    const active = items.find((s: any) => s.id === "s2");
    expect(pending.operator).toEqual({ id: "u-op", name: "Operator One", email: "op@example.com" });
    expect(pending.approvedBy).toBeNull();
    expect(active.approvedBy).toEqual({ id: "u-owner", name: "Olivia Owner", email: "owner@example.com" });
  });

  it("refuses a missing organization instead of listing every tenant", async () => {
    const { svc } = setup();
    await expect(svc.listIncomingSupportSessions("")).rejects.toThrow(/organizationId is required/);
  });
});
