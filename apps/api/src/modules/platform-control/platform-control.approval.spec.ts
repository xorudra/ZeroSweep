import { AuditService } from "../audit/audit.service";
import { makeTxDb } from "../product/tx.fake";
import { PlatformControlDataService } from "./platform-control.service";

/* eslint-disable @typescript-eslint/no-explicit-any */

const AUDIT_REJECTED = "Invalid value for argument `action`. Expected AuditAction.";

function setup(opts: { auditRejected?: boolean } = {}) {
  const db = makeTxDb(["supportAccessSession", "auditLog"], {
    failWhen: (table, op) => (opts.auditRejected && table === "auditLog" && op === "create" ? AUDIT_REJECTED : undefined),
  });
  db.__state.supportAccessSession.push({
    id: "s1", organizationId: "org-1", status: "PENDING_APPROVAL", tenantApproved: false,
    approvedById: null, startedAt: null, expiresAt: new Date(Date.now() + 3_600_000),
  });
  const svc = new PlatformControlDataService(db, new AuditService(db));
  return { db, svc, sessions: () => db.__state.supportAccessSession as any[], audit: () => db.__state.auditLog as any[] };
}

describe("approveSupportSession: the approval and its audit row commit together (§103/§225)", () => {
  it("records SUPPORT_ACCESS_APPROVED in the same transaction as the approval", async () => {
    const { svc, sessions, audit } = setup();
    const updated = await svc.approveSupportSession("org-1", "s1", "u-owner");
    expect(updated.status).toBe("ACTIVE");
    expect(sessions()[0].status).toBe("ACTIVE");
    expect(sessions()[0].approvedById).toBe("u-owner");
    expect(audit().map((a) => a.action)).toEqual(["SUPPORT_ACCESS_APPROVED"]);
    expect(audit()[0]).toMatchObject({
      actorId: "u-owner", organizationId: "org-1", resourceType: "SupportAccessSession", resourceId: "s1",
    });
  });

  it("an audit failure rolls the approval back: no ACTIVE session without an audit row", async () => {
    const { svc, sessions, audit } = setup({ auditRejected: true });
    await expect(svc.approveSupportSession("org-1", "s1", "u-owner")).rejects.toThrow(/AuditAction/);
    expect(sessions()[0].status).toBe("PENDING_APPROVAL");
    expect(sessions()[0].approvedById).toBeNull();
    expect(audit()).toEqual([]);
  });

  it("still refuses sessions that are not pending or that already expired", async () => {
    const { svc, sessions, audit } = setup();
    sessions()[0].expiresAt = new Date(Date.now() - 1000);
    await expect(svc.approveSupportSession("org-1", "s1", "u-owner")).rejects.toThrow(/expired/);
    sessions()[0].expiresAt = new Date(Date.now() + 3_600_000);
    sessions()[0].status = "ENDED";
    await expect(svc.approveSupportSession("org-1", "s1", "u-owner")).rejects.toThrow(/only PENDING_APPROVAL/);
    expect(audit()).toEqual([]);
  });

  it("works against a client without $transaction (unit-test doubles)", async () => {
    const { db, svc, audit } = setup();
    delete db.$transaction;
    await svc.approveSupportSession("org-1", "s1", "u-owner");
    expect(audit().map((a) => a.action)).toEqual(["SUPPORT_ACCESS_APPROVED"]);
  });
});
