import { AuditService } from "../../audit/audit.service";
import { makeTxDb } from "../tx.fake";
import { OrganizationLifecycleService } from "./lifecycle.service";

/* eslint-disable @typescript-eslint/no-explicit-any */

function setup(opts: { auditRejected?: boolean; org?: Record<string, unknown> } = {}) {
  const db = makeTxDb(["organization", "auditLog"], {
    failWhen: (table, op) => (opts.auditRejected && table === "auditLog" && op === "create" ? "audit write rejected" : undefined),
  });
  db.__state.organization.push({ id: "org-1", slug: "acme", status: "ACTIVE", lifecycleStatus: "ACTIVE", legalHold: false, ...opts.org });
  const svc = new OrganizationLifecycleService(db, new AuditService(db));
  return { db, svc, org: () => db.__state.organization[0] as any, audit: () => db.__state.auditLog as any[] };
}

describe("organization lifecycle: suspend / reactivate (§86–§87)", () => {
  it("suspend moves status and lifecycleStatus in ONE update, with its audit row", async () => {
    const { db, svc, org, audit } = setup();
    await svc.suspend("op-1", "org-1");
    expect(org().status).toBe("SUSPENDED");
    expect(org().lifecycleStatus).toBe("SUSPENDED");
    expect(db.__updateCount()).toBe(1); // a second update is where a half-suspended org came from
    expect(audit().map((a) => a.action)).toEqual(["ORGANIZATION_SUSPENDED"]);
    expect(audit()[0].metadata).toEqual({ from: "ACTIVE", to: "SUSPENDED" });
  });

  it("reactivate restores both columns in ONE update", async () => {
    const { db, svc, org, audit } = setup({ org: { status: "SUSPENDED", lifecycleStatus: "SUSPENDED" } });
    await svc.reactivate("op-1", "org-1");
    expect(org().status).toBe("ACTIVE");
    expect(org().lifecycleStatus).toBe("ACTIVE");
    expect(db.__updateCount()).toBe(1);
    expect(audit().map((a) => a.action)).toEqual(["ORGANIZATION_REACTIVATED"]);
  });

  it("an audit failure rolls the state change back: no unrecorded suspension", async () => {
    const { svc, org, audit } = setup({ auditRejected: true });
    await expect(svc.suspend("op-1", "org-1")).rejects.toThrow(/audit write rejected/);
    expect(org().status).toBe("ACTIVE");
    expect(org().lifecycleStatus).toBe("ACTIVE");
    expect(audit()).toEqual([]);
  });

  it("still refuses illegal transitions and unknown organizations", async () => {
    const { svc, audit } = setup({ org: { lifecycleStatus: "DELETED" } });
    await expect(svc.reactivate("op-1", "org-1")).rejects.toThrow(/cannot move DELETED/);
    await expect(svc.suspend("op-1", "missing")).rejects.toThrow(/not found/);
    expect(audit()).toEqual([]);
  });
});

describe("organization lifecycle: legal hold (§94)", () => {
  it("placing and releasing a hold are audited under their own actions, not ROLE_CHANGED", async () => {
    const { svc, org, audit } = setup();
    await svc.setLegalHold("op-1", "org-1", true);
    expect(org().legalHold).toBe(true);
    await svc.setLegalHold("op-1", "org-1", false);
    expect(org().legalHold).toBe(false);
    expect(audit().map((a) => a.action)).toEqual(["ORGANIZATION_LEGAL_HOLD_PLACED", "ORGANIZATION_LEGAL_HOLD_RELEASED"]);
    expect(audit().map((a) => a.metadata)).toEqual([{ legalHold: true }, { legalHold: false }]);
  });

  it("a failed audit write rolls the hold back", async () => {
    const { svc, org, audit } = setup({ auditRejected: true });
    await expect(svc.setLegalHold("op-1", "org-1", true)).rejects.toThrow(/audit write rejected/);
    expect(org().legalHold).toBe(false);
    expect(audit()).toEqual([]);
  });
});
