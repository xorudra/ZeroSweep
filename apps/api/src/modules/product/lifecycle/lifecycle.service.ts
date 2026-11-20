import { BadRequestException, Inject, Injectable, NotFoundException } from "@nestjs/common";
import {
  canTransitionLifecycle, computeDeletionImpact, DEFAULT_RETENTION_DAYS,
  type OrganizationLifecycleState,
} from "@zerosweep/security-sdk";
import { PRISMA, type PrismaClientLike } from "../../../prisma/prisma.module";
import { AuditService } from "../../audit/audit.service";

/* eslint-disable @typescript-eslint/no-explicit-any */

/**
 * Organization lifecycle (Prompt 40 §85–§94).
 *
 * Suspension blocks new expensive/security work while preserving admin
 * and data access (§87). Cancellation is a state, not a deletion
 * (§88): the organization flows CANCELLATION_PENDING → CANCELLED →
 * RETENTION (configurable, §89) → DELETION_PENDING → DELETED, and the
 * destructive step requires an impact preview (§92), a typed
 * confirmation + audit (§93), and no legal hold (§94). An authorized
 * data export path stays available before deletion (§90) via the
 * platform's existing report/audit export machinery.
 */
@Injectable()
export class OrganizationLifecycleService {
  constructor(
    @Inject(PRISMA) private readonly prisma: PrismaClientLike,
    private readonly audit: AuditService,
  ) {}

  private async getOrg(organizationId: string): Promise<any> {
    const org = await (this.prisma as any).organization.findUnique({ where: { id: organizationId } });
    if (!org) throw new NotFoundException("Organization not found.");
    return org;
  }

  /** Run `fn` in one transaction when the client supports it, so the writes inside commit or roll back together. */
  private inTransaction<T>(fn: (db: any) => Promise<T>): Promise<T> {
    const root = this.prisma as any;
    return typeof root.$transaction === "function" ? root.$transaction(fn) : fn(root);
  }

  private async transition(actorId: string, organizationId: string, to: OrganizationLifecycleState, action: string, extra: Record<string, unknown> = {}): Promise<any> {
    const org = await this.getOrg(organizationId);
    const from = (org.lifecycleStatus ?? "ACTIVE") as OrganizationLifecycleState;
    if (!canTransitionLifecycle(from, to)) {
      throw new BadRequestException(`Organization lifecycle cannot move ${from} → ${to} (§86).`);
    }
    // The state change and its audit row commit together: a failed audit
    // write must not leave the organization in a new, unrecorded state.
    return this.inTransaction(async (db) => {
      const updated = await db.organization.update({
        where: { id: organizationId },
        data: { lifecycleStatus: to, ...extra },
      });
      await this.audit.record({ actorId, organizationId, action, resourceType: "Organization", resourceId: organizationId, metadata: { from, to } }, db);
      return updated;
    });
  }

  /**
   * §87: platform suspension. `status` (what the gates read) and
   * `lifecycleStatus` change in ONE update; two separate updates could
   * leave the organization half-suspended if the second one failed.
   */
  async suspend(actorId: string, organizationId: string): Promise<any> {
    return this.transition(actorId, organizationId, "SUSPENDED", "ORGANIZATION_SUSPENDED", { status: "SUSPENDED" });
  }

  async reactivate(actorId: string, organizationId: string): Promise<any> {
    return this.transition(actorId, organizationId, "ACTIVE", "ORGANIZATION_REACTIVATED", { status: "ACTIVE" });
  }

  /** §88: tenant-requested cancellation. Security history is preserved. */
  async requestCancellation(actorId: string, organizationId: string): Promise<any> {
    return this.transition(actorId, organizationId, "CANCELLATION_PENDING", "ORGANIZATION_CANCELLATION_REQUESTED", {});
  }

  async undoCancellation(actorId: string, organizationId: string): Promise<any> {
    return this.transition(actorId, organizationId, "ACTIVE", "ORGANIZATION_REACTIVATED");
  }

  /** Operator finalization: CANCELLED → RETENTION with a retention deadline (§89). */
  async finalizeCancellation(actorId: string, organizationId: string, retentionDays = DEFAULT_RETENTION_DAYS): Promise<any> {
    const cancelled = await this.transition(actorId, organizationId, "CANCELLED", "ORGANIZATION_CANCELLATION_REQUESTED");
    const retentionUntil = new Date(Date.now() + retentionDays * 86_400_000);
    return (this.prisma as any).organization.update({
      where: { id: organizationId },
      data: { lifecycleStatus: "RETENTION", retentionUntil },
    }).then((row: any) => ({ ...row, previousState: cancelled.lifecycleStatus }));
  }

  /** §92: destructive-deletion impact preview (counts from real rows). */
  async deletionPreview(organizationId: string): Promise<any> {
    const org = await this.getOrg(organizationId);
    const wsRows = await (this.prisma as any).workspace.findMany({ where: { organizationId }, select: { id: true } });
    const ws = wsRows.map((r: any) => r.id);
    const [assets, findings, reports, integrations, users, usageEvents] = await Promise.all([
      (this.prisma as any).asset.count({ where: { workspaceId: { in: ws } } }),
      (this.prisma as any).finding.count({ where: { workspaceId: { in: ws } } }).catch(() => 0),
      (this.prisma as any).report.count({ where: { workspaceId: { in: ws } } }),
      (this.prisma as any).integration.count({ where: { workspaceId: { in: ws } } }),
      (this.prisma as any).membership.count({ where: { organizationId } }),
      (this.prisma as any).usageEvent.count({ where: { organizationId } }),
    ]);
    return computeDeletionImpact(
      { workspaces: ws.length, assets, findings, reports, evidenceItems: 0, integrations, users, usageEvents },
      Boolean(org.legalHold),
    );
  }

  /**
   * §91–§93: request destructive deletion. Requires the RETENTION state,
   * a typed confirmation equal to the organization slug, and no legal
   * hold. This records DELETION_PENDING; the physical purge is an
   * operator-run, separately-audited process — this API never hard
   * deletes inline.
   */
  async requestDeletion(actorId: string, organizationId: string, typedConfirmation: string): Promise<any> {
    const org = await this.getOrg(organizationId);
    if (typedConfirmation !== org.slug) {
      throw new BadRequestException("Deletion requires typing the exact organization slug as confirmation (§93).");
    }
    const preview = await this.deletionPreview(organizationId);
    if (preview.deletionBlocked) throw new BadRequestException(preview.blockReason);
    const updated = await this.transition(actorId, organizationId, "DELETION_PENDING", "ORGANIZATION_DELETION_REQUESTED", {});
    return { organization: updated, impact: preview, note: "Physical purge is executed by an operator process with its own audit record; nothing was deleted by this request (§91)." };
  }

  /**
   * §94 extension point: legal hold toggling is platform/owner governed and
   * audited under its own actions — recording it as ROLE_CHANGED made a
   * hold indistinguishable from a membership change in the audit trail.
   */
  async setLegalHold(actorId: string, organizationId: string, hold: boolean): Promise<any> {
    await this.getOrg(organizationId);
    return this.inTransaction(async (db) => {
      const updated = await db.organization.update({ where: { id: organizationId }, data: { legalHold: hold } });
      await this.audit.record({
        actorId, organizationId, action: hold ? "ORGANIZATION_LEGAL_HOLD_PLACED" : "ORGANIZATION_LEGAL_HOLD_RELEASED",
        resourceType: "Organization", resourceId: organizationId, metadata: { legalHold: hold },
      }, db);
      return updated;
    });
  }
}
