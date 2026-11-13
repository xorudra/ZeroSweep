import { Body, ConflictException, Controller, Get, Inject, NotFoundException, Param, Post, Query, Res } from "@nestjs/common";
import { z } from "zod";
import { createHash } from "node:crypto";
import type { Response } from "express";
import { paginationSchema } from "@zerosweep/validation";
import { buildReportSnapshot, renderReport, type ReportFindingInput, type ReportSnapshotDocument } from "@zerosweep/security-sdk";
import { PRISMA, type PrismaClientLike } from "../../prisma/prisma.module";
import { CurrentUser, Roles, type RequestUser } from "../../common/decorators/auth.decorators";
import { parseOrThrow } from "../../common/parse";
import { resolveWorkspace } from "../../common/tenant";
import { AuditService } from "../audit/audit.service";
import { ReportObjectStore } from "./report-storage";

const createReportSchema = z.object({ scanId: z.string().uuid(), format: z.enum(["PDF", "HTML", "JSON", "CSV"]).default("PDF") });

const FORMAT_EXT: Record<string, string> = { PDF: "pdf", HTML: "html", JSON: "json", CSV: "csv" };
const FORMAT_CONTENT_TYPE: Record<string, string> = { PDF: "application/pdf", HTML: "text/html", JSON: "application/json", CSV: "text/csv" };
const FINDINGS_CAP = 500;

const SEVERITY_DEFINITIONS: Record<string, string> = {
  CRITICAL: "Exploitable now with severe impact — remediate immediately.",
  HIGH: "Serious weakness likely to be exploited — remediate within days.",
  MEDIUM: "Real weakness with limited impact or harder exploitation — remediate within weeks.",
  LOW: "Minor weakness or hardening gap — remediate in the normal cycle.",
  INFORMATIONAL: "Observation only — no direct risk, recorded for completeness.",
};

/**
 * Reports are generated at create time from the scan's stored data using
 * the shared reporting engine (@zerosweep/security-sdk): the snapshot
 * builder sanitizes and redacts findings once, and every format renders
 * that same snapshot, so formats can never disagree. The rendered bytes
 * are stored in the artifact bucket and served verbatim on download; the
 * row records their SHA-256 checksum. A report whose rendering fails is
 * marked FAILED — never fabricated as completed.
 */
@Controller("reports")
export class ReportsController {
  constructor(
    @Inject(PRISMA) private readonly prisma: PrismaClientLike,
    private readonly audit: AuditService,
  ) {}

  @Get()
  async list(@CurrentUser() user: RequestUser, @Query() query: unknown) {
    const { page = 1, pageSize = 20 } = parseOrThrow(paginationSchema, query ?? {});
    const workspace = await resolveWorkspace(this.prisma, user);
    const where = { workspaceId: workspace.id } as never;
    const [items, total] = await Promise.all([
      this.prisma.report.findMany({ where, orderBy: { createdAt: "desc" }, skip: (page - 1) * pageSize, take: pageSize }),
      this.prisma.report.count({ where }),
    ]);
    return { items, total, page, pageSize };
  }

  @Post()
  @Roles("OWNER", "ADMIN", "SECURITY_ENGINEER", "ANALYST")
  async create(@CurrentUser() user: RequestUser, @Body() body: unknown) {
    const data = parseOrThrow(createReportSchema, body);
    const workspace = await resolveWorkspace(this.prisma, user);
    const scan = await this.prisma.scan.findFirst({ where: { id: data.scanId, workspaceId: workspace.id } });
    if (!scan) throw new NotFoundException("Scan not found");
    const report = await this.prisma.report.create({
      data: { workspaceId: workspace.id, scanId: scan.id, format: data.format as never, status: "PENDING", generatedBy: user.id },
    });
    const generatedAt = new Date();
    try {
      const { bytes, contentType, checksum } = await this.renderFor(user, { ...report, generatedAt });
      let storageLocation: string | null = null;
      const store = ReportObjectStore.fromEnv();
      if (store) {
        const key = `reports/${report.id}.${FORMAT_EXT[report.format]}`;
        await store.put(key, bytes, contentType);
        storageLocation = key;
      }
      const updated = await this.prisma.report.update({
        where: { id: report.id },
        data: { status: "COMPLETED", generatedAt, checksum, storageLocation },
      });
      await this.audit.record({ actorId: user.id, organizationId: user.organizationId, workspaceId: workspace.id, action: "REPORT_GENERATED", resourceType: "Report", resourceId: report.id, metadata: { status: "COMPLETED", format: report.format, checksum } });
      return updated ?? { ...report, status: "COMPLETED", generatedAt, checksum, storageLocation };
    } catch {
      const failed = await this.prisma.report.update({ where: { id: report.id }, data: { status: "FAILED", generatedAt } }).catch(() => null);
      await this.audit.record({ actorId: user.id, organizationId: user.organizationId, workspaceId: workspace.id, action: "REPORT_GENERATED", resourceType: "Report", resourceId: report.id, metadata: { status: "FAILED", format: report.format } }).catch(() => undefined);
      return failed ?? { ...report, status: "FAILED", generatedAt };
    }
  }

  @Get(":id")
  async get(@CurrentUser() user: RequestUser, @Param("id") id: string) {
    const workspace = await resolveWorkspace(this.prisma, user);
    const report = await this.prisma.report.findFirst({ where: { id, workspaceId: workspace.id } });
    if (!report) throw new NotFoundException("Report not found");
    return report;
  }

  @Get(":id/download")
  async download(@CurrentUser() user: RequestUser, @Param("id") id: string, @Res() res: Response) {
    const workspace = await resolveWorkspace(this.prisma, user);
    const report = await this.prisma.report.findFirst({ where: { id, workspaceId: workspace.id } });
    if (!report) throw new NotFoundException("Report not found");
    if (report.status !== "COMPLETED") throw new ConflictException("Report is not ready for download");
    const filename = `zerosweep-report-${report.id}.${FORMAT_EXT[report.format]}`;
    const store = ReportObjectStore.fromEnv();
    if (report.storageLocation && store) {
      const stored = await store.get(report.storageLocation).catch(() => undefined);
      if (stored) {
        res.setHeader("Content-Type", stored.contentType ?? FORMAT_CONTENT_TYPE[report.format]);
        res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
        res.send(stored.bytes);
        return;
      }
    }
    const { bytes, contentType } = await this.renderFor(user, report);
    res.setHeader("Content-Type", contentType);
    res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
    res.send(bytes);
  }

  /** Render a report row in its format; returns the bytes + their checksum. */
  private async renderFor(user: RequestUser, report: { id: string; scanId: string; workspaceId: string; format: string; generatedAt?: Date | null }) {
    const document = await this.buildDocument(user, report);
    const rendered = renderReport(document, report.format as never);
    const bytes = Buffer.isBuffer(rendered.content) ? rendered.content : Buffer.from(rendered.content as string);
    return { bytes, contentType: rendered.contentType, checksum: createHash("sha256").update(bytes).digest("hex") };
  }

  /** Build the immutable snapshot document for a report from stored scan data. */
  private async buildDocument(user: RequestUser, report: { id: string; scanId: string; workspaceId: string; generatedAt?: Date | null }): Promise<ReportSnapshotDocument> {
    type ScanForReport = {
      id: string;
      status: string;
      assessment?: { name?: string; profile?: string; status?: string; approvedBy?: string | null; target?: { name?: string; value?: string } | null } | null;
      stages?: { type: string; status: string }[];
      executions?: { status: string; tool?: { slug?: string } | null }[];
    };
    const scan = (await this.prisma.scan.findFirst({
      where: { id: report.scanId, workspaceId: report.workspaceId },
      include: {
        assessment: { include: { target: true } },
        stages: { orderBy: { createdAt: "asc" } },
        executions: { include: { tool: true } },
      },
    } as never)) as unknown as ScanForReport | null;
    if (!scan) throw new NotFoundException("Scan not found");
    const rows = await this.prisma.finding.findMany({
      where: { scanId: scan.id, workspaceId: report.workspaceId },
      orderBy: { createdAt: "asc" },
      take: FINDINGS_CAP + 1,
    } as never);
    const capped = rows.length > FINDINGS_CAP;
    const findings: ReportFindingInput[] = (rows as unknown as Record<string, never>[]).slice(0, FINDINGS_CAP).map((f) => ({
      id: f.id,
      title: f.title,
      description: f.description,
      severity: String(f.severity),
      riskScore: null,
      verificationStatus: String(f.verificationStatus),
      lifecycleStatus: String(f.status),
      category: f.owaspCategory ?? null,
      cve: f.cve ?? null,
      cwe: f.cwe ?? null,
      cvssScore: f.cvssScore ?? null,
      host: f.host ?? null,
      endpoint: f.endpoint ?? null,
      remediation: f.remediation ?? null,
      firstSeen: new Date(f.createdAt).toISOString(),
    }));
    const target = scan.assessment?.target ?? undefined;
    const assessment = scan.assessment ?? undefined;
    const stageText = (scan.stages ?? []).map((s) => `${s.type}: ${s.status}`).join(", ");
    const toolText = (scan.executions ?? []).map((e) => `${e.tool?.slug ?? "tool"}: ${e.status}`).join(", ");
    const { document } = buildReportSnapshot({
      reportId: report.id,
      title: `Security Assessment Report — ${target?.name ?? "Scan"}`,
      type: "TECHNICAL_VAPT",
      generatedBy: user.name ?? user.email,
      generatedAt: report.generatedAt ?? new Date(),
      version: "1",
      findings,
      template: {
        id: "core-scan-report",
        name: "Core scan report",
        sections: [],
        severityDefinitions: SEVERITY_DEFINITIONS,
        classification: "CONFIDENTIAL",
        customBlocks: [
          {
            title: "Scope and authorization",
            text: `Target: ${target?.name ?? "—"} (${target?.value ?? "—"}). Assessment: ${assessment?.name ?? "—"} (${assessment?.profile ?? "—"}), status ${assessment?.status ?? "—"}${assessment?.approvedBy ? `, approved by ${assessment.approvedBy}` : ""}. Scan ${scan.id} finished with status ${scan.status}.`,
          },
          {
            title: "Methodology",
            text: `Stages — ${stageText || "none recorded"}. Tools executed — ${toolText || "none"}. Findings come only from executed tools; nothing in this report is fabricated.${capped ? ` Note: findings were capped at the first ${FINDINGS_CAP} for rendering.` : ""}`,
          },
        ],
      },
    });
    return document;
  }
}
