"use client";

import { DeploymentsCard } from "@/components/admin/deployments";
import { formatAge, formatCount, formatRelative, humanize, shortCommit } from "@/components/admin/format";
import { OperatorControls } from "@/components/admin/operator-controls";
import { Button, Callout, Card, CardHead, Mono, PageTitle, Pill, TextLink, When } from "@/components/admin/primitives";
import { SloSection } from "@/components/admin/slo-section";
import { EmptyBlock, Section, Skeleton } from "@/components/admin/states";
import { StatusList, overallStatus } from "@/components/admin/status-list";
import { runStatusTone, storageTone } from "@/components/admin/tones";
import type { DeploymentRecord, PlatformOverview, SloItem } from "@/components/admin/types";
import { useAdminData } from "@/components/admin/use-admin-data";
import { cn } from "@/lib/utils";
import type { ReactNode } from "react";

/**
 * Platform operations: live health, release identity, operator controls,
 * storage/backup/queue state, measured SLOs and the deployment record.
 *
 * Honesty rules this screen keeps:
 *  - every figure is read from the API; a failed load says so, it never
 *    shows zeros;
 *  - operator controls say what they actually stop (see control-info.ts);
 *  - an SLO nothing measured shows "no figure claimed", never a number;
 *  - a production-config check that does not run outside production is not
 *    reported as "valid".
 */

export default function PlatformOpsPage() {
  const overview = useAdminData<PlatformOverview>("/platform/overview");
  const slos = useAdminData<{ items: SloItem[] }>("/platform/slos");
  const deployments = useAdminData<{ items: DeploymentRecord[] }>("/platform/deployments");

  const refresh = () => { overview.reload(); slos.reload(); deployments.reload(); };
  const generatedAt = overview.state.status === "ready" ? overview.state.data.generatedAt : null;
  const environment = overview.state.status === "ready" ? overview.state.data.release.environment : undefined;
  // A 403 on the overview means the account is not a platform administrator;
  // the other two endpoints would answer the same, so say it once.
  const closed = overview.state.status === "forbidden";

  return (
    <div>
      <PageTitle
        title="Platform operations"
        lead="Deployment health, release identity, operator controls and measured service-level objectives for this installation. Every value is measured or persisted; nothing is estimated."
        actions={
          <>
            {generatedAt ? <span className="text-xs tabular-nums text-zs-dim">Updated {formatRelative(generatedAt)}</span> : null}
            <Button onClick={refresh} disabled={overview.state.status === "loading"}>Refresh</Button>
          </>
        }
      />
      <div className="grid gap-4">
        <Section state={overview.state} onRetry={overview.reload} loading={<OverviewSkeleton />}>
          {(o) => <OverviewRows o={o} onChanged={overview.reload} />}
        </Section>
        {closed ? null : (
          <>
            <SloSection state={slos.state} onRetry={slos.reload} />
            <DeploymentsCard
              state={deployments.state}
              onRetry={deployments.reload}
              environment={environment}
              onRecorded={() => { deployments.reload(); overview.reload(); }}
            />
          </>
        )}
      </div>
    </div>
  );
}

function OverviewSkeleton() {
  return (
    <div className="grid gap-4" role="status" aria-live="polite">
      <span className="sr-only">Loading platform operations…</span>
      <div className="flex flex-wrap gap-4">
        {[0, 1, 2].map((i) => <Skeleton key={i} className="h-[280px] min-w-0 flex-[1_1_280px]" />)}
      </div>
      <Skeleton className="h-[420px]" />
    </div>
  );
}

// ---------------------------------------------------------------------------
// Everything that comes from GET /platform/overview
// ---------------------------------------------------------------------------

function OverviewRows({ o, onChanged }: { o: PlatformOverview; onChanged: () => void }) {
  const overall = overallStatus(o.status);
  return (
    <>
      <div className="flex flex-wrap items-stretch gap-4">
        <Card labelledBy="h-status" className="flex-[1_1_280px]">
          <CardHead id="h-status" title="Platform status" right={<Pill tone={overall.tone}>{overall.text}</Pill>} />
          <StatusList checks={o.checks} />
          <p className="mt-3 text-xs leading-relaxed text-zs-dim">
            “Not configured” means the check is skipped on this installation. It does not mean the service passed.
          </p>
        </Card>
        <ReleaseCard release={o.release} />
        <ConfigCard config={o.productionConfig} />
      </div>
      <OperatorControls control={o.control} onChanged={onChanged} />
      <InfrastructureRow o={o} onRefresh={onChanged} />
    </>
  );
}

function DefRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-3">
      <dt className="text-zs-dim">{label}</dt>
      <dd className="min-w-0 break-words text-right tabular-nums text-zs-text">{children}</dd>
    </div>
  );
}

function ReleaseCard({ release }: { release: PlatformOverview["release"] }) {
  const rec = release.recordedDeployment;
  const running = release.commit.toLowerCase();
  const recorded = rec?.commit.toLowerCase() ?? "";
  // Only compare when both sides name a commit; a recorded short SHA matches a longer one it prefixes.
  const differs = rec !== null && running !== "unknown" && recorded !== "" && !running.startsWith(recorded) && !recorded.startsWith(running);
  return (
    <Card labelledBy="h-release" className="flex-[1_1_280px]">
      <CardHead id="h-release" title="Release" right={<Pill tone="info">{release.environment}</Pill>} />
      <dl className="mt-4 grid gap-3 text-[13px]">
        <DefRow label="Version"><Mono>{release.version}</Mono></DefRow>
        <DefRow label="Commit"><Mono title={release.commit}>{shortCommit(release.commit)}</Mono></DefRow>
      </dl>
      {release.version === "dev" || release.commit === "unknown" ? (
        <p className="mt-3 text-xs leading-relaxed text-zs-dim">
          This build did not set {[release.version === "dev" ? "RELEASE_VERSION" : null, release.commit === "unknown" ? "GIT_COMMIT" : null].filter(Boolean).join(" or ")},
          so it does not say what is running.
        </p>
      ) : null}
      <div className="mt-4 border-t border-zs-line2 pt-4">
        <p className="text-xs font-medium text-zs-muted">Last recorded deployment</p>
        {rec ? (
          <>
            <p className="mt-2 flex flex-wrap items-center gap-2 text-[13px] text-zs-text">
              <Mono>{rec.version}</Mono>
              <Mono className="text-zs-dim">{shortCommit(rec.commit)}</Mono>
              <Pill tone={runStatusTone(rec.status)}>{humanize(rec.status)}</Pill>
            </p>
            <p className="mt-1 text-xs text-zs-dim">
              <When value={rec.startedAt} />{rec.migrationVersion ? ` · migration ${rec.migrationVersion}` : ""}
            </p>
            {differs ? (
              <Callout tone="warn" className="mt-3">
                The recorded deployment does not match the commit this server is running. Deployments are recorded by operators, so the record may simply be out of date.
              </Callout>
            ) : null}
          </>
        ) : (
          <p className="mt-2 text-xs text-zs-dim">No deployment has been recorded yet.</p>
        )}
      </div>
    </Card>
  );
}

function ConfigCard({ config }: { config: PlatformOverview["productionConfig"] }) {
  const evaluated = config.mode === "production" || config.mode === "staging";
  const total = config.violations.length + config.legacyViolations.length;
  const pill =
    total > 0 ? <Pill tone="err">{total} violation{total === 1 ? "" : "s"}</Pill>
    : evaluated ? <Pill tone="ok">valid</Pill>
    : <Pill>not evaluated</Pill>;
  return (
    <Card labelledBy="h-config" className="flex-[1_1_280px]">
      <CardHead id="h-config" title="Production configuration" right={pill} />
      <p className="mt-4 flex items-baseline justify-between gap-3 text-[13px]">
        <span className="text-zs-dim">Mode</span><Mono className="text-zs-text">{config.mode}</Mono>
      </p>
      {total > 0 ? (
        <ul className="mt-3 grid gap-2">
          {config.violations.map((v, i) => (
            <li key={`${v.group}-${v.rule}-${i}`} className="rounded-lg border border-zs-err/35 bg-zs-inset px-3 py-2 text-xs">
              <Mono className="text-zs-err-t">{v.group ? `${v.group} · ` : ""}{v.rule ?? "rule"}</Mono>
              {v.message ? <span className="mt-1 block text-zs-muted">{v.message}</span> : null}
            </li>
          ))}
          {config.legacyViolations.map((v) => (
            <li key={v} className="rounded-lg border border-zs-err/35 bg-zs-inset px-3 py-2 text-xs text-zs-muted">{v}</li>
          ))}
        </ul>
      ) : evaluated ? (
        <p className="mt-3 text-xs leading-relaxed text-zs-muted">No production rule is violated.</p>
      ) : (
        <p className="mt-3 text-xs leading-relaxed text-zs-muted">
          The production rules are only evaluated in production and staging, so there is nothing to report in <Mono>{config.mode}</Mono>.
          That is not a statement that this configuration would pass.
        </p>
      )}
      <p className="mt-3 text-xs leading-relaxed text-zs-dim">Rule names only — secret values are never returned.</p>
    </Card>
  );
}

// ---- storage, backups, queue backlog ------------------------------------------

function InfrastructureRow({ o, onRefresh }: { o: PlatformOverview; onRefresh: () => void }) {
  const storage = storageTone(o.storage.status);
  const backup = o.backups.latest;
  // A queue the API could not read comes back flagged (available: false) with placeholder
  // counts. Those are not zeros that were measured, so they are left out of every total — and
  // when Redis itself is reported down the whole snapshot is treated as unavailable.
  const readable = o.queues.filter((q) => q.available !== false);
  const unreadable = o.queues.length - readable.length;
  const redisDown = o.checks.redis?.status === "down";
  const noBacklogData = o.queues.length === 0 || readable.length === 0 || redisDown;
  const waiting = readable.reduce((n, q) => n + q.waiting, 0);
  const active = readable.reduce((n, q) => n + q.active, 0);
  const failed = readable.reduce((n, q) => n + q.failed, 0);
  const paused = readable.filter((q) => q.paused).length;
  const ages = readable.map((q) => q.oldestWaitingAgeMs).filter((a): a is number => a !== null);
  return (
    <div className="flex flex-wrap items-stretch gap-4">
      <Card labelledBy="h-storage" className="flex-[1_1_280px]">
        <CardHead id="h-storage" title="Storage & backups" right={<TextLink href="/admin/platform/backups">Open backups →</TextLink>} />
        <dl className="mt-4 grid gap-3 text-[13px]">
          <DefRow label="Object storage"><Pill tone={storage.tone}>{storage.label}</Pill></DefRow>
          <DefRow label="Endpoint"><Mono>{o.storage.endpoint}</Mono></DefRow>
        </dl>
        <p className="mt-3 text-xs leading-relaxed text-zs-dim">{o.storage.note}</p>
        <div className="mt-4 border-t border-zs-line2 pt-4">
          <p className="text-xs font-medium text-zs-muted">Latest backup</p>
          {backup ? (
            <>
              <p className="mt-2 flex flex-wrap items-center gap-2 text-[13px] text-zs-text">
                {humanize(backup.kind)}
                <Pill tone={runStatusTone(backup.status)}>{humanize(backup.status)}</Pill>
                <Pill tone={backup.encrypted ? "ok" : "err"}>{backup.encrypted ? "Encrypted" : "Not encrypted"}</Pill>
              </p>
              <p className="mt-1 text-xs text-zs-dim"><When value={backup.startedAt} /></p>
            </>
          ) : (
            <p className="mt-2 text-xs font-medium text-zs-warn">No backup has been recorded yet.</p>
          )}
        </div>
      </Card>

      <Card labelledBy="h-backlog" className="flex-[1_1_280px]">
        <CardHead id="h-backlog" title="Queue backlog" right={<TextLink href="/admin/platform/queues">Open queues →</TextLink>} />
        {noBacklogData ? (
          <div className="mt-4">
            <EmptyBlock title="Queue state unavailable" action={<Button onClick={onRefresh}>Check again</Button>}>
              {redisDown
                ? "The queue service (Redis) is reported down, so any counts would be placeholders. This is not a report of an empty backlog."
                : "The queue service could not be read, so there is no backlog figure to show. This is not a report of an empty backlog."}
            </EmptyBlock>
          </div>
        ) : (
          <>
            <dl className="mt-4 grid grid-cols-3 gap-3">
              {[
                { label: "Waiting", value: waiting, tone: "text-zs-text" },
                { label: "Active", value: active, tone: "text-zs-text" },
                { label: "Failed", value: failed, tone: failed > 0 ? "text-zs-err-t" : "text-zs-text" },
              ].map((s) => (
                <div key={s.label} className="rounded-lg border border-zs-line2 bg-zs-inset p-3">
                  <dt className="text-xs text-zs-dim">{s.label}</dt>
                  <dd className={cn("mt-2 text-2xl font-medium tabular-nums", s.tone)}>{formatCount(s.value)}</dd>
                </div>
              ))}
            </dl>
            <p className="mt-3 text-xs leading-relaxed text-zs-dim">
              Across {readable.length} queue{readable.length === 1 ? "" : "s"}
              {unreadable > 0 ? ` · ${unreadable} could not be read and ${unreadable === 1 ? "is" : "are"} not counted` : ""}
              {paused > 0 ? ` · ${paused} paused` : ""}
              {` · oldest waiting job ${ages.length ? formatAge(Math.max(...ages)) : "—"}`}
            </p>
          </>
        )}
      </Card>
    </div>
  );
}
