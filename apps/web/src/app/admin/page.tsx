"use client";

import { BarRow, Sparkline, StackBar, sparkSummary } from "@/components/admin/charts";
import { formatCount, formatDate, formatRelative, humanize } from "@/components/admin/format";
import { Button, Callout, Card, CardHead, Kpi, KpiGrid, PageTitle, Pill, Src, TableWrap, Td, TextLink, Th, toneText } from "@/components/admin/primitives";
import { EmptyBlock, Section, Skeleton } from "@/components/admin/states";
import { StatusList, needsAttention, overallStatus } from "@/components/admin/status-list";
import { Topology } from "@/components/admin/Topology";
import type { DashboardData, WindowStat } from "@/components/admin/types";
import { useAdminData } from "@/components/admin/use-admin-data";

/**
 * Admin overview. Every value comes from GET /platform/dashboard — real row
 * counts and live health checks only; an empty table says so instead of
 * showing sample rows, and a failed load says so instead of showing zeros.
 * Above the numbers, a line names any service that is down or not configured and links to Platform ops.
 */

const SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
/** Severity is the one place on this screen with several hues, and each one means something: warm for what needs action, grey for the rest. */
const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: "rgb(var(--zs-err))", HIGH: "rgb(var(--zs-sev-high))", MEDIUM: "rgb(var(--zs-warn))", LOW: "rgb(var(--zs-muted))", INFO: "rgb(var(--zs-dim) / 0.6)",
};
const NEUTRAL_BAR = "rgb(var(--zs-dim))";
const SCAN_ORDER = ["COMPLETED", "RUNNING", "QUEUED", "PENDING", "PAUSED", "FAILED", "CANCELLED"];
const SCAN_COLORS: Record<string, string> = {
  COMPLETED: "rgb(var(--zs-ok))", RUNNING: "rgb(var(--zs-accent))", QUEUED: "rgb(var(--zs-dim))", PENDING: "rgb(var(--zs-dim))",
  PAUSED: "rgb(var(--zs-warn))", FAILED: "rgb(var(--zs-err))", CANCELLED: "rgb(var(--zs-ctl-line))",
};

/**
 * The change against the prior window. The arrow shows direction and nothing more: whether up is good depends on
 * the metric (more findings is not good news), so it carries no verdict colour. Zero is "no change", not an arrow.
 */
function Delta({ w }: { w: WindowStat }) {
  if (w.deltaPct === null) return <Pill dot={false}>no baseline</Pill>;
  if (w.deltaPct === 0) return <Pill dot={false}>no change</Pill>;
  const up = w.deltaPct > 0;
  return (
    <Pill dot={false}>
      <span aria-hidden="true">{up ? "↗" : "↘"}</span>
      {Math.abs(w.deltaPct)}%<span className="sr-only">{up ? " up" : " down"}</span>
    </Pill>
  );
}

function sortBy<T>(rows: T[], key: (r: T) => string, order: string[]): T[] {
  const rank = (r: T) => { const i = order.indexOf(key(r)); return i === -1 ? order.length : i; };
  return [...rows].sort((a, b) => rank(a) - rank(b));
}

function OverviewSkeleton() {
  return (
    <div className="grid gap-4" role="status" aria-live="polite">
      <span className="sr-only">Loading the platform overview…</span>
      <KpiGrid count={4}>
        {[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-[132px]" />)}
      </KpiGrid>
      <div className="flex flex-wrap gap-4">
        <Skeleton className="h-[420px] min-w-0 flex-[2_1_600px]" />
        <Skeleton className="h-[420px] min-w-0 flex-[1_1_280px]" />
      </div>
    </div>
  );
}

export default function AdminOverviewPage() {
  const { state, reload } = useAdminData<DashboardData>("/platform/dashboard");
  const me = useAdminData<{ name?: string; email?: string }>("/auth/me");
  const who = me.state.status === "ready" ? (me.state.data.name || me.state.data.email) : null;

  return (
    <div>
      <PageTitle
        title="Platform overview"
        lead={who ? `Signed in as ${who}. Live platform state — nothing here is sampled or estimated.` : "Live platform state — nothing here is sampled or estimated."}
        actions={
          <>
            {state.status === "ready" ? <span className="text-xs tabular-nums text-zs-dim">Updated {formatRelative(state.data.generatedAt)}</span> : null}
            <Button onClick={reload} disabled={state.status === "loading"}>Refresh</Button>
          </>
        }
      />
      <Section state={state} onRetry={reload} loading={<OverviewSkeleton />}>
        {(d) => <Overview d={d} onRefresh={reload} />}
      </Section>
    </div>
  );
}

function Overview({ d, onRefresh }: { d: DashboardData; onRefresh: () => void }) {
  const kpis = [
    { label: "Organizations", value: d.counts.organizations, w: d.windows.organizations },
    { label: "Users", value: d.counts.users, w: d.windows.users },
    { label: "Scans", value: d.counts.scans, w: d.windows.scans },
    { label: "Findings", value: d.counts.findings, w: d.windows.findings },
  ];
  const overall = overallStatus(d.health.status);
  const attention = needsAttention(d.health.checks);

  const sev = sortBy(d.findingsBySeverity, (r) => r.severity, SEVERITY_ORDER);
  const sevMax = Math.max(0, ...sev.map((r) => r.count));
  const scanSegs = sortBy(Object.entries(d.scansByStatus).map(([name, n]) => ({ name, n })), (r) => r.name, SCAN_ORDER)
    .map((s) => ({ name: humanize(s.name), n: s.n, color: SCAN_COLORS[s.name] ?? NEUTRAL_BAR }));
  const scans = sparkSummary(d.series14d.scans);
  const findings = sparkSummary(d.series14d.findings);

  return (
    <div className="grid gap-4">
      {attention.length > 0 ? (
        <Callout tone={attention[0].tone} title={`${attention.length} ${attention.length === 1 ? "service needs" : "services need"} attention`}>
          <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1">
            <p>
              {attention.map((a, i) => (
                <span key={a.key}>{i > 0 ? " · " : ""}{a.name}: <span className={toneText(a.tone)}>{a.status}</span></span>
              ))}
            </p>
            <TextLink href="/admin/platform">Open Platform ops →</TextLink>
          </div>
        </Callout>
      ) : null}

      <KpiGrid count={4}>
        {kpis.map((k) => (
          <Kpi key={k.label} label={k.label} value={formatCount(k.value)}
            foot={<><Delta w={k.w} /><span>vs prior 7 days</span></>} />
        ))}
      </KpiGrid>

      <div className="flex flex-wrap items-stretch gap-4">
        <Card labelledBy="h-topo" className="hidden flex-[2_1_600px] min-[480px]:block">
          <CardHead id="h-topo" title="Platform topology" sub="Seven monitored services. The dot on each is its live health." right={<Src>GET /platform/dashboard · health.checks</Src>} />
          <Topology checks={d.health.checks} />
        </Card>

        <Card labelledBy="h-status" className="flex flex-[1_1_280px] flex-col">
          <CardHead id="h-status" title="System status" right={<Pill tone={overall.tone}>{overall.text}</Pill>} />
          <StatusList checks={d.health.checks} />
          <div className="mt-auto flex flex-wrap items-center justify-between gap-x-4 gap-y-1 pt-4">
            <p className="text-xs leading-relaxed tabular-nums text-zs-dim">Every service, checked live · {formatRelative(d.generatedAt)}</p>
            <TextLink href="/admin/platform">Platform ops →</TextLink>
          </div>
        </Card>
      </div>

      <div className="flex flex-wrap items-stretch gap-4">
        <Card labelledBy="h-activity" className="flex flex-[2_1_600px] flex-col">
          <CardHead id="h-activity" title="Platform activity" sub="Scans and findings recorded per day, last 14 days, real rows only. Each series has its own scale." right={<Src>GET /platform/dashboard · series14d</Src>} />
          <div className="mt-5 flex flex-[3_1_auto] flex-col">
            <p className="mb-2 flex flex-wrap justify-between gap-x-3 gap-y-1 text-xs">
              <span className="inline-flex items-center gap-2 font-medium text-zs-text"><i aria-hidden="true" className="inline-block size-2 rounded-sm bg-zs-accent" />Scans per day</span>
              <span className="font-mono text-xs text-zs-dim">peak {formatCount(scans.peak)} · 14-day total {formatCount(scans.total)}</span>
            </p>
            <Sparkline grow values={d.series14d.scans} days={d.series14d.days} color="rgb(var(--zs-accent))" label="Scans" />
          </div>
          <div className="mt-6 flex flex-[2_1_auto] flex-col">
            <p className="mb-2 flex flex-wrap justify-between gap-x-3 gap-y-1 text-xs">
              <span className="inline-flex items-center gap-2 font-medium text-zs-text"><i aria-hidden="true" className="inline-block size-2 rounded-sm bg-zs-muted" />Findings per day</span>
              <span className="font-mono text-xs text-zs-dim">peak {formatCount(findings.peak)} · 14-day total {formatCount(findings.total)}</span>
            </p>
            <Sparkline grow compact values={d.series14d.findings} days={d.series14d.days} color="rgb(var(--zs-muted))" label="Findings" />
          </div>
        </Card>

        <div className="flex min-w-0 flex-[1_1_280px] flex-col gap-4">
          <Card labelledBy="h-sev">
            <CardHead id="h-sev" title="Findings by severity" right={<Src>findingsBySeverity</Src>} />
            {sev.length === 0 ? <div className="mt-4"><EmptyBlock title="No findings recorded yet" action={<Button onClick={onRefresh}>Check again</Button>} /></div> : (
              <ul className="mt-4 grid gap-4">
                {sev.map((r) => <BarRow key={r.severity} label={humanize(r.severity)} value={r.count} max={sevMax} color={SEVERITY_COLORS[r.severity] ?? NEUTRAL_BAR} />)}
              </ul>
            )}
          </Card>
          <Card labelledBy="h-scan">
            <CardHead id="h-scan" title="Scans by status" right={<Src>scansByStatus</Src>} />
            {scanSegs.length === 0 ? <div className="mt-4"><EmptyBlock title="No scans recorded yet" action={<Button onClick={onRefresh}>Check again</Button>} /></div> : <StackBar segments={scanSegs} />}
          </Card>
        </div>
      </div>

      <Card padded={false} labelledBy="h-users">
        <CardHead className="p-5 pb-4" id="h-users" title="Recent users" right={<><Src>recentUsers</Src><span className="text-xs text-zs-dim">{formatCount(d.counts.users)} total</span></>} />
        {d.recentUsers.length === 0 ? <div className="px-5 pb-5"><EmptyBlock title="No users yet" action={<Button onClick={onRefresh}>Check again</Button>} /></div> : (
          <TableWrap label="Recent users" minWidth={760}>
            <thead><tr><Th>User</Th><Th>Organization</Th><Th>Role</Th><Th>Status</Th><Th>Joined</Th><Th>Last sign-in</Th></tr></thead>
            <tbody>
              {d.recentUsers.map((u) => (
                <tr key={u.id}>
                  <Td>
                    <span className="block font-medium text-zs-text">{u.name}{u.isPlatformAdmin ? <Pill tone="accent" className="ml-2">Platform admin</Pill> : null}</span>
                    <span className="block text-xs text-zs-dim">{u.email}</span>
                  </Td>
                  <Td>{u.organization ?? "—"}</Td>
                  <Td>{u.role ? humanize(u.role) : "—"}</Td>
                  <Td><Pill tone={u.status === "ACTIVE" ? "ok" : "neutral"}>{humanize(u.status)}</Pill></Td>
                  <Td>{formatDate(u.createdAt)}</Td>
                  <Td>{u.lastLoginAt ? formatRelative(u.lastLoginAt) : "never"}</Td>
                </tr>
              ))}
            </tbody>
          </TableWrap>
        )}
      </Card>
    </div>
  );
}
