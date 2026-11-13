"use client";

import { BarRow, Sparkline, StackBar, sparkSummary } from "@/components/admin/charts";
import { formatCount, formatDate, formatRelative, humanize } from "@/components/admin/format";
import { Button, Card, CardHead, Kpi, PageTitle, Pill, Src, TableWrap, Td, Th } from "@/components/admin/primitives";
import { EmptyBlock, Section, Skeleton } from "@/components/admin/states";
import { StatusList, overallStatus } from "@/components/admin/status-list";
import { Topology } from "@/components/admin/Topology";
import type { DashboardData, WindowStat } from "@/components/admin/types";
import { useAdminData } from "@/components/admin/use-admin-data";

/**
 * Admin overview. Every value comes from GET /platform/dashboard — real row
 * counts and live health checks only; an empty table says so instead of
 * showing sample rows, and a failed load says so instead of showing zeros.
 */

const SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: "#FF5C7A", HIGH: "#FF9F43", MEDIUM: "#F5C542", LOW: "#57C7FF", INFO: "#8F99C4",
};
const SCAN_ORDER = ["COMPLETED", "RUNNING", "QUEUED", "PENDING", "PAUSED", "FAILED", "CANCELLED"];
const SCAN_COLORS: Record<string, string> = {
  COMPLETED: "#2FD673", RUNNING: "#57C7FF", QUEUED: "#6C5CE7", PENDING: "#6C5CE7", PAUSED: "#F5C542", FAILED: "#FF5C7A", CANCELLED: "#8F99C4",
};

function Delta({ w }: { w: WindowStat }) {
  if (w.deltaPct === null) return <Pill>no baseline</Pill>;
  const up = w.deltaPct >= 0;
  return (
    <Pill tone={up ? "ok" : "err"}>
      <span aria-hidden="true">{up ? "↗" : "↘"}</span> {Math.abs(w.deltaPct)}%<span className="sr-only">{up ? " up" : " down"}</span>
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
      <div className="grid grid-cols-[repeat(auto-fit,minmax(min(240px,100%),1fr))] gap-4">
        {[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-[132px]" />)}
      </div>
      <div className="flex flex-wrap gap-4">
        <Skeleton className="h-[420px] min-w-0 flex-[2_1_560px]" />
        <Skeleton className="h-[420px] min-w-0 flex-[1_1_300px]" />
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
            {state.status === "ready" ? <span className="text-xs text-zs-dim">Updated {formatRelative(state.data.generatedAt)}</span> : null}
            <Button onClick={reload} disabled={state.status === "loading"}>Refresh</Button>
          </>
        }
      />
      <Section state={state} onRetry={reload} loading={<OverviewSkeleton />}>
        {(d) => <Overview d={d} />}
      </Section>
    </div>
  );
}

function Overview({ d }: { d: DashboardData }) {
  const kpis = [
    { label: "Organizations", value: d.counts.organizations, color: "#CB3CFF", w: d.windows.organizations },
    { label: "Users", value: d.counts.users, color: "#57C7FF", w: d.windows.users },
    { label: "Scans", value: d.counts.scans, color: "#2FD673", w: d.windows.scans },
    { label: "Findings", value: d.counts.findings, color: "#F5C542", w: d.windows.findings },
  ];
  const overall = overallStatus(d.health.status);

  const sev = sortBy(d.findingsBySeverity, (r) => r.severity, SEVERITY_ORDER);
  const sevMax = Math.max(0, ...sev.map((r) => r.count));
  const scanSegs = sortBy(Object.entries(d.scansByStatus).map(([name, n]) => ({ name, n })), (r) => r.name, SCAN_ORDER)
    .map((s) => ({ name: humanize(s.name), n: s.n, color: SCAN_COLORS[s.name] ?? "#AEB4D1" }));
  const scans = sparkSummary(d.series14d.scans);
  const findings = sparkSummary(d.series14d.findings);

  return (
    <div className="grid gap-4">
      <div className="grid grid-cols-[repeat(auto-fit,minmax(min(240px,100%),1fr))] gap-4">
        {kpis.map((k) => (
          <Kpi key={k.label} label={k.label} value={formatCount(k.value)} swatch={k.color}
            foot={<><Delta w={k.w} /><span>vs prior 7 days</span></>} />
        ))}
      </div>

      <div className="flex flex-wrap items-stretch gap-4">
        <Card highlight labelledBy="h-topo" className="flex-[2_1_560px]">
          <CardHead id="h-topo" title="Platform topology" sub="Seven monitored services in 3D. Pad colour is the tier; the dot is live health." right={<Src>GET /platform/dashboard · health.checks</Src>} />
          <Topology checks={d.health.checks} />
        </Card>

        <Card labelledBy="h-status" className="flex-[1_1_300px]">
          <CardHead id="h-status" title="System status" right={<Pill tone={overall.tone}>{overall.text}</Pill>} />
          <StatusList checks={d.health.checks} />
          <p className="mt-3 text-[11px] leading-relaxed text-zs-dim">Every service, checked live · {formatRelative(d.generatedAt)}</p>
        </Card>
      </div>

      <div className="flex flex-wrap items-stretch gap-4">
        <Card labelledBy="h-activity" className="flex-[2_1_560px]">
          <CardHead id="h-activity" title="Platform activity" sub="Scans and findings recorded per day, last 14 days, real rows only. Each series has its own scale." right={<Src>GET /platform/dashboard · series14d</Src>} />
          <div className="mt-[18px]">
            <p className="mb-2 flex flex-wrap justify-between gap-x-3 gap-y-1 text-xs">
              <span className="inline-flex items-center gap-2 font-semibold text-zs-text"><i aria-hidden="true" className="inline-block h-2.5 w-2.5 rounded-[4px] bg-zs-accent" />Scans per day</span>
              <span className="font-mono text-[11px] text-zs-dim">peak {formatCount(scans.peak)} · 14-day total {formatCount(scans.total)}</span>
            </p>
            <Sparkline id="spark-scans" values={d.series14d.scans} days={d.series14d.days} color="rgb(var(--zs-accent))" label="Scans" />
          </div>
          <div className="mt-[18px]">
            <p className="mb-2 flex flex-wrap justify-between gap-x-3 gap-y-1 text-xs">
              <span className="inline-flex items-center gap-2 font-semibold text-zs-text"><i aria-hidden="true" className="inline-block h-2.5 w-2.5 rounded-[4px] bg-zs-info" />Findings per day</span>
              <span className="font-mono text-[11px] text-zs-dim">peak {formatCount(findings.peak)} · 14-day total {formatCount(findings.total)}</span>
            </p>
            <Sparkline id="spark-findings" values={d.series14d.findings} days={d.series14d.days} color="rgb(var(--zs-info))" label="Findings" />
          </div>
        </Card>

        <div className="flex min-w-0 flex-[1_1_300px] flex-col gap-4">
          <Card labelledBy="h-sev">
            <CardHead id="h-sev" title="Findings by severity" right={<Src>findingsBySeverity</Src>} />
            {sev.length === 0 ? <div className="mt-4"><EmptyBlock title="No findings recorded yet" /></div> : (
              <ul className="mt-4 grid gap-3.5">
                {sev.map((r) => <BarRow key={r.severity} label={humanize(r.severity)} value={r.count} max={sevMax} color={SEVERITY_COLORS[r.severity] ?? "#AEB4D1"} />)}
              </ul>
            )}
          </Card>
          <Card labelledBy="h-scan">
            <CardHead id="h-scan" title="Scans by status" right={<Src>scansByStatus</Src>} />
            {scanSegs.length === 0 ? <div className="mt-4"><EmptyBlock title="No scans recorded yet" /></div> : <StackBar segments={scanSegs} />}
          </Card>
        </div>
      </div>

      <Card padded={false} labelledBy="h-users">
        <CardHead className="p-5 pb-4" id="h-users" title="Recent users" right={<><Src>recentUsers</Src><span className="text-xs text-zs-dim">{formatCount(d.counts.users)} total</span></>} />
        {d.recentUsers.length === 0 ? <div className="px-5 pb-5"><EmptyBlock title="No users yet" /></div> : (
          <TableWrap label="Recent users" minWidth={760}>
            <thead><tr><Th>User</Th><Th>Organization</Th><Th>Role</Th><Th>Status</Th><Th>Joined</Th><Th>Last sign-in</Th></tr></thead>
            <tbody>
              {d.recentUsers.map((u) => (
                <tr key={u.id}>
                  <Td>
                    <span className="block font-semibold text-zs-text">{u.name}{u.isPlatformAdmin ? <Pill tone="accent" className="ml-2">Platform admin</Pill> : null}</span>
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
