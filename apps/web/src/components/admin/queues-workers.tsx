"use client";

import { Fragment, useEffect, useState } from "react";
import { ConfirmPanel } from "./confirm-panel";
import { formatAge, formatAgeCoarse, formatCount, humanize } from "./format";
import { Button, Callout, Card, CardHead, Kpi, Mono, PageTitle, Pill, Src, TableWrap, Tabs, Td, Th } from "./primitives";
import { EmptyBlock, ForbiddenBlock, Section, Skeleton } from "./states";
import { workerTone } from "./tones";
import type { FailedJob, QueueRow, WorkerRow } from "./types";
import { postJson, useAction, useAdminData, type LoadState } from "./use-admin-data";

/**
 * Queues and workers share one screen with two tabs; /admin/platform/queues
 * opens on Queues and the older /admin/platform/workers URL on Workers.
 *
 * Honesty rules:
 *  - a queue the API could not read is shown as "could not be read", never
 *    as zeros, and is left out of the totals;
 *  - worker status is the server's heartbeat-age derivation, never a
 *    worker's own claim;
 *  - retry and remove are the API's own bounded actions — the server
 *    decides what is allowed and its refusal is shown as given.
 */

export type QueuesWorkersTab = "queues" | "workers";

const TABS: Array<{ id: QueuesWorkersTab; label: string }> = [
  { id: "queues", label: "Queues" },
  { id: "workers", label: "Workers" },
];

type Count = "waiting" | "active" | "delayed" | "failed";

export function QueuesWorkersScreen({ initialTab }: { initialTab: QueuesWorkersTab }) {
  const [tab, setTab] = useState<QueuesWorkersTab>(initialTab);
  const [selected, setSelected] = useState<string | null>(null);
  const queues = useAdminData<{ items: QueueRow[] }>("/platform/queues");
  const workers = useAdminData<{ items: WorkerRow[] }>("/platform/workers");
  const refresh = () => { queues.reload(); workers.reload(); };

  // Both endpoints need the same permission, so one 403 means both.
  const closed = queues.state.status === "forbidden" || workers.state.status === "forbidden";

  const q = queues.state.status === "ready" ? queues.state.data.items : null;
  const w = workers.state.status === "ready" ? workers.state.data.items : null;
  const readable = q ? q.filter((r) => r.available !== false) : [];
  const unreadable = q ? q.length - readable.length : 0;
  const haveCounts = q !== null && readable.length > 0;
  const sum = (k: Count) => readable.reduce((n, r) => n + r[k], 0);
  const failedTotal = sum("failed");
  const online = w ? w.filter((x) => x.status === "ONLINE").length : 0;
  const stale = w ? w.filter((x) => x.status === "STALE").length : 0;
  const offline = w ? w.filter((x) => x.status === "OFFLINE").length : 0;
  const dash = "—";

  return (
    <div>
      <PageTitle
        title="Queues & workers"
        lead="Backlog and failed jobs across the governed queues, and the worker pools that drain them. Every action is audited, and a retry re-runs the worker's full authorization and scope checks — the admin plane never bypasses them."
        actions={<Button onClick={refresh} disabled={queues.state.status === "loading" && workers.state.status === "loading"}>Refresh</Button>}
      />
      {closed ? (
        <Card><ForbiddenBlock /></Card>
      ) : (
        <div className="grid gap-4">
          <div className="grid grid-cols-[repeat(auto-fit,minmax(min(240px,100%),1fr))] gap-4">
            <Kpi
              label="Waiting jobs"
              swatch="#6C5CE7"
              value={haveCounts ? formatCount(sum("waiting")) : dash}
              foot={q ? <span>{unreadable > 0 ? `${unreadable} of ${q.length} queues could not be read` : `Across ${q.length} queues`}</span> : <span>Loading…</span>}
            />
            <Kpi
              label="Active jobs"
              swatch="#57C7FF"
              value={haveCounts ? formatCount(sum("active")) : dash}
              foot={haveCounts ? <span>{formatCount(sum("delayed"))} delayed</span> : null}
            />
            <Kpi
              label="Failed jobs"
              swatch="#FF5C7A"
              value={haveCounts ? <span className={failedTotal > 0 ? "text-zs-err-t" : undefined}>{formatCount(failedTotal)}</span> : dash}
              foot={haveCounts ? <span>{failedTotal > 0 ? "Open a queue's failed jobs below" : "None retained"}</span> : null}
            />
            <Kpi
              label="Workers online"
              swatch="#2FD673"
              value={w ? (w.length === 0 ? dash : `${online} of ${w.length}`) : dash}
              foot={
                w
                  ? w.length === 0
                    ? <span>None registered</span>
                    : <>{stale > 0 ? <Pill tone="warn">{stale} stale</Pill> : null}{offline > 0 ? <Pill tone="err">{offline} offline</Pill> : null}{stale + offline === 0 ? <span>All reporting</span> : null}</>
                  : null
              }
            />
          </div>

          <Card padded={false}>
            <div className="px-5 pt-1">
              <Tabs
                label="Queues and workers"
                idPrefix="qw"
                value={tab}
                onChange={setTab}
                tabs={TABS.map((t) => ({
                  id: t.id,
                  label: (
                    <>
                      {t.label}
                      <span className="rounded-full bg-zs-line px-2 py-0.5 text-[11px] font-semibold tabular-nums text-zs-muted">
                        {t.id === "queues" ? (q ? q.length : dash) : (w ? w.length : dash)}
                      </span>
                    </>
                  ),
                }))}
              />
            </div>
            <div role="tabpanel" id="qw-panel-queues" aria-labelledby="qw-tab-queues" hidden={tab !== "queues"}>
              <QueuesPanel state={queues.state} onRetry={queues.reload} selected={selected} onSelect={setSelected} />
            </div>
            <div role="tabpanel" id="qw-panel-workers" aria-labelledby="qw-tab-workers" hidden={tab !== "workers"}>
              <WorkersPanel state={workers.state} onRetry={workers.reload} />
            </div>
          </Card>

          {selected ? (
            <FailedJobsCard key={selected} queue={selected} onClose={() => setSelected(null)} onChanged={queues.reload} />
          ) : null}
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Queues tab
// ---------------------------------------------------------------------------

function Num({ n, danger = false }: { n: number; danger?: boolean }) {
  return <span className={`tabular-nums ${n === 0 ? "text-zs-dim" : danger ? "font-semibold text-zs-err-t" : "text-zs-text"}`}>{formatCount(n)}</span>;
}

function QueuesPanel({
  state, onRetry, selected, onSelect,
}: { state: LoadState<{ items: QueueRow[] }>; onRetry: () => void; selected: string | null; onSelect: (name: string | null) => void }) {
  return (
    <div className="pt-4">
      <p className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 px-5 pb-3 text-xs text-zs-dim">
        <span>The governed queues, read from the queue service on each refresh.</span>
        <Src>GET /platform/queues</Src>
      </p>
      <Section state={state} bare inset onRetry={onRetry} loading={<Skeleton className="h-[320px]" />}>
        {({ items }) =>
          items.length === 0 ? (
            <div className="px-5 pb-5"><EmptyBlock title="No queues returned" /></div>
          ) : (
            <>
              <TableWrap label="Governed queues" minWidth={820}>
                <thead>
                  <tr>
                    <Th>Queue</Th>
                    <Th className="text-right">Waiting</Th>
                    <Th className="text-right">Active</Th>
                    <Th className="text-right">Delayed</Th>
                    <Th className="text-right">Failed</Th>
                    <Th>State</Th>
                    <Th>Oldest waiting</Th>
                    <Th><span className="sr-only">Actions</span></Th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((q) => {
                    const open = selected === q.name;
                    const unavailable = q.available === false;
                    return (
                      <tr key={q.name} className={open ? "bg-zs-hover" : undefined}>
                        <Td><Mono className="text-zs-text">{q.name}</Mono></Td>
                        {unavailable ? (
                          <>
                            <Td colSpan={4}><span className="text-xs font-medium text-zs-warn">Could not be read — no counts available</span></Td>
                            <Td>—</Td>
                            <Td>—</Td>
                            <Td>—</Td>
                          </>
                        ) : (
                          <>
                            <Td className="text-right"><Num n={q.waiting} /></Td>
                            <Td className="text-right"><Num n={q.active} /></Td>
                            <Td className="text-right"><Num n={q.delayed} /></Td>
                            <Td className="text-right"><Num n={q.failed} danger /></Td>
                            <Td>{q.paused ? <Pill tone="warn">Paused</Pill> : <span className="text-xs text-zs-dim">Not paused</span>}</Td>
                            <Td className="tabular-nums">{q.oldestWaitingAgeMs === null ? "—" : formatAge(q.oldestWaitingAgeMs)}</Td>
                            <Td className="text-right">
                              {q.failed > 0 ? (
                                <Button aria-expanded={open} aria-controls={open ? "failed-jobs" : undefined} onClick={() => onSelect(open ? null : q.name)}>
                                  {open ? "Hide failed" : "View failed"}<span className="sr-only"> jobs in {q.name}</span>
                                </Button>
                              ) : null}
                            </Td>
                          </>
                        )}
                      </tr>
                    );
                  })}
                </tbody>
              </TableWrap>
              <p className="px-5 py-3.5 text-[11px] leading-relaxed text-zs-dim">
                Counts are the queue service's own. “Failed” is the number of failed jobs it is still retaining, not a lifetime total.
              </p>
            </>
          )
        }
      </Section>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Failed jobs for one queue
// ---------------------------------------------------------------------------

function FailedJobsCard({ queue, onClose, onChanged }: { queue: string; onClose: () => void; onChanged: () => void }) {
  const failed = useAdminData<{ items: FailedJob[] }>(`/platform/queues/${encodeURIComponent(queue)}/failed`);
  const action = useAction();
  const [confirmId, setConfirmId] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  // Move focus to the new section's heading so keyboard and screen-reader users land on it.
  useEffect(() => { document.getElementById("h-failed")?.focus(); }, []);

  async function act(job: FailedJob, kind: "retry" | "cancel") {
    setBusyId(job.id);
    const ok = await action.run(
      () => postJson(`/platform/queues/${encodeURIComponent(queue)}/jobs/${encodeURIComponent(job.id)}/${kind}`),
      kind === "retry"
        ? `Job ${job.id} was sent back to the queue; the worker re-runs its authorization and scope checks. Audited as QUEUE_JOB_RETRIED.`
        : `Job ${job.id} was removed from the queue. Audited as QUEUE_JOB_CANCELLED.`,
    );
    setBusyId(null);
    if (ok) { setConfirmId(null); failed.reload(); onChanged(); }
  }

  return (
    <Card padded={false} labelledBy="h-failed" className="scroll-mt-4">
      <div id="failed-jobs">
        <CardHead
          className="p-5 pb-4"
          id="h-failed"
          title={<>Failed jobs · <Mono className="text-[14px]">{queue}</Mono></>}
          sub="Retry is limited to job kinds whose payload is IDs-only, and re-runs every authorization and scope gate in the worker. Cancelling an active job is refused — workers own in-flight jobs through their leases."
          right={<><Src>GET /platform/queues/:name/failed</Src><Button variant="ghost" onClick={onClose}>Close</Button></>}
        />
        {action.notice ? <div className="px-5 pb-4"><Callout tone="ok">{action.notice}</Callout></div> : null}
        {action.error && confirmId === null ? <div className="px-5 pb-4"><Callout tone="err">{action.error}</Callout></div> : null}
        <Section state={failed.state} bare inset onRetry={failed.reload} loading={<Skeleton className="h-[140px]" />}>
          {({ items }) =>
            items.length === 0 ? (
              <div className="px-5 pb-5"><EmptyBlock title="No failed jobs in this queue">Nothing is retained as failed right now.</EmptyBlock></div>
            ) : (
              <>
                <TableWrap label={`Failed jobs in ${queue}`} minWidth={820}>
                  <thead>
                    <tr><Th>Job</Th><Th>Attempts</Th><Th>Failure</Th><Th><span className="sr-only">Actions</span></Th></tr>
                  </thead>
                  <tbody>
                    {items.map((j) => (
                      <Fragment key={j.id}>
                        <tr>
                          <Td className="align-top">
                            <Mono className="break-all text-zs-text">{j.id}</Mono>
                            <span className="mt-0.5 block text-xs text-zs-dim">{j.kind}{j.retryable === false ? " · not operator-retryable" : ""}</span>
                          </Td>
                          <Td className="align-top tabular-nums">{j.attemptsMade}</Td>
                          <Td className="align-top"><span className="block max-w-xl break-words text-xs leading-relaxed">{j.failedReason}</span></Td>
                          <Td className="whitespace-nowrap text-right align-top">
                            <span className="inline-flex flex-wrap justify-end gap-2">
                              <Button
                                busy={busyId === j.id && confirmId !== j.id}
                                disabled={j.retryable === false || action.busy}
                                title={j.retryable === false ? "This job kind cannot be retried from the admin plane." : undefined}
                                onClick={() => act(j, "retry")}
                              >
                                Retry<span className="sr-only"> job {j.id}</span>
                              </Button>
                              <Button
                                variant="ghost"
                                disabled={action.busy}
                                aria-expanded={confirmId === j.id}
                                onClick={() => { action.clear(); setConfirmId(confirmId === j.id ? null : j.id); }}
                              >
                                Cancel job<span className="sr-only"> {j.id}</span>
                              </Button>
                            </span>
                          </Td>
                        </tr>
                        {confirmId === j.id ? (
                          <tr>
                            <Td colSpan={4}>
                              <ConfirmPanel
                                key={j.id}
                                title="Remove this failed job?"
                                confirmLabel="Remove job"
                                busy={busyId === j.id}
                                error={action.error}
                                onConfirm={() => act(j, "cancel")}
                                onCancel={() => { action.clear(); setConfirmId(null); }}
                              >
                                Removes the job from the queue. It cannot be undone, but the action is audited as QUEUE_JOB_CANCELLED.
                              </ConfirmPanel>
                            </Td>
                          </tr>
                        ) : null}
                      </Fragment>
                    ))}
                  </tbody>
                </TableWrap>
                <p className="px-5 py-3.5 text-[11px] leading-relaxed text-zs-dim">
                  Up to 25 failed jobs are listed per queue. Actions are audited as QUEUE_JOB_RETRIED and QUEUE_JOB_CANCELLED.
                </p>
              </>
            )
          }
        </Section>
      </div>
    </Card>
  );
}

// ---------------------------------------------------------------------------
// Workers tab
// ---------------------------------------------------------------------------

type StatusFilter = "ALL" | WorkerRow["status"];
const FILTERS: StatusFilter[] = ["ALL", "ONLINE", "STALE", "OFFLINE"];
/** The API lists at most this many workers (listWorkers → take: 100). */
const WORKER_LIST_CAP = 100;
/**
 * Heartbeat-age limits, mirroring PlatformOverviewService.listWorkers: a
 * worker writes its database heartbeat every 30 minutes (at once when its
 * status or job count changes), so it is ONLINE up to 35 minutes, STALE up
 * to 70 and OFFLINE beyond. The status shown is always the server's verdict;
 * these only scale the bar and word the footnote, so keep them in step with
 * that method.
 */
const ONLINE_LIMIT_MS = 35 * 60_000;
const OFFLINE_LIMIT_MS = 70 * 60_000;

function HeartbeatBar({ ageMs, status }: { ageMs: number; status: WorkerRow["status"] }) {
  // The track is the OFFLINE threshold; the tick marks the ONLINE limit.
  const pct = Math.min(100, Math.max(2, (ageMs / OFFLINE_LIMIT_MS) * 100));
  const fill = status === "ONLINE" ? "bg-zs-ok" : status === "STALE" ? "bg-zs-warn" : "bg-zs-err";
  return (
    <div aria-hidden="true" className="relative mt-1.5 h-1.5 w-[132px] rounded-full bg-zs-line">
      <div className={`h-1.5 rounded-full ${fill}`} style={{ width: `${pct}%` }} />
      <span className="absolute -top-0.5 h-2.5 w-px bg-zs-muted" style={{ left: `${(ONLINE_LIMIT_MS / OFFLINE_LIMIT_MS) * 100}%` }} />
    </div>
  );
}

function WorkersPanel({ state, onRetry }: { state: LoadState<{ items: WorkerRow[] }>; onRetry: () => void }) {
  const [filter, setFilter] = useState<StatusFilter>("ALL");
  return (
    <div className="pt-4">
      <p className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 px-5 pb-3 text-xs text-zs-dim">
        <span>Registered worker pools and their last heartbeat.</span>
        <Src>GET /platform/workers</Src>
      </p>
      <Section state={state} bare inset onRetry={onRetry} loading={<Skeleton className="h-[260px]" />}>
        {({ items }) => {
          if (items.length === 0) {
            return <div className="px-5 pb-5"><EmptyBlock title="No workers registered">Workers appear here after their first registration heartbeat.</EmptyBlock></div>;
          }
          const counts: Record<StatusFilter, number> = {
            ALL: items.length,
            ONLINE: items.filter((x) => x.status === "ONLINE").length,
            STALE: items.filter((x) => x.status === "STALE").length,
            OFFLINE: items.filter((x) => x.status === "OFFLINE").length,
          };
          const rows = filter === "ALL" ? items : items.filter((x) => x.status === filter);
          return (
            <>
              <div role="group" aria-label="Filter workers by status" className="flex flex-wrap gap-2 px-5 pb-4">
                {FILTERS.map((k) => (
                  <button
                    key={k}
                    type="button"
                    aria-pressed={filter === k}
                    onClick={() => setFilter(k)}
                    className={
                      "inline-flex min-h-[36px] items-center gap-2 rounded-full border px-3.5 text-[13px] transition-colors " +
                      (filter === k ? "border-zs-accent bg-zs-accent/15 font-semibold text-zs-text" : "border-zs-line bg-zs-inset text-zs-muted hover:bg-zs-hover hover:text-zs-text")
                    }
                  >
                    {k === "ALL" ? "All" : humanize(k)}
                    <span className="tabular-nums text-zs-dim">{counts[k]}</span>
                  </button>
                ))}
              </div>
              {rows.length === 0 ? (
                <div className="px-5 pb-5"><EmptyBlock title={`No ${humanize(filter).toLowerCase()} workers`} /></div>
              ) : (
                <TableWrap label="Registered workers" minWidth={880}>
                  <thead>
                    {/* Identity, health and load first; the long capability list last, so a narrow window clips the least important column. */}
                    <tr><Th>Status</Th><Th>Worker</Th><Th>Last heartbeat</Th><Th className="text-right">Active jobs</Th><Th>Type</Th><Th>Version</Th><Th>Capabilities</Th></tr>
                  </thead>
                  <tbody>
                    {rows.map((w) => (
                      <tr key={w.id}>
                        <Td><Pill tone={workerTone(w.status)}>{humanize(w.status)}</Pill></Td>
                        <Td className="whitespace-nowrap">
                          <Mono className="text-zs-text">{w.workerId}</Mono>
                          <span className="block text-xs text-zs-dim">{w.hostname}</span>
                        </Td>
                        <Td className="whitespace-nowrap">
                          <span className="tabular-nums">{formatAgeCoarse(w.heartbeatAgeMs)}</span>
                          <HeartbeatBar ageMs={w.heartbeatAgeMs} status={w.status} />
                        </Td>
                        <Td className="text-right"><Num n={w.activeJobs} /></Td>
                        <Td>{humanize(w.workerType)}</Td>
                        <Td><Mono>{w.version}</Mono></Td>
                        <Td>
                          {Array.isArray(w.capabilities) && w.capabilities.length > 0 ? (
                            <span className="flex min-w-[200px] flex-wrap gap-1">{w.capabilities.map((c) => <Pill key={c}>{String(c)}</Pill>)}</span>
                          ) : "—"}
                        </Td>
                      </tr>
                    ))}
                  </tbody>
                </TableWrap>
              )}
              <p className="px-5 py-3.5 text-[11px] leading-relaxed text-zs-dim">
                Status is derived from heartbeat age on the server: Online within 35 minutes, Stale within 70, Offline beyond. Workers write their
                database heartbeat every 30 minutes, and at once when their status or active-job count changes, so an age under 30 minutes is normal.
                A worker is never shown healthy on its own say-so. The tick on each bar is the 35-minute limit and the bar ends at 70 minutes. Ages
                are as of the last refresh.
                {items.length >= WORKER_LIST_CAP ? ` Showing the ${WORKER_LIST_CAP} most recent heartbeats.` : ""}
              </p>
            </>
          );
        }}
      </Section>
    </div>
  );
}
