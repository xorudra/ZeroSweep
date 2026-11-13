"use client";

import { useMemo, useState } from "react";
import { ConfirmPanel } from "./confirm-panel";
import { formatCount, formatDate, humanize, shortId } from "./format";
import {
  LIFECYCLE_STATES, LIFECYCLE_TRANSITIONS, MOVE_NOTES, REACTIVATABLE, isLifecycleState, lifecycleTone,
} from "./lifecycle";
import { Button, Callout, Card, CardHead, Kpi, Mono, PageTitle, Pill, Src, TableWrap, Td, TextInput, Th } from "./primitives";
import { EmptyBlock, Section, Skeleton } from "./states";
import type { OrgDetail, OrgRow } from "./types";
import { postJson, useAction, useAdminData } from "./use-admin-data";

/**
 * Tenant organizations on this deployment: lifecycle, plan and legal-hold
 * state, with the operator actions the API offers (suspend, reactivate,
 * legal hold). Metadata only — the API returns no member passwords,
 * integration secrets, findings or customer content, and neither does this
 * screen ask for them.
 *
 * The state machine drawn here is lifecycle.ts; the API enforces it.
 */

type Filter = "ALL" | "ACTIVE" | "SUSPENDED" | "WINDING_DOWN" | "HOLD";

const FILTERS: Array<{ key: Filter; label: string; test: (o: OrgRow) => boolean }> = [
  { key: "ALL", label: "All", test: () => true },
  { key: "ACTIVE", label: "Active", test: (o) => o.lifecycleStatus === "ACTIVE" },
  { key: "SUSPENDED", label: "Suspended", test: (o) => o.lifecycleStatus === "SUSPENDED" },
  { key: "WINDING_DOWN", label: "Winding down", test: (o) => ["CANCELLATION_PENDING", "CANCELLED", "RETENTION", "DELETION_PENDING", "DELETED"].includes(o.lifecycleStatus) },
  { key: "HOLD", label: "Legal hold", test: (o) => o.legalHold },
];

/** The API lists at most this many organizations (listOrganizations → take: 200). */
const LIST_CAP = 200;

export function OrganizationsScreen() {
  const list = useAdminData<{ items: OrgRow[] }>("/platform/organizations");
  const [filter, setFilter] = useState<Filter>("ALL");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const items = list.state.status === "ready" ? list.state.data.items : null;

  const stats = useMemo(() => {
    const all = items ?? [];
    const count = (state: string) => all.filter((o) => o.lifecycleStatus === state).length;
    return {
      total: all.length,
      active: count("ACTIVE"),
      suspended: count("SUSPENDED"),
      cancelling: count("CANCELLATION_PENDING") + count("CANCELLED"),
      retention: count("RETENTION") + count("DELETION_PENDING"),
      hold: all.filter((o) => o.legalHold).length,
    };
  }, [items]);
  const notActive = items ? items.length - stats.active : 0;
  const dash = "—";

  return (
    <div>
      <PageTitle
        title="Organizations"
        lead="Tenant organizations on this deployment, with their lifecycle, plan and legal-hold state. Metadata only: no member passwords, integration secrets, findings or customer content."
        actions={<Button onClick={list.reload} disabled={list.state.status === "loading"}>Refresh</Button>}
      />
      <div className="grid gap-4">
        <div className="grid grid-cols-[repeat(auto-fit,minmax(min(240px,100%),1fr))] gap-4">
          <Kpi label="Organizations" swatch="#CB3CFF" value={items ? formatCount(stats.total) : dash}
            foot={items && items.length >= LIST_CAP ? <span>The {LIST_CAP} most recent</span> : null} />
          <Kpi label="Active" swatch="#2FD673" value={items ? formatCount(stats.active) : dash} />
          <Kpi label="Not active" swatch="#F5C542" value={items ? formatCount(notActive) : dash}
            foot={items ? <span>{stats.suspended} suspended · {stats.cancelling} cancelling · {stats.retention} in retention</span> : null} />
          <Kpi label="Legal hold" swatch="#6C5CE7" value={items ? formatCount(stats.hold) : dash}
            foot={items ? <span>Deletion is blocked until a hold is released</span> : null} />
        </div>

        <div className="flex flex-wrap items-start gap-4">
          <Card padded={false} labelledBy="h-orgs" className="flex-[3_1_560px] max-w-full">
            <CardHead
              className="p-5 pb-4"
              id="h-orgs"
              title="Organizations"
              right={<Src>GET /platform/organizations</Src>}
            />
            <div className="flex flex-wrap items-center gap-3 px-5 pb-4">
              <div role="group" aria-label="Filter organizations by state" className="flex flex-wrap gap-2">
                {FILTERS.map((f) => (
                  <button
                    key={f.key}
                    type="button"
                    aria-pressed={filter === f.key}
                    onClick={() => setFilter(f.key)}
                    className={
                      "inline-flex min-h-[36px] items-center gap-2 rounded-full border px-3.5 text-[13px] transition-colors " +
                      (filter === f.key ? "border-zs-accent bg-zs-accent/15 font-semibold text-zs-text" : "border-zs-line bg-zs-inset text-zs-muted hover:bg-zs-hover hover:text-zs-text")
                    }
                  >
                    {f.label}
                    {items ? <span className="tabular-nums text-zs-dim">{items.filter(f.test).length}</span> : null}
                  </button>
                ))}
              </div>
              <div className="min-w-[200px] flex-1">
                <label className="sr-only" htmlFor="org-search">Search organizations by name or slug</label>
                <TextInput
                  id="org-search"
                  type="search"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Search name or slug"
                  autoComplete="off"
                  spellCheck={false}
                />
              </div>
            </div>
            <Section state={list.state} bare inset onRetry={list.reload} loading={<Skeleton className="h-[320px]" />}>
              {({ items: rows }) => {
                const needle = query.trim().toLowerCase();
                const test = FILTERS.find((f) => f.key === filter)?.test ?? (() => true);
                const shown = rows.filter((o) => test(o) && (!needle || o.name.toLowerCase().includes(needle) || o.slug.toLowerCase().includes(needle)));
                if (rows.length === 0) {
                  return <div className="px-5 pb-5"><EmptyBlock title="No organizations yet">Organizations appear here as accounts are created on this deployment.</EmptyBlock></div>;
                }
                if (shown.length === 0) {
                  return <div className="px-5 pb-5"><EmptyBlock title="No organization matches">Clear the search or choose another filter.</EmptyBlock></div>;
                }
                return (
                  <TableWrap label="Organizations" minWidth={640}>
                    <thead><tr><Th>Organization</Th><Th>Lifecycle</Th><Th>Plan</Th><Th>Created</Th></tr></thead>
                    <tbody>
                      {shown.map((o) => {
                        const open = selected === o.id;
                        return (
                          <tr key={o.id} className={open ? "bg-zs-hover" : undefined}>
                            <Td>
                              <button
                                type="button"
                                aria-pressed={open}
                                onClick={() => setSelected(open ? null : o.id)}
                                className="block min-h-[40px] w-full text-left"
                              >
                                <span className="block font-semibold text-zs-text">{o.name}</span>
                                <Mono className="text-zs-dim">{o.slug}</Mono>
                              </button>
                            </Td>
                            <Td>
                              <span className="flex flex-wrap gap-1.5">
                                <Pill tone={lifecycleTone(o.lifecycleStatus)}>{humanize(o.lifecycleStatus)}</Pill>
                                {o.legalHold ? <Pill tone="warn">Legal hold</Pill> : null}
                                {o.isDemo ? <Pill>Demo</Pill> : null}
                              </span>
                            </Td>
                            <Td>{o.plan ? <><Mono className="text-zs-text">{o.plan.code ?? "—"}</Mono><span className="block text-xs text-zs-dim">{humanize(o.plan.status)}</span></> : "No subscription"}</Td>
                            <Td>{formatDate(o.createdAt)}</Td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </TableWrap>
                );
              }}
            </Section>
          </Card>

          {selected ? (
            <OrganizationDetail key={selected} id={selected} onClose={() => setSelected(null)} onChanged={list.reload} />
          ) : (
            <Card className="flex-[2_1_360px] max-w-full">
              <EmptyBlock title="Select an organization">Choose one from the list to see its lifecycle and the actions available.</EmptyBlock>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------

type Pending = "suspend" | "reactivate" | "hold" | null;

function OrganizationDetail({ id, onClose, onChanged }: { id: string; onClose: () => void; onChanged: () => void }) {
  const detail = useAdminData<OrgDetail>(`/platform/organizations/${encodeURIComponent(id)}`);
  return (
    <Card labelledBy="h-org" className="flex-[2_1_360px] max-w-full">
      <Section state={detail.state} bare onRetry={detail.reload} loading={<Skeleton className="h-[420px]" />}>
        {(o) => <DetailBody o={o} onClose={onClose} reload={() => { detail.reload(); onChanged(); }} />}
      </Section>
    </Card>
  );
}

function DetailBody({ o, onClose, reload }: { o: OrgDetail; onClose: () => void; reload: () => void }) {
  const [pending, setPending] = useState<Pending>(null);
  const action = useAction();
  const life = o.lifecycleStatus;
  const known = isLifecycleState(life);
  const moves = known ? LIFECYCLE_TRANSITIONS[life] : [];
  const canSuspend = life === "ACTIVE";
  const canReactivate = known && REACTIVATABLE.includes(life);

  let opsNote: string | null = null;
  if (life === "DELETION_PENDING") opsNote = "No operator action is offered in this state. The physical purge runs as an operator process with its own audit record.";
  else if (life === "DELETED") opsNote = "This organization has been deleted.";
  else if (!canSuspend && !canReactivate) opsNote = "No lifecycle action is offered in this state.";
  else if (life !== "ACTIVE" && life !== "SUSPENDED") opsNote = "Suspend is only available while the organization is active.";

  async function run(path: string, body: unknown, success: string) {
    const ok = await action.run(() => postJson(path, body), success);
    if (ok) { setPending(null); reload(); }
  }
  const base = `/platform/organizations/${encodeURIComponent(o.id)}`;

  return (
    <>
      <CardHead
        id="h-org"
        title={o.name}
        sub={<><Mono>{o.slug}</Mono> · id <Mono title={o.id}>{shortId(o.id)}…</Mono></>}
        right={<><Src>GET /platform/organizations/:id</Src><Button variant="ghost" onClick={onClose}>Close</Button></>}
      />
      <div className="mt-3.5 flex flex-wrap gap-1.5">
        <Pill tone={lifecycleTone(life)}>{humanize(life)}</Pill>
        {o.legalHold ? <Pill tone="warn">Legal hold</Pill> : null}
        {o.isDemo ? <Pill>Demo</Pill> : null}
      </div>

      <dl className="mt-4 grid grid-cols-[auto_1fr] gap-x-5 gap-y-2.5 text-[13px]">
        <dt className="text-zs-dim">Account status</dt><dd className="text-right text-zs-text">{humanize(o.status)}</dd>
        <dt className="text-zs-dim">Plan</dt>
        <dd className="text-right text-zs-text">{o.plan ? <Mono>{`${o.plan.code ?? "—"} · ${o.plan.status}`}</Mono> : "—"}</dd>
        <dt className="text-zs-dim">Trial</dt>
        <dd className="text-right text-zs-text">
          {o.trial ? <Mono>{`${o.trial.status} · ${o.trial.status === "ACTIVE" ? "ends" : o.trial.status === "EXPIRED" ? "ended" : "window to"} ${formatDate(o.trial.expiresAt)}`}</Mono> : "none"}
        </dd>
        <dt className="text-zs-dim">Workspaces</dt><dd className="text-right tabular-nums text-zs-text">{formatCount(o.workspaceCount)}</dd>
        <dt className="text-zs-dim">Active members</dt><dd className="text-right tabular-nums text-zs-text">{formatCount(o.memberCount)}</dd>
        <dt className="text-zs-dim">Onboarding</dt>
        <dd className="text-right text-zs-text">
          {o.onboarding ? <Mono>{o.onboarding.status === "COMPLETED" ? "COMPLETED" : `${o.onboarding.status} · ${o.onboarding.currentStep}`}</Mono> : "not started"}
        </dd>
        <dt className="text-zs-dim">Region</dt><dd className="text-right text-zs-text"><Mono>{o.region ?? "—"}</Mono></dd>
        <dt className="text-zs-dim">Created</dt><dd className="text-right text-zs-text"><Mono>{formatDate(o.createdAt)}</Mono></dd>
      </dl>

      <div className="mt-5 border-t border-zs-line2 pt-4">
        <h3 className="text-[13px] font-semibold text-zs-text">Lifecycle</h3>
        <p className="mt-1 text-xs text-zs-dim">The current state is filled. Outlined states are the ones this organization can move to.</p>
        <ol aria-label="Lifecycle states" className="mt-3 flex flex-wrap gap-1.5">
          {LIFECYCLE_STATES.map((s) => {
            const current = s === life;
            const next = moves.includes(s);
            return (
              <li
                key={s}
                className={
                  "rounded-full border px-2.5 py-1 text-[11px] font-semibold " +
                  (current ? "border-zs-accent bg-zs-accent text-zs-on-accent" : next ? "border-zs-ctl text-zs-text" : "border-zs-line2 text-zs-dim")
                }
              >
                {humanize(s)}
                {current ? <span className="sr-only"> (current state)</span> : next ? <span className="sr-only"> (can move to)</span> : null}
              </li>
            );
          })}
        </ol>
        {moves.length > 0 ? (
          <ul aria-label="Moves from the current state" className="mt-3 grid gap-2 text-xs text-zs-muted">
            {moves.map((to) => (
              <li key={to}>
                <b className="font-semibold text-zs-text">→ {humanize(to)}</b>
                <span className="block text-zs-dim">{MOVE_NOTES[`${life}>${to}`] ?? ""}</span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-3 text-xs text-zs-dim">{known ? "Terminal state. Nothing moves it." : `Unrecognised state “${life}”. No moves are drawn.`}</p>
        )}
      </div>

      <div className="mt-5 border-t border-zs-line2 pt-4">
        <h3 className="text-[13px] font-semibold text-zs-text">Operator actions</h3>
        <p className="mt-1 text-xs text-zs-dim">Platform administrators only. Every action is audited.</p>
        {action.notice ? <Callout tone="ok" className="mt-3">{action.notice}</Callout> : null}
        {action.error && pending === null ? <Callout tone="err" className="mt-3">{action.error}</Callout> : null}
        <div className="mt-3 flex flex-wrap gap-2">
          {canSuspend ? <Button aria-expanded={pending === "suspend"} disabled={action.busy} onClick={() => { action.clear(); setPending("suspend"); }}>Suspend…</Button> : null}
          {canReactivate ? <Button aria-expanded={pending === "reactivate"} disabled={action.busy} onClick={() => { action.clear(); setPending("reactivate"); }}>Reactivate…</Button> : null}
          {life !== "DELETED" ? (
            <Button aria-expanded={pending === "hold"} disabled={action.busy} onClick={() => { action.clear(); setPending("hold"); }}>
              {o.legalHold ? "Release legal hold…" : "Place legal hold…"}
            </Button>
          ) : null}
        </div>
        {opsNote ? <p className="mt-3 text-xs leading-relaxed text-zs-dim">{opsNote}</p> : null}

        {pending === "suspend" ? (
          <div className="mt-3">
            <ConfirmPanel
              key="suspend"
              title={`Suspend ${o.name}?`}
              confirmLabel="Suspend organization"
              busy={action.busy}
              error={action.error}
              onConfirm={() => run(`${base}/suspend`, {}, `${o.name} suspended. Audited as ORGANIZATION_SUSPENDED (${life} → SUSPENDED).`)}
              onCancel={() => { action.clear(); setPending(null); }}
            >
              <p>New scans are refused at start while the organization is suspended. Scans already running are not stopped, and admin and data access are preserved. Reactivate reverses it.</p>
              <p className="mt-2 text-xs text-zs-dim">Audited as <Src>ORGANIZATION_SUSPENDED</Src>.</p>
            </ConfirmPanel>
          </div>
        ) : null}
        {pending === "reactivate" ? (
          <div className="mt-3">
            <ConfirmPanel
              key="reactivate"
              title={`Reactivate ${o.name}?`}
              variant="primary"
              confirmLabel="Reactivate organization"
              busy={action.busy}
              error={action.error}
              onConfirm={() => run(`${base}/reactivate`, {}, `${o.name} reactivated. Audited as ORGANIZATION_REACTIVATED (${life} → ACTIVE).`)}
              onCancel={() => { action.clear(); setPending(null); }}
            >
              <p>
                {life === "SUSPENDED"
                  ? "Moves the organization back to Active so new work can start again."
                  : "Moves the organization back to Active and ends its cancellation or retention. It does not change the subscription."}
              </p>
              <p className="mt-2 text-xs text-zs-dim">Audited as <Src>ORGANIZATION_REACTIVATED</Src>.</p>
            </ConfirmPanel>
          </div>
        ) : null}
        {pending === "hold" ? (
          <div className="mt-3">
            <ConfirmPanel
              key="hold"
              title={o.legalHold ? `Release the legal hold on ${o.name}?` : `Place a legal hold on ${o.name}?`}
              variant={o.legalHold ? "danger" : "primary"}
              confirmLabel={o.legalHold ? "Release legal hold" : "Place legal hold"}
              busy={action.busy}
              error={action.error}
              onConfirm={() =>
                run(
                  `${base}/legal-hold`,
                  { hold: !o.legalHold },
                  o.legalHold
                    ? `Legal hold released on ${o.name}. Audited as ORGANIZATION_LEGAL_HOLD_RELEASED.`
                    : `Legal hold placed on ${o.name}. Audited as ORGANIZATION_LEGAL_HOLD_PLACED.`,
                )
              }
              onCancel={() => { action.clear(); setPending(null); }}
            >
              <p>
                {o.legalHold
                  ? "Deletion is no longer blocked by a hold. A deletion still needs the Retention state, the exact slug typed by the tenant and an impact preview."
                  : "Blocks destructive deletion for this organization until the hold is released. Nothing else changes."}
              </p>
              <p className="mt-2 text-xs text-zs-dim">Audited as <Src>{o.legalHold ? "ORGANIZATION_LEGAL_HOLD_RELEASED" : "ORGANIZATION_LEGAL_HOLD_PLACED"}</Src>.</p>
            </ConfirmPanel>
          </div>
        ) : null}
      </div>
    </>
  );
}
