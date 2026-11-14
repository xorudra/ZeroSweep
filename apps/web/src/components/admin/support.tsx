"use client";

import { useMemo, useState } from "react";
import { Chips } from "./commercial-bits";
import { LIST_CAP } from "./commercial-data";
import { formatCount, formatDateTimeUtc, formatRelative, shortId } from "./format";
import { Button, Callout, Card, CardHead, Kpi, Mono, PageTitle, Pill, Src, TableWrap, Td, TextInput, Th } from "./primitives";
import { EmptyBlock, ForbiddenBlock, Section, Skeleton } from "./states";
import { effectiveSession, sessionLabel, sessionTone } from "./support-info";
import { SessionDetail } from "./support-detail";
import { RequestForm } from "./support-request";
import { AuditTrail } from "./support-trail";
import type { OrgRow, SupportSession } from "./types";
import { useAdminData } from "./use-admin-data";

type Filter = "ALL" | "PENDING_APPROVAL" | "ACTIVE" | "ENDED" | "EXPIRED";

const FILTERS: Array<{ key: Filter; label: string }> = [
  { key: "ALL", label: "All" },
  { key: "PENDING_APPROVAL", label: "Awaiting approval" },
  { key: "ACTIVE", label: "Active" },
  { key: "EXPIRED", label: "Expired" },
  { key: "ENDED", label: "Ended" },
];

/**
 * Support access & audit: time-boxed operator access to a tenant, and the
 * audit trail behind it. An operator asks, an OWNER or ADMIN of that
 * organization approves, and the window closes at its expiry. Metadata only.
 */
export function SupportScreen() {
  const sessions = useAdminData<{ items: SupportSession[] }>("/platform/support-access");
  const orgs = useAdminData<{ items: OrgRow[] }>("/platform/organizations");
  const [filter, setFilter] = useState<Filter>("ALL");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const orgList = orgs.state.status === "ready" ? orgs.state.data.items : [];
  const names = useMemo(() => new Map(orgList.map((o) => [o.id, o.name])), [orgList]);
  const nameOf = (id: string) => names.get(id) ?? null;

  const items = sessions.state.status === "ready" ? sessions.state.data.items : null;
  const now = Date.now();
  const withState = items ? items.map((s) => ({ s, eff: effectiveSession(s.status, s.expiresAt, now) })) : null;
  const count = (state: string) => (withState ? withState.filter((x) => x.eff.state === state).length : null);
  const staleOpen = withState ? withState.filter((x) => x.eff.stale).length : null;
  const current = items?.find((s) => s.id === selected) ?? null;

  const dash = "—";
  const closed = sessions.state.status === "forbidden";

  return (
    <div>
      <PageTitle
        title="Support access & audit"
        lead="Time-boxed operator access to a tenant, and the audit trail behind it. An operator asks, an OWNER or ADMIN of that organization approves, and the window closes at its expiry. Metadata only."
        actions={<Button onClick={() => { sessions.reload(); orgs.reload(); }} disabled={sessions.state.status === "loading"}>Refresh</Button>}
      />
      {closed ? (
        <Card><ForbiddenBlock /></Card>
      ) : (
        <div className="grid gap-4">
          <div className="grid grid-cols-[repeat(auto-fit,minmax(min(210px,100%),1fr))] gap-4">
            <Kpi label="Active now" swatch="#2FD673" value={count("ACTIVE") !== null ? formatCount(count("ACTIVE")) : dash} foot={<span>Approved and inside the window</span>} />
            <Kpi
              label="Awaiting approval"
              swatch="#F5C542"
              value={count("PENDING_APPROVAL") !== null ? formatCount(count("PENDING_APPROVAL")) : dash}
              foot={<span>Grant nothing until a tenant approves</span>}
            />
            <Kpi
              label="Past their window, still open"
              swatch="#57C7FF"
              value={staleOpen !== null ? <span className={staleOpen > 0 ? "text-zs-warn" : undefined}>{formatCount(staleOpen)}</span> : dash}
              foot={<span>{staleOpen === null ? "Not loaded" : staleOpen > 0 ? "Close each record to match reality" : "Nothing stale"}</span>}
            />
            <Kpi label="Sessions loaded" swatch="#6C5CE7" value={items ? formatCount(items.length) : dash} foot={items && items.length >= LIST_CAP ? <span>The API lists the {LIST_CAP} newest</span> : null} />
          </div>

          {notice ? (
            <Callout tone="ok">
              <span className="flex flex-wrap items-center justify-between gap-3">
                <span>{notice}</span>
                <Button variant="ghost" onClick={() => setNotice(null)}>Dismiss</Button>
              </span>
            </Callout>
          ) : null}

          <div className="flex flex-wrap items-start gap-4">
            <div className="grid min-w-0 flex-[3_1_480px] max-w-full gap-4">
              <Card padded={false} labelledBy="h-sessions">
                <CardHead
                  className="p-5 pb-4"
                  id="h-sessions"
                  title="Support sessions"
                  sub="Newest first. Approval is a tenant action, so this page has no Approve button."
                  right={<Src>GET /platform/support-access</Src>}
                />
                <div className="grid gap-3 px-5 pb-4">
                  <Chips
                    label="Filter sessions by state"
                    value={filter}
                    onChange={setFilter}
                    options={FILTERS.map((f) => ({
                      key: f.key,
                      label: f.label,
                      count: withState ? (f.key === "ALL" ? withState.length : withState.filter((x) => x.eff.state === f.key).length) : undefined,
                    }))}
                  />
                  <label className="grid gap-1.5">
                    <span className="sr-only">Search sessions by organization or session id</span>
                    <TextInput type="search" placeholder="Search by organization or session id" value={query} onChange={(e) => setQuery(e.target.value)} />
                  </label>
                </div>
                <Section state={sessions.state} bare inset onRetry={sessions.reload} loading={<Skeleton className="h-[240px]" />}>
                  {({ items: rows }) => {
                    if (rows.length === 0) {
                      return (
                        <div className="px-5 pb-5">
                          <EmptyBlock title="No support sessions have been recorded">A session needs a reason, a tenant approval and an expiry, and every step is audited. Request one below.</EmptyBlock>
                        </div>
                      );
                    }
                    const q = query.trim().toLowerCase();
                    const shown = rows
                      .map((s) => ({ s, eff: effectiveSession(s.status, s.expiresAt, now) }))
                      .filter(({ s, eff }) =>
                        (filter === "ALL" || eff.state === filter) &&
                        (q === "" || s.id.toLowerCase().includes(q) || (nameOf(s.organizationId) ?? "").toLowerCase().includes(q)));
                    if (shown.length === 0) {
                      return <div className="px-5 pb-5"><EmptyBlock title="No sessions match">Change the filter or the search.</EmptyBlock></div>;
                    }
                    return (
                      <TableWrap label="Support sessions" minWidth={460}>
                        <thead><tr><Th>Organization</Th><Th>State</Th><Th>Expires (UTC)</Th></tr></thead>
                        <tbody>
                          {shown.map(({ s, eff }) => {
                            const open = selected === s.id;
                            return (
                              <tr key={s.id} className={open ? "bg-zs-hover" : undefined}>
                                <Td>
                                  <button type="button" aria-pressed={open} onClick={() => setSelected(s.id)} className="block min-h-[40px] w-full text-left">
                                    <span className="block font-semibold text-zs-text">{nameOf(s.organizationId) ?? `Organization ${shortId(s.organizationId)}…`}</span>
                                    <Mono className="block text-[11px] text-zs-dim" title={s.id}>session {shortId(s.id)}…</Mono>
                                  </button>
                                </Td>
                                <Td>
                                  <Pill tone={sessionTone(eff.state)}>{sessionLabel(eff.state)}</Pill>
                                  {eff.stale ? <span className="mt-1 block text-xs text-zs-dim">stored: {sessionLabel(s.status)}</span> : null}
                                </Td>
                                <Td>
                                  <Mono>{formatDateTimeUtc(s.expiresAt)}</Mono>
                                  <span className="block text-xs text-zs-dim">{formatRelative(s.expiresAt, now)}</span>
                                </Td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </TableWrap>
                    );
                  }}
                </Section>
                <p className="px-5 pb-5 pt-3 text-xs leading-relaxed text-zs-dim">
                  All times are UTC; the request time is in the session’s detail. A session whose time has passed grants nothing, whatever is stored: the API never rewrites it to Expired, so “Expired” here is judged from the
                  expiry time.
                </p>
              </Card>

              <RequestForm
                orgs={orgList}
                orgsReady={orgs.state.status === "ready"}
                onRetryOrgs={orgs.reload}
                onCreated={(session, orgName) => {
                  setNotice(`Requested access to ${orgName}. Session ${shortId(session.id)}… is awaiting approval and grants nothing yet. Give its id to an OWNER or ADMIN of that organization. Audited as SUPPORT_ACCESS_STARTED.`);
                  setSelected(session.id);
                  sessions.reload();
                }}
              />
            </div>

            <div className="grid min-w-0 flex-[2_1_380px] max-w-full gap-4">
              {current ? (
                <>
                  <SessionDetail
                    key={current.id}
                    session={current}
                    orgName={nameOf(current.organizationId)}
                    onClose={() => setSelected(null)}
                    onChanged={(message) => { setNotice(message); sessions.reload(); }}
                  />
                  <AuditTrail key={current.organizationId} orgId={current.organizationId} orgName={nameOf(current.organizationId)} session={current} />
                </>
              ) : (
                <>
                  <Card><EmptyBlock title="Select a session">Choose one from the list to see its reason, scope, lifecycle, actions and the audit trail for its organization.</EmptyBlock></Card>
                  <HowItWorks />
                </>
              )}
            </div>
          </div>
          {current ? <HowItWorks /> : null}
        </div>
      )}
    </div>
  );
}

function HowItWorks() {
  const steps: Array<[string, string]> = [
    ["1 · Request", "An operator names an organization, a reason of 10 to 1,000 characters, the areas in scope and a window of 1 to 168 hours. It starts awaiting approval. A tenant-approved flag in the request is ignored."],
    ["2 · Approval", "Only an OWNER or ADMIN of that organization can approve, from their own side: the session is looked up under the approver’s own organization. The repo has no tenant-facing screen or notification for this yet."],
    ["3 · Window", "The clock starts at the request, not at approval, so a slow approval shortens the window. Once the expiry has passed the session grants nothing, whatever is stored."],
    ["4 · Record", "Requested, approved and ended are audited with ids; the request row also keeps the reason and areas. Expiry is not audited, and nothing records what an operator does during a session: no API route requires a session yet."],
  ];
  return (
    <Card labelledBy="h-how-support">
      <CardHead id="h-how-support" title="How support access works" sub="The rules the API applies today, and where it stops." />
      <ol className="mt-3 grid gap-4 text-[13px]">
        {steps.map(([title, text]) => (
          <li key={title}><b className="block font-semibold text-zs-text">{title}</b><span className="mt-1 block text-xs leading-relaxed text-zs-dim">{text}</span></li>
        ))}
      </ol>
    </Card>
  );
}
