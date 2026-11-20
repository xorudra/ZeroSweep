"use client";

import { useState } from "react";
import { Chips } from "./commercial-bits";
import { formatDateTimeUtc, shortId } from "./format";
import { Button, Callout, Card, CardHead, Mono, Pill, Src, TableWrap, Td, Th } from "./primitives";
import { EmptyBlock, Section, Skeleton } from "./states";
import { SUPPORT_ACTION_LABEL, SUPPORT_ACTION_TONE } from "./support-info";
import type { AuditRow, SupportSession } from "./types";
import { useAdminData } from "./use-admin-data";

/** The API returns this many rows at most: the newest, oldest first (PlatformControlService.supportAuditTrail). */
const TRAIL_CAP = 500;

type Scope = "SESSION" | "ORG";

/**
 * The audit trail behind support access for one organization:
 * GET /platform/audit?organizationId=… . The organization id is required: the
 * screen always sends one, and the API refuses a request without it rather
 * than returning every tenant's rows.
 *
 * A session can say it was approved or ended while the trail has no matching
 * row (an approval made before the audit-enum fix, or a failed audit write).
 * Those gaps are named, never papered over — but only when the trail is not
 * full, because a full trail may simply have cut the old rows off.
 */
export function AuditTrail({
  orgId, orgName, session,
}: { orgId: string; orgName: string | null; session: SupportSession | null }) {
  const trail = useAdminData<{ items: AuditRow[] }>(`/platform/audit?organizationId=${encodeURIComponent(orgId)}`);
  const [scope, setScope] = useState<Scope>("SESSION");

  return (
    <Card padded={false} labelledBy="h-trail">
      <CardHead
        className="p-5 pb-4"
        id="h-trail"
        title="Audit trail"
        sub={<>Support access for {orgName ?? <Mono>{shortId(orgId)}…</Mono>}, oldest first, as the API returns it. Times are UTC. Ids, times and the request reason only.</>}
        right={<><Src>GET /platform/audit?organizationId=</Src><Button variant="ghost" onClick={trail.reload} disabled={trail.state.status === "loading"}>Refresh</Button></>}
      />
      <Section state={trail.state} bare inset onRetry={trail.reload} loading={<Skeleton className="h-[180px]" />}>
        {({ items }) => {
          const full = items.length >= TRAIL_CAP;
          const rows = scope === "SESSION" && session ? items.filter((r) => r.resourceId === session.id) : items;
          const gaps = session && !full ? gapsFor(session, items) : [];
          return (
            <>
              {session ? (
                <div className="px-5 pb-4">
                  <Chips
                    label="Which rows to show"
                    value={scope}
                    onChange={setScope}
                    options={[
                      { key: "SESSION", label: "This session", count: items.filter((r) => r.resourceId === session.id).length },
                      { key: "ORG", label: "Whole organization", count: items.length },
                    ]}
                  />
                </div>
              ) : null}
              {gaps.length > 0 ? (
                <div className="px-5 pb-4">
                  <Callout tone="warn" title="This session has no matching audit row">
                    <ul className="list-disc pl-5">{gaps.map((g) => <li key={g}>{g}</li>)}</ul>
                  </Callout>
                </div>
              ) : null}
              {rows.length === 0 ? (
                <div className="px-5 pb-5">
                  <EmptyBlock title="No support-access rows" action={<Button onClick={trail.reload}>Check again</Button>}>
                    {scope === "SESSION" && session ? "The trail has no rows for this session." : "This organization has no support-access audit rows."}
                  </EmptyBlock>
                </div>
              ) : (
                <TableWrap label="Support access audit trail" minWidth={340}>
                  <thead><tr><Th>Event</Th><Th>Detail</Th></tr></thead>
                  <tbody>
                    {rows.map((r) => {
                      const md = r.metadata ?? {};
                      const reason = typeof md.reason === "string" ? md.reason : null;
                      const areas = Array.isArray(md.areas) ? md.areas.filter((a): a is string => typeof a === "string") : null;
                      const until = typeof md.expiresAt === "string" ? md.expiresAt : null;
                      return (
                        <tr key={r.id} className={session && r.resourceId === session.id ? "bg-zs-hover" : undefined}>
                          <Td className="align-top">
                            <Pill tone={SUPPORT_ACTION_TONE[r.action] ?? "neutral"}>{SUPPORT_ACTION_LABEL[r.action] ?? r.action}</Pill>
                            <Mono className="mt-1 block text-xs text-zs-dim">{r.action}</Mono>
                            <Mono className="mt-1 block whitespace-nowrap text-xs">{formatDateTimeUtc(r.createdAt)}</Mono>
                          </Td>
                          <Td className="align-top">
                            <span className="block text-xs text-zs-dim">by {r.actorId ? <Mono title={r.actorId}>{shortId(r.actorId)}…</Mono> : "—"}</span>
                            {scope === "ORG" && r.resourceId ? <span className="block text-xs text-zs-dim">session <Mono title={r.resourceId}>{shortId(r.resourceId)}…</Mono></span> : null}
                            {reason ? <span className="mt-1 block max-w-[200px] truncate text-zs-text" title={reason}>“{reason}”</span> : null}
                            {areas && areas.length > 0 ? <span className="block text-xs text-zs-dim">areas: {areas.join(", ")}</span> : null}
                            {until ? <span className="block text-xs text-zs-dim">window to {formatDateTimeUtc(until)} UTC</span> : null}
                          </Td>
                        </tr>
                      );
                    })}
                  </tbody>
                </TableWrap>
              )}
              <p className="px-5 pb-5 pt-3 text-xs leading-relaxed text-zs-dim">
                {full
                  ? `The API returns the newest ${TRAIL_CAP} rows, so older ones are cut off here. `
                  : ""}
                Requested, approved and ended are audited with ids; the request row also keeps the reason and areas. Expiry is not audited, and nothing records what an
                operator does during a session.
              </p>
            </>
          );
        }}
      </Section>
    </Card>
  );
}

function gapsFor(session: SupportSession, rows: AuditRow[]): string[] {
  const mine = rows.filter((r) => r.resourceId === session.id);
  const has = (action: string) => mine.some((r) => r.action === action);
  const gaps: string[] = [];
  if (!has("SUPPORT_ACCESS_STARTED")) gaps.push("The request is not in the trail (no SUPPORT_ACCESS_STARTED row).");
  if ((session.tenantApproved || session.approvedById) && !has("SUPPORT_ACCESS_APPROVED")) {
    gaps.push("The session records an approval, but there is no SUPPORT_ACCESS_APPROVED row.");
  }
  if (session.status === "ENDED" && !has("SUPPORT_ACCESS_ENDED")) gaps.push("The session is ended, but there is no SUPPORT_ACCESS_ENDED row.");
  return gaps;
}
