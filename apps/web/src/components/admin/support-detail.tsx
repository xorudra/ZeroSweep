"use client";

import { useState } from "react";
import { cn } from "@/lib/utils";
import { Def } from "./commercial-bits";
import { ConfirmPanel } from "./confirm-panel";
import { formatDuration, formatRelative, formatDateTimeUtc, humanize, shortId } from "./format";
import { Button, Callout, Card, CardHead, Mono, Pill, Src } from "./primitives";
import { SESSION_MOVES, SESSION_STATES, effectiveSession, endActionLabels, sessionLabel, sessionTone } from "./support-info";
import type { SupportSession } from "./types";
import { postJson, useAction } from "./use-admin-data";

export function SessionDetail({
  session: s, orgName, onClose, onChanged,
}: { session: SupportSession; orgName: string | null; onClose: () => void; onChanged: (message: string) => void }) {
  const [confirming, setConfirming] = useState(false);
  const action = useAction();
  const now = Date.now();
  const eff = effectiveSession(s.status, s.expiresAt, now);
  const stored = s.status;
  const open = stored === "PENDING_APPROVAL" || stored === "ACTIVE";
  const sameAccount = s.approvedById !== null && s.approvedById === s.operatorId;
  const left = Date.parse(s.expiresAt) - now;
  const windowMs = Date.parse(s.expiresAt) - Date.parse(s.createdAt);
  const labels = endActionLabels(eff.state);
  const areas = Array.isArray(s.scope?.areas) ? s.scope.areas : [];
  const moves = SESSION_MOVES[stored] ?? [];

  async function end() {
    const ok = await action.run(() => postJson(`/platform/support-access/${encodeURIComponent(s.id)}/end`, {}), "");
    if (ok) {
      setConfirming(false);
      onChanged(`${eff.state === "PENDING_APPROVAL" ? "Request withdrawn" : eff.state === "EXPIRED" ? "Record closed" : "Session ended"}. Audited as SUPPORT_ACCESS_ENDED.`);
    }
  }

  return (
    <Card labelledBy="h-session" highlight>
      <CardHead
        id="h-session"
        title={orgName ?? `Organization ${shortId(s.organizationId)}…`}
        sub={<>session <Mono title={s.id}>{shortId(s.id)}…</Mono> · org <Mono title={s.organizationId}>{shortId(s.organizationId)}…</Mono></>}
        right={<><Src>GET /platform/support-access</Src><Button variant="ghost" onClick={onClose}>Close</Button></>}
      />
      <div className="mt-4 flex flex-wrap gap-2">
        <Pill tone={sessionTone(eff.state)}>{sessionLabel(eff.state)}</Pill>
        {eff.stale ? <Pill>Stored: {humanize(stored)}</Pill> : null}
        {sameAccount ? <Pill tone="warn">Same account</Pill> : null}
      </div>

      {eff.stale ? (
        <div className="mt-3">
          <Callout tone="info" title="The window has closed">
            This session is stored as {humanize(stored).toLowerCase()}, but its expiry has passed, so it grants nothing. The API never rewrites a session to
            Expired; this screen judges it from the time.
          </Callout>
        </div>
      ) : null}
      {sameAccount ? (
        <div className="mt-3">
          <Callout tone="warn" title="Requested and approved by the same account">
            The operator who requested this access is also the account that approved it. Nothing in the API prevents that; review it as you would any self-approval.
          </Callout>
        </div>
      ) : null}

      <dl className="mt-4 grid grid-cols-[auto_1fr] gap-x-5 gap-y-3 text-[13px]">
        <Def label="Requested by"><Mono title={s.operatorId}>{shortId(s.operatorId)}…</Mono></Def>
        <Def label="Approved by">{s.approvedById ? <Mono title={s.approvedById}>{shortId(s.approvedById)}…</Mono> : <span className="text-zs-dim">Not approved</span>}</Def>
        <Def label="Requested"><Mono>{formatDateTimeUtc(s.createdAt)} UTC</Mono></Def>
        <Def label="Approved"><Mono>{s.startedAt ? `${formatDateTimeUtc(s.startedAt)} UTC` : "—"}</Mono></Def>
        <Def label="Expires"><Mono>{formatDateTimeUtc(s.expiresAt)} UTC</Mono></Def>
        <Def label="Time left">{left > 0 && !s.endedAt ? <Mono>{formatDuration(left)}</Mono> : <span className="text-zs-dim">{s.endedAt ? "Ended" : `Closed ${formatRelative(s.expiresAt, now)}`}</span>}</Def>
        <Def label="Window"><Mono>{formatDuration(windowMs)}</Mono></Def>
        <Def label="Ended"><Mono>{s.endedAt ? `${formatDateTimeUtc(s.endedAt)} UTC` : "—"}</Mono></Def>
      </dl>
      <p className="mt-3 text-xs leading-relaxed text-zs-dim">The window is counted from the request, not from approval, so a slow approval shortens it.</p>

      <div className="mt-5 border-t border-zs-line2 pt-4">
        <h3 className="text-[13px] font-medium text-zs-text text-balance">Reason and scope</h3>
        <p className="mt-2 whitespace-pre-wrap break-words text-[13px] leading-relaxed text-zs-muted">{s.reason}</p>
        <p className="mt-3 text-xs font-medium text-zs-muted">Areas in scope</p>
        {areas.length > 0 ? (
          <ul aria-label="Areas in scope" className="mt-2 flex flex-wrap gap-2">{areas.map((a) => <li key={a}><Pill>{a}</Pill></li>)}</ul>
        ) : (
          <p className="mt-1 text-xs text-zs-dim">None listed. The API accepts an empty list.</p>
        )}
        <p className="mt-2 text-xs text-zs-dim">Free-text labels. Nothing in the API enforces them yet.</p>
      </div>

      <div className="mt-5 border-t border-zs-line2 pt-4">
        <h3 className="text-[13px] font-medium text-zs-text text-balance">Lifecycle</h3>
        <p className="mt-1 text-xs text-zs-dim">The stored state is filled; outlined states are where it can go. Expired and Revoked exist in the database, but nothing sets them.</p>
        <ol aria-label="Session states" className="mt-3 flex flex-wrap gap-2">
          {SESSION_STATES.map((st) => {
            const current = st === stored;
            const next = moves.some((m) => m.to === st);
            return (
              <li
                key={st}
                className={cn(
                  "rounded-md border px-3 py-1 text-xs font-medium",
                  current ? "border-zs-accent bg-zs-accent text-zs-on-accent" : next ? "border-zs-ctl text-zs-text" : "border-zs-line2 text-zs-dim",
                )}
              >
                {sessionLabel(st)}
                {current ? <span className="sr-only"> (stored state)</span> : next ? <span className="sr-only"> (can move to)</span> : null}
              </li>
            );
          })}
        </ol>
        {moves.length > 0 ? (
          <ul aria-label="Moves from the stored state" className="mt-3 grid gap-2 text-xs text-zs-muted">
            {moves.map((m) => (
              <li key={m.to}><b className="font-medium text-zs-text">→ {sessionLabel(m.to)}</b><span className="block text-zs-dim">{m.note}</span></li>
            ))}
          </ul>
        ) : (
          <p className="mt-3 text-xs text-zs-dim">
            {SESSION_MOVES[stored] ? "Terminal state. Nothing re-opens a session; send a new request." : `Unrecognised stored state “${stored}”. No moves are drawn.`}
          </p>
        )}
      </div>

      <div className="mt-5 border-t border-zs-line2 pt-4">
        <h3 className="text-[13px] font-medium text-zs-text text-balance">Operator actions</h3>
        <p className="mt-1 text-xs text-zs-dim">
          Platform administrators only (MANAGE_SUPPORT_ACCESS). Every button here calls POST /platform/support-access/:id/end and is audited as SUPPORT_ACCESS_ENDED.
          There is no Approve button: an OWNER or ADMIN of the organization approves from their own side.
        </p>
        {action.notice ? <Callout tone="ok" className="mt-3">{action.notice}</Callout> : null}
        {open ? (
          <div className="mt-3">
            <Button aria-expanded={confirming} disabled={action.busy} onClick={() => { action.clear(); setConfirming((c) => !c); }}>{labels.button}</Button>
          </div>
        ) : (
          <p className="mt-3 text-xs text-zs-dim">{stored === "ENDED" ? "This session has ended. No action is offered." : "No action is offered for this state."}</p>
        )}
        {confirming && open ? (
          <div className="zs-enter mt-3">
            <ConfirmPanel
              key={eff.state}
              title={labels.title}
              variant={eff.state === "ACTIVE" ? "danger" : "primary"}
              confirmLabel={labels.confirm}
              busy={action.busy}
              error={action.error}
              onConfirm={() => void end()}
              onCancel={() => { action.clear(); setConfirming(false); }}
            >
              <p>{labels.text}</p>
              <p className="mt-2 text-xs text-zs-dim">Audited as <Src>SUPPORT_ACCESS_ENDED</Src>.</p>
            </ConfirmPanel>
          </div>
        ) : null}
      </div>
    </Card>
  );
}
