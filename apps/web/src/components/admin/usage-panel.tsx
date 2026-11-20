"use client";

import { useState, type FormEvent } from "react";
import { AuditNote, OrgCell, OrgSelect } from "./commercial-bits";
import { LIST_CAP, orgLabel, type CommercialData } from "./commercial-data";
import { ENFORCED_QUOTAS, QUOTA_DIMENSIONS } from "./commercial-info";
import { formatBytes, formatCount, formatDateUtc } from "./format";
import { Button, Callout, Card, CardHead, Field, Mono, Select, Src, TableWrap, Td, TextArea, TextInput, Th } from "./primitives";
import { EmptyBlock, Section, Skeleton } from "./states";
import type { UsageRow } from "./types";
import { postJson, useAction, useAdminData } from "./use-admin-data";

/** The API returns at most this many billing-period aggregates, unordered (PlatformControlService.listUsage). */
const USAGE_CAP = 500;
const PAGE = 100;

export function UsagePanel({ data }: { data: CommercialData }) {
  return (
    <div className="grid gap-4">
      <UsageCard data={data} />
      <div className="flex flex-wrap items-start gap-4">
        <div className="min-w-0 flex-[3_1_460px] max-w-full"><QuotaOverrideCard data={data} /></div>
        <div className="min-w-0 flex-[2_1_320px] max-w-full"><ResolutionCard /></div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------

function UsageCard({ data }: { data: CommercialData }) {
  const usage = useAdminData<{ items: UsageRow[] }>("/platform/usage");
  const [org, setOrg] = useState("ALL");
  const [metric, setMetric] = useState("ALL");
  const [limit, setLimit] = useState(PAGE);

  return (
    <Card padded={false} labelledBy="h-usage">
      <CardHead
        className="p-5 pb-4"
        id="h-usage"
        title="Usage by billing period"
        sub="Metered counts per organization, summed over each billing period."
        right={<><Src>GET /platform/usage</Src><Button variant="ghost" onClick={usage.reload} disabled={usage.state.status === "loading"}>Refresh</Button></>}
      />
      <Section state={usage.state} bare inset onRetry={usage.reload} loading={<Skeleton className="h-[240px]" />}>
        {({ items }) => {
          if (items.length === 0) {
            return <div className="px-5 pb-5"><EmptyBlock title="No usage recorded" action={<Button onClick={usage.reload}>Check again</Button>}>Usage is written when a scan starts. Nothing has been recorded yet.</EmptyBlock></div>;
          }
          const orgIds = [...new Set(items.map((r) => r.organizationId))];
          const metrics = [...new Set(items.map((r) => r.metric))].sort();
          const label = (id: string) => { const l = orgLabel(data.orgName(id), id); return l.primary; };
          const rows = items
            .filter((r) => (org === "ALL" || r.organizationId === org) && (metric === "ALL" || r.metric === metric))
            .sort((a, b) =>
              (b.periodStart ?? "").localeCompare(a.periodStart ?? "")
              || label(a.organizationId).localeCompare(label(b.organizationId))
              || a.metric.localeCompare(b.metric));
          const shown = rows.slice(0, limit);
          return (
            <>
              <div className="flex flex-wrap gap-3 px-5 pb-4">
                <label className="grid min-w-[200px] flex-[1_1_200px] max-w-full gap-2">
                  <span className="text-xs font-medium text-zs-muted">Organization</span>
                  <Select value={org} onChange={(e) => { setOrg(e.target.value); setLimit(PAGE); }}>
                    <option value="ALL">All organizations</option>
                    {orgIds.map((id) => <option key={id} value={id}>{label(id)}</option>)}
                  </Select>
                </label>
                <label className="grid min-w-[200px] flex-[1_1_200px] max-w-full gap-2">
                  <span className="text-xs font-medium text-zs-muted">Metric</span>
                  <Select value={metric} onChange={(e) => { setMetric(e.target.value); setLimit(PAGE); }}>
                    <option value="ALL">All metrics</option>
                    {metrics.map((m) => <option key={m} value={m}>{m}</option>)}
                  </Select>
                </label>
              </div>
              {rows.length === 0 ? (
                <div className="px-5 pb-5"><EmptyBlock title="No usage matches these filters" action={<Button onClick={() => { setOrg("ALL"); setMetric("ALL"); setLimit(PAGE); }}>Clear filters</Button>}>No row fits the organization and metric together.</EmptyBlock></div>
              ) : (
                <TableWrap label="Usage by billing period" minWidth={560}>
                  <thead><tr><Th>Organization</Th><Th>Metric</Th><Th>Period starts (UTC)</Th><Th className="text-right">Count</Th></tr></thead>
                  <tbody>
                    {shown.map((r, i) => (
                      <tr key={`${r.organizationId}:${r.metric}:${r.periodStart ?? i}`}>
                        <Td><OrgCell name={data.orgName(r.organizationId)} id={r.organizationId} /></Td>
                        <Td><Mono className="text-zs-text">{r.metric}</Mono></Td>
                        <Td><Mono>{formatDateUtc(r.periodStart)}</Mono></Td>
                        <Td className="text-right tabular-nums text-zs-text">{r.metric.endsWith("_BYTES") ? formatBytes(r.quantity) : formatCount(r.quantity)}</Td>
                      </tr>
                    ))}
                  </tbody>
                </TableWrap>
              )}
              <div className="flex flex-wrap items-center justify-between gap-3 px-5 pb-5 pt-3 text-xs leading-relaxed text-zs-dim">
                <p className="tabular-nums">
                  Showing {formatCount(shown.length)} of {formatCount(rows.length)} row{rows.length === 1 ? "" : "s"}.
                  {items.length >= USAGE_CAP ? ` The API returns at most ${USAGE_CAP} aggregates, unordered, so older periods can be missing.` : ""}
                </p>
                {rows.length > shown.length ? <Button onClick={() => setLimit((n) => n + PAGE)}>Show {Math.min(PAGE, rows.length - shown.length)} more</Button> : null}
              </div>
              <p className="px-5 pb-5 text-xs leading-relaxed text-zs-dim">
                Only scan starts record usage today (SCAN_JOBS and the web, API or network scan-job counts). AI requests, reports and storage are defined
                metrics, but nothing writes them, so they never appear here.
              </p>
            </>
          );
        }}
      </Section>
    </Card>
  );
}

// ---------------------------------------------------------------------------

function QuotaOverrideCard({ data }: { data: CommercialData }) {
  const [orgId, setOrgId] = useState("");
  const [metric, setMetric] = useState<string>("MONTHLY_SCANS");
  const [limit, setLimit] = useState("");
  const [reason, setReason] = useState("");
  const [endsAt, setEndsAt] = useState("");
  const [touched, setTouched] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const action = useAction();

  const orgs = data.orgs.status === "ready" ? data.orgs.data.items : [];
  const org = orgs.find((o) => o.id === orgId) ?? null;

  const rawLimit = limit.trim();
  const limitN = /^\d+$/.test(rawLimit) ? Number(rawLimit) : NaN;
  const limitError = !Number.isSafeInteger(limitN) ? "Enter a whole number, 0 or more." : null;
  const reasonError = reason.trim().length < 3 ? "Give a reason of at least 3 characters." : reason.length > 500 ? "At most 500 characters." : null;
  const orgError = orgId ? null : "Choose an organization.";
  const endsDate = endsAt ? new Date(endsAt) : null;
  const endsError =
    endsDate === null ? null
    : !Number.isFinite(endsDate.getTime()) ? "Enter a valid date and time."
    : endsDate.getTime() <= Date.now() ? "Choose a time in the future."
    : null;
  const preview = Number.isSafeInteger(limitN) ? (metric === "STORAGE_BYTES" ? formatBytes(limitN) : formatCount(limitN)) : null;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setTouched(true);
    setNotice(null);
    if (orgError || limitError || reasonError || endsError || !org) return;
    const ok = await action.run(
      () => postJson("/platform/quota-overrides", {
        organizationId: org.id, metric, newLimit: limitN, reason: reason.trim(),
        ...(endsDate ? { expiresAt: endsDate.toISOString() } : {}),
      }),
      "",
    );
    if (ok) {
      setNotice(`Set ${metric} for ${org.name} to ${preview ?? limitN}${endsDate ? `, until ${endsDate.toLocaleString()}` : ", with no end date"}. Audited as QUOTA_OVERRIDE_CREATED.`);
      setLimit(""); setReason(""); setEndsAt(""); setTouched(false);
    }
  }

  return (
    <Card labelledBy="h-override">
      <CardHead
        id="h-override"
        title="Quota override"
        sub="Replace one organization’s limit for one dimension, for support cases and contract exceptions."
        right={<Src>POST /platform/quota-overrides</Src>}
      />
      <form onSubmit={submit} aria-label="Quota override" noValidate className="mt-4 grid gap-4">
        {notice ? <Callout tone="ok">{notice}</Callout> : null}
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Organization" error={touched ? orgError : null} hint={orgs.length >= LIST_CAP ? `Only the ${LIST_CAP} most recent organizations are listed.` : undefined}>
            <OrgSelect orgs={orgs} value={orgId} onChange={setOrgId} />
          </Field>
          <Field label="Dimension">
            <Select value={metric} onChange={(e) => setMetric(e.target.value)}>
              {QUOTA_DIMENSIONS.map((d) => <option key={d} value={d}>{d}</option>)}
            </Select>
          </Field>
        </div>
        {!ENFORCED_QUOTAS.has(metric) ? (
          <Callout tone="info">
            The API only checks MONTHLY_SCANS and CONCURRENT_SCANS. An override on {metric} is stored and becomes the organization’s limit for that
            dimension, but nothing refuses work because of it.
          </Callout>
        ) : null}
        <div className="grid gap-4 sm:grid-cols-2">
          <Field
            label={metric === "STORAGE_BYTES" ? "New limit (bytes)" : "New limit"}
            error={touched ? limitError : null}
            hint={preview ? `= ${preview}. Replaces the plan limit; 0 blocks the dimension.` : "A whole number. Replaces the plan limit; 0 blocks the dimension."}
          >
            <TextInput inputMode="numeric" value={limit} onChange={(e) => setLimit(e.target.value)} className="font-mono" autoComplete="off" />
          </Field>
          <Field label="Ends (optional)" error={touched ? endsError : null} hint="Leave empty for no end date. An override with no end stays until it is replaced.">
            <TextInput type="datetime-local" value={endsAt} onChange={(e) => setEndsAt(e.target.value)} />
          </Field>
        </div>
        <Field label="Reason" error={touched ? reasonError : null} hint="Recorded in the audit log.">
          <TextArea value={reason} onChange={(e) => setReason(e.target.value)} rows={3} maxLength={500} />
        </Field>
        <AuditNote action="QUOTA_OVERRIDE_CREATED">dimension, limit and reason</AuditNote>
        <p className="text-xs leading-relaxed text-zs-dim">
          Takes effect immediately and outranks the plan and any license. The newest active override wins. There is no route to list, edit or delete overrides:
          to undo one, set a new override, or let it end.
        </p>
        {action.error ? <Callout tone="err">{action.error}</Callout> : null}
        <div><Button type="submit" variant="primary" busy={action.busy}>Set override</Button></div>
      </form>
    </Card>
  );
}

// ---------------------------------------------------------------------------

function ResolutionCard() {
  const steps: Array<[string, string]> = [
    ["Quota override", "Newest active override for the dimension. An override with an end date stops applying after it."],
    ["Quota policy", "The organization’s own policy row, copied from its plan when the subscription was created."],
    ["Plan version quotas", "The quotas of the version on the organization’s newest live subscription (trialing, active or past due)."],
    ["License limits", "Limits in the newest installed license for the organization, or a platform-wide one. Its status and dates are not checked at this step."],
    ["No cap", "If nothing above sets the dimension, it is not limited."],
  ];
  return (
    <Card labelledBy="h-resolution">
      <CardHead id="h-resolution" title="How a limit resolves" sub="First match wins, top to bottom." />
      <ol className="mt-3 grid gap-3 text-[13px]">
        {steps.map(([title, text], i) => (
          <li key={title} className="flex gap-3">
            <span aria-hidden="true" className="mt-0.5 grid size-5 flex-none place-items-center rounded-full border border-zs-line text-xs text-zs-dim">{i + 1}</span>
            <span><b className="block font-medium text-zs-text">{title}</b><span className="block text-xs leading-relaxed text-zs-dim">{text}</span></span>
          </li>
        ))}
      </ol>
      <p className="mt-4 text-xs leading-relaxed text-zs-dim">Only MONTHLY_SCANS and CONCURRENT_SCANS are checked against the resolved limit, at scan start.</p>
    </Card>
  );
}
