"use client";

import { useState, type FormEvent } from "react";
import { AuditNote, Chips, OrgCell, OrgSelect } from "./commercial-bits";
import { LIST_CAP, type CommercialData } from "./commercial-data";
import { LIVE_SUBSCRIPTION_STATUSES, SUBSCRIPTION_STATUSES, subscriptionTone, trialTone } from "./commercial-info";
import { ConfirmPanel } from "./confirm-panel";
import { formatDateUtc, humanize } from "./format";
import { Button, Callout, Card, CardHead, Field, Mono, Pill, Select, Src, TableWrap, Td, TextInput, Th } from "./primitives";
import { EmptyBlock, Section, Skeleton } from "./states";
import type { SubscriptionRow, TrialRow } from "./types";
import { postJson, useAction } from "./use-admin-data";

/**
 * Subscriptions and trials. A subscription is a record tying an organization
 * to a plan version; the platform reads the newest live one. Nothing renews a
 * subscription: periods do not roll over and "ends at period end" is stored
 * but never applied. A status changes only through a provider webhook, the
 * trial expiry sweep, or an operator creating a new record — which is the
 * only write this plane offers.
 */

type Filter = "ALL" | "ACTIVE" | "TRIALING" | "PAST_DUE" | "SUSPENDED" | "ENDED";

const FILTERS: Array<{ key: Filter; label: string; test: (s: SubscriptionRow) => boolean }> = [
  { key: "ALL", label: "All", test: () => true },
  { key: "ACTIVE", label: "Active", test: (s) => s.status === "ACTIVE" },
  { key: "TRIALING", label: "Trialing", test: (s) => s.status === "TRIALING" },
  { key: "PAST_DUE", label: "Past due", test: (s) => s.status === "PAST_DUE" },
  { key: "SUSPENDED", label: "Suspended", test: (s) => s.status === "SUSPENDED" },
  { key: "ENDED", label: "Ended", test: (s) => s.status === "CANCELLED" || s.status === "EXPIRED" },
];

export function SubscriptionsPanel({ data }: { data: CommercialData }) {
  const [filter, setFilter] = useState<Filter>("ALL");
  const [creating, setCreating] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const items = data.subs.status === "ready" ? data.subs.data.items : null;

  return (
    <div className="grid gap-4">
      {notice ? (
        <Callout tone="ok">
          <span className="flex flex-wrap items-center justify-between gap-3">
            <span>{notice}</span>
            <Button variant="ghost" onClick={() => setNotice(null)}>Dismiss</Button>
          </span>
        </Callout>
      ) : null}

      <Card padded={false} labelledBy="h-subs">
        <CardHead
          className="p-5 pb-4"
          id="h-subs"
          title="Subscriptions"
          sub="One row per subscription record. An organization can have several; the newest live one is the one the platform reads."
          right={<><Src>GET /platform/subscriptions</Src><Button onClick={() => { setCreating((c) => !c); setNotice(null); }} aria-expanded={creating}>New subscription…</Button></>}
        />
        {creating ? (
          <div className="zs-enter px-5 pb-5">
            <NewSubscriptionForm
              data={data}
              onCancel={() => setCreating(false)}
              onCreated={(message) => { setCreating(false); setNotice(message); data.reload.subs(); data.reload.orgs(); }}
            />
          </div>
        ) : null}
        <div className="px-5 pb-4">
          <Chips
            label="Filter subscriptions by status"
            value={filter}
            onChange={setFilter}
            options={FILTERS.map((f) => ({ key: f.key, label: f.label, count: items ? items.filter(f.test).length : undefined }))}
          />
        </div>
        <Section state={data.subs} bare inset onRetry={data.reload.subs} loading={<Skeleton className="h-[240px]" />}>
          {({ items: rows }) => {
            const test = FILTERS.find((f) => f.key === filter)?.test ?? (() => true);
            const shown = rows.filter(test);
            if (rows.length === 0) {
              return <div className="px-5 pb-5"><EmptyBlock title="No subscriptions yet" action={<Button onClick={() => { setCreating(true); setNotice(null); }}>New subscription…</Button>}>They are also created at signup and by provisioning.</EmptyBlock></div>;
            }
            if (shown.length === 0) {
              return <div className="px-5 pb-5"><EmptyBlock title="No subscription matches this filter" action={<Button onClick={() => setFilter("ALL")}>Show all statuses</Button>}>Choose another status.</EmptyBlock></div>;
            }
            return (
              <TableWrap label="Subscriptions" minWidth={700}>
                <thead><tr><Th>Organization</Th><Th>Plan</Th><Th>Status</Th><Th>Period (UTC)</Th><Th>Billing reference</Th></tr></thead>
                <tbody>
                  {shown.map((s) => (
                    <tr key={s.id}>
                      <Td><OrgCell name={data.orgName(s.organizationId)} id={s.organizationId} /></Td>
                      <Td>
                        <Mono className="text-zs-text">{s.planVersion?.plan?.code ?? "—"}</Mono>
                        {s.planVersion?.version !== undefined ? <span className="block text-xs text-zs-dim">version {s.planVersion.version}</span> : null}
                      </Td>
                      <Td>
                        <span className="flex flex-wrap gap-2">
                          <Pill tone={subscriptionTone(s.status)}>{humanize(s.status)}</Pill>
                          {s.cancelAtPeriodEnd ? <Pill tone="warn">Ends at period end</Pill> : null}
                        </span>
                      </Td>
                      <Td><Mono>{`${formatDateUtc(s.currentPeriodStart)} → ${formatDateUtc(s.currentPeriodEnd)}`}</Mono></Td>
                      <Td>{s.externalBillingReference ? <Mono title={s.externalBillingReference}>{s.externalBillingReference}</Mono> : "—"}</Td>
                    </tr>
                  ))}
                </tbody>
              </TableWrap>
            );
          }}
        </Section>
        <div className="px-5 pb-5 pt-3 text-xs leading-relaxed text-zs-dim">
          {items && items.length >= LIST_CAP ? <p className="mb-2">The API lists the {LIST_CAP} most recent subscriptions; older ones are not shown.</p> : null}
          <p>
            Nothing renews a subscription: periods do not roll over, and “Ends at period end” is stored but never applied. A status changes only by a
            provider webhook, the trial expiry sweep, or an operator creating a new record here. The tenant changes plan or cancels from its own billing page.
          </p>
        </div>
      </Card>

      <TrialsCard data={data} onSwept={(message) => { setNotice(message); data.reload.trials(); data.reload.subs(); }} />
    </div>
  );
}

// ---------------------------------------------------------------------------

function NewSubscriptionForm({
  data, onCancel, onCreated,
}: { data: CommercialData; onCancel: () => void; onCreated: (message: string) => void }) {
  const [orgId, setOrgId] = useState("");
  const [planId, setPlanId] = useState("");
  const [status, setStatus] = useState<string>("ACTIVE");
  const [reference, setReference] = useState("");
  const [touched, setTouched] = useState(false);
  const action = useAction();

  const orgs = data.orgs.status === "ready" ? data.orgs.data.items : [];
  const subs = data.subs.status === "ready" ? data.subs.data.items : [];
  const plans = (data.plans.status === "ready" ? data.plans.data.items : []).filter((p) => p.status === "ACTIVE" && p.latestVersion !== null);
  const plan = plans.find((p) => p.id === planId) ?? null;
  const org = orgs.find((o) => o.id === orgId) ?? null;
  const existingLive = subs.find((s) => s.organizationId === orgId && LIVE_SUBSCRIPTION_STATUSES.has(s.status)) ?? null;

  const orgError = orgId ? null : "Choose an organization.";
  const planError = plan ? null : "Choose a plan.";
  const refError = reference.length > 200 ? "At most 200 characters." : null;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setTouched(true);
    if (orgError || planError || refError || !plan || !plan.latestVersion || !org) return;
    const version = plan.latestVersion;
    const ok = await action.run(
      () => postJson("/platform/subscriptions", {
        organizationId: org.id, planVersionId: version.id, status,
        ...(reference.trim() ? { externalBillingReference: reference.trim() } : {}),
      }),
      "",
    );
    if (ok) onCreated(`Created a ${humanize(status).toLowerCase()} subscription for ${org.name} on ${plan.code} version ${version.version}. Audited as SUBSCRIPTION_CREATED.`);
  }

  return (
    <form onSubmit={submit} aria-label="New subscription" noValidate className="grid gap-4 rounded-lg border border-zs-ctl bg-zs-inset p-4">
      <div>
        <p className="text-[13px] font-medium text-zs-text">New subscription</p>
        <p className="mt-1 text-xs leading-relaxed text-zs-dim">
          Attaches an organization to the newest version of an ACTIVE plan and copies that version’s quotas onto the organization, replacing its
          current quota policy for every dimension the plan sets. Use it for contract customers and corrections; signup creates its own.
        </p>
      </div>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Organization" error={touched ? orgError : null} hint={data.orgs.status === "ready" && data.orgs.data.items.length >= LIST_CAP ? `Only the ${LIST_CAP} most recent organizations are listed.` : undefined}>
          <OrgSelect orgs={orgs} value={orgId} onChange={setOrgId} />
        </Field>
        <Field label="Plan" error={touched ? planError : null} hint="Only ACTIVE plans are offered here. The newest version is used.">
          <Select value={planId} onChange={(e) => setPlanId(e.target.value)}>
            <option value="">Choose a plan…</option>
            {plans.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.code}) · v{p.latestVersion?.version}</option>)}
          </Select>
        </Field>
      </div>
      {plans.length === 0 && data.plans.status === "ready" ? (
        <Callout tone="warn">No plan is ACTIVE. Activate one on the Plans tab first.</Callout>
      ) : null}
      {existingLive ? (
        <Callout tone="warn">
          {org?.name ?? "This organization"} already has a {humanize(existingLive.status).toLowerCase()} subscription on <Mono>{existingLive.planVersion?.plan?.code ?? "another plan"}</Mono>.
          This adds a second record; the platform reads the newest live one.
        </Callout>
      ) : null}
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Starting status" hint="Any status is accepted; ACTIVE is what a paying customer has.">
          <Select value={status} onChange={(e) => setStatus(e.target.value)}>
            {SUBSCRIPTION_STATUSES.map((s) => <option key={s} value={s}>{humanize(s)}</option>)}
          </Select>
        </Field>
        <Field label="Billing reference (optional)" error={touched ? refError : null} hint="Your own reference, such as a contract or invoice number.">
          <TextInput value={reference} onChange={(e) => setReference(e.target.value)} maxLength={200} autoComplete="off" />
        </Field>
      </div>
      <AuditNote action="SUBSCRIPTION_CREATED">status and plan version</AuditNote>
      {action.error ? <Callout tone="err">{action.error}</Callout> : null}
      <div className="flex flex-wrap items-center gap-2">
        <Button type="submit" variant="primary" busy={action.busy}>Create subscription</Button>
        <Button variant="ghost" onClick={onCancel} disabled={action.busy}>Cancel</Button>
      </div>
    </form>
  );
}

// ---------------------------------------------------------------------------

function isOverdue(t: TrialRow, now: number): boolean {
  return t.status === "ACTIVE" && Date.parse(t.expiresAt) <= now;
}

function TrialsCard({ data, onSwept }: { data: CommercialData; onSwept: (message: string) => void }) {
  const [confirming, setConfirming] = useState(false);
  const action = useAction();
  const trials = data.trials.status === "ready" ? data.trials.data.items : null;
  const now = Date.now();
  const overdue = trials ? trials.filter((t) => isOverdue(t, now)).length : null;

  async function sweep() {
    let expired = 0;
    const ok = await action.run(async () => {
      const res = await postJson<{ expired?: number }>("/platform/trials/expire", {});
      expired = typeof res?.expired === "number" ? res.expired : 0;
    }, "");
    if (ok) {
      setConfirming(false);
      onSwept(`Expiry sweep finished: ${expired} trial${expired === 1 ? "" : "s"} expired. Audited as TRIAL_EXPIRED, one row per trial.`);
    }
  }

  return (
    <Card padded={false} labelledBy="h-trials">
      <CardHead
        className="p-5 pb-4"
        id="h-trials"
        title="Trials"
        sub="A trial lasts PRODUCT_TRIAL_DAYS (default 14). Nothing in this codebase schedules the expiry sweep, so a trial past its end keeps granting its plan’s features until someone runs it."
        right={
          <>
            {overdue !== null && overdue > 0 ? <Pill tone="warn">{overdue} overdue</Pill> : null}
            <Src>POST /platform/trials/expire</Src>
            <Button onClick={() => { action.clear(); setConfirming((c) => !c); }} aria-expanded={confirming}>Run expiry sweep…</Button>
          </>
        }
      />
      {confirming ? (
        <div className="zs-enter px-5 pb-5">
          <ConfirmPanel
            title="Run the trial expiry sweep?"
            variant="primary"
            confirmLabel="Run sweep"
            busy={action.busy}
            error={action.error}
            onConfirm={() => void sweep()}
            onCancel={() => { action.clear(); setConfirming(false); }}
          >
            <p>
              Expires every ACTIVE trial whose end date has passed{overdue !== null ? ` — ${overdue} in the list below` : ""} — and moves each one’s TRIALING
              subscription to EXPIRED. Customer data is preserved. The sweep covers all organizations, not just the ones listed.
            </p>
            <p className="mt-2 text-xs text-zs-dim">
              Audited as <Src>TRIAL_EXPIRED</Src> for each trial — without an operator id: the sweep does not record who ran it.
            </p>
          </ConfirmPanel>
        </div>
      ) : null}
      <Section state={data.trials} bare inset onRetry={data.reload.trials} loading={<Skeleton className="h-[180px]" />}>
        {({ items }) => items.length === 0 ? (
          <div className="px-5 pb-5"><EmptyBlock title="No trials yet" action={<Button onClick={data.reload.trials}>Check again</Button>}>One starts when an organization signs up on the TRIAL plan.</EmptyBlock></div>
        ) : (
          <TableWrap label="Trials" minWidth={560}>
            <thead><tr><Th>Organization</Th><Th>Status</Th><Th>Window (UTC)</Th><Th>Conversion</Th></tr></thead>
            <tbody>
              {items.map((t) => (
                <tr key={t.id}>
                  <Td><OrgCell name={data.orgName(t.organizationId)} id={t.organizationId} /></Td>
                  <Td>
                    <span className="flex flex-wrap gap-2">
                      <Pill tone={trialTone(t.status)}>{humanize(t.status)}</Pill>
                      {isOverdue(t, now) ? <Pill tone="warn">Overdue</Pill> : null}
                    </span>
                  </Td>
                  <Td><Mono>{`${formatDateUtc(t.startedAt)} → ${formatDateUtc(t.expiresAt)}`}</Mono></Td>
                  <Td>{t.conversionStatus ? humanize(t.conversionStatus) : "—"}</Td>
                </tr>
              ))}
            </tbody>
          </TableWrap>
        )}
      </Section>
      <p className="px-5 pb-5 pt-3 text-xs leading-relaxed text-zs-dim">
        Expiring a trial moves it and its TRIALING subscription to EXPIRED and records TRIAL_EXPIRED. Customer data is preserved.
        {data.trials.status === "ready" && data.trials.data.items.length >= LIST_CAP ? ` The API lists the ${LIST_CAP} most recent trials.` : ""}
      </p>
    </Card>
  );
}
