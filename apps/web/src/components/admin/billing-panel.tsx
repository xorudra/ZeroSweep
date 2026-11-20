"use client";

import { useState, type FormEvent } from "react";
import { OrgSelect } from "./commercial-bits";
import { LIST_CAP, type CommercialData } from "./commercial-data";
import { billingLabel, billingTone } from "./commercial-info";
import { formatCount } from "./format";
import { Button, Callout, Card, CardHead, Field, Mono, Pill, Src, TextInput } from "./primitives";
import { Section, Skeleton } from "./states";
import type { BillingStatus } from "./types";
import { postJson, useAction } from "./use-admin-data";

/**
 * Billing. The platform never simulates payments: with no provider there is
 * no payment path at all, and card data is refused outright. The provider is
 * chosen by the deployment (PRODUCT_BILLING_PROVIDER), not from this page.
 */
export function BillingPanel({ data }: { data: CommercialData }) {
  const billing = data.release.status === "ready" ? data.release.data.billing : null;
  const manual = billing !== null && billing.status === "CONFIGURED" && billing.provider === "MANUAL_INVOICE";

  return (
    <div className="grid gap-4">
      <Card labelledBy="h-provider">
        <CardHead id="h-provider" title="Billing provider" sub="Chosen by the deployment, not from this page." right={<Src>GET /platform/release</Src>} />
        <Section state={data.release} bare onRetry={data.reload.release} loading={<Skeleton className="mt-4 h-[110px]" />}>
          {({ billing: b }) => <ProviderBody billing={b} />}
        </Section>
      </Card>

      <div className="flex flex-wrap items-start gap-4">
        <div className="min-w-0 flex-[3_1_460px] max-w-full"><ManualInvoiceCard data={data} enabled={manual} known={billing !== null} /></div>
        <div className="min-w-0 flex-[2_1_320px] max-w-full"><MovesCard /></div>
      </div>
    </div>
  );
}

function ProviderBody({ billing }: { billing: BillingStatus }) {
  return (
    <>
      <dl className="mt-4 grid grid-cols-[auto_1fr] gap-x-5 gap-y-3 text-[13px]">
        <dt className="text-zs-dim">Status</dt>
        <dd className="text-right"><Pill tone={billingTone(billing.status)}>{billingLabel(billing.status)}</Pill></dd>
        <dt className="text-zs-dim">Provider</dt>
        <dd className="text-right text-zs-text">{billing.provider ? <Mono>{billing.provider}</Mono> : "None"}</dd>
      </dl>
      {billing.reason ? <p className="mt-3 text-[13px] leading-relaxed text-zs-muted">{billing.reason}</p> : null}
      <p className="mt-3 text-xs leading-relaxed text-zs-dim">
        PRODUCT_BILLING_PROVIDER accepts <Mono>manual</Mono> or <Mono>test</Mono>; unset, billing is not configured. The test provider is refused in production.
        Billing webhooks are accepted only with a configured provider and a webhook secret, and each event is applied once.
      </p>
    </>
  );
}

// ---------------------------------------------------------------------------

function ManualInvoiceCard({ data, enabled, known }: { data: CommercialData; enabled: boolean; known: boolean }) {
  const [orgId, setOrgId] = useState("");
  const [invoiceId, setInvoiceId] = useState("");
  const [status, setStatus] = useState("");
  const [amount, setAmount] = useState("");
  const [currency, setCurrency] = useState("");
  const [ref, setRef] = useState("");
  const [touched, setTouched] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const action = useAction();

  const orgs = data.orgs.status === "ready" ? data.orgs.data.items : [];
  const org = orgs.find((o) => o.id === orgId) ?? null;

  const rawAmount = amount.trim();
  const amountN = rawAmount === "" ? null : /^\d+$/.test(rawAmount) ? Number(rawAmount) : NaN;
  const orgError = orgId ? null : "Choose an organization.";
  const idError = invoiceId.trim().length < 1 || invoiceId.trim().length > 200 ? "1 to 200 characters." : null;
  const statusError = status.trim().length < 1 || status.trim().length > 64 ? "1 to 64 characters." : null;
  const amountError = amountN !== null && !Number.isSafeInteger(amountN) ? "A whole number of minor units, such as cents." : null;
  const currencyError = currency.trim().length > 8 ? "At most 8 characters." : null;
  const refError = ref.trim().length > 500 ? "At most 500 characters." : null;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setTouched(true);
    setNotice(null);
    if (!enabled || orgError || idError || statusError || amountError || currencyError || refError || !org) return;
    const ok = await action.run(
      () => postJson("/platform/billing/manual-invoices", {
        organizationId: org.id, externalInvoiceId: invoiceId.trim(), status: status.trim(),
        ...(currency.trim() ? { currency: currency.trim() } : {}),
        ...(amountN !== null ? { amountCents: amountN } : {}),
        ...(ref.trim() ? { hostedInvoiceRef: ref.trim() } : {}),
      }),
      "",
    );
    if (ok) {
      setNotice(`Recorded invoice ${invoiceId.trim()} for ${org.name}. No subscription changed and no audit row was written.`);
      setInvoiceId(""); setStatus(""); setAmount(""); setCurrency(""); setRef(""); setTouched(false);
    }
  }

  return (
    <Card labelledBy="h-invoice">
      <CardHead
        id="h-invoice"
        title="Record a manual invoice"
        sub="For deployments billed by invoice: keeps a reference to an invoice raised outside the platform."
        right={<Src>POST /platform/billing/manual-invoices</Src>}
      />
      {known && !enabled ? (
        <div className="mt-4">
          <Callout tone="info" title="Manual invoices are switched off">
            The configured billing provider is not MANUAL_INVOICE, so the API refuses to record an invoice (it answers 503 and stores nothing).
            Set PRODUCT_BILLING_PROVIDER to <Mono>manual</Mono> to use this.
          </Callout>
        </div>
      ) : null}
      {!known ? <div className="mt-4"><Callout tone="info">The billing provider could not be read, so the form is held back.</Callout></div> : null}
      <form onSubmit={submit} aria-label="Record a manual invoice" noValidate className="mt-4 grid gap-4">
        {notice ? <Callout tone="ok">{notice}</Callout> : null}
        <fieldset disabled={!enabled || action.busy} className="grid gap-4 disabled:opacity-60">
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Organization" error={touched ? orgError : null} hint={orgs.length >= LIST_CAP ? `Only the ${LIST_CAP} most recent organizations are listed.` : undefined}>
              <OrgSelect orgs={orgs} value={orgId} onChange={setOrgId} />
            </Field>
            <Field label="Invoice ID" error={touched ? idError : null} hint="Your own invoice number.">
              <TextInput value={invoiceId} onChange={(e) => setInvoiceId(e.target.value)} className="font-mono" maxLength={200} autoComplete="off" />
            </Field>
          </div>
          <div className="grid gap-4 min-[1000px]:grid-cols-3">
            <Field label="Status" error={touched ? statusError : null} hint="Free text, such as OPEN, PAID or VOID.">
              <TextInput value={status} onChange={(e) => setStatus(e.target.value)} maxLength={64} autoComplete="off" />
            </Field>
            <Field
              label="Amount (optional)"
              error={touched ? amountError : null}
              hint={amountN !== null && Number.isSafeInteger(amountN) ? `${formatCount(amountN)} minor units` : "Minor units, such as cents."}
            >
              <TextInput inputMode="numeric" value={amount} onChange={(e) => setAmount(e.target.value)} className="font-mono" autoComplete="off" />
            </Field>
            <Field label="Currency (optional)" error={touched ? currencyError : null} hint="Such as USD.">
              <TextInput value={currency} onChange={(e) => setCurrency(e.target.value)} className="font-mono" maxLength={8} autoComplete="off" />
            </Field>
          </div>
          <Field label="Invoice link or reference (optional)" error={touched ? refError : null} hint="Where the invoice lives. Never enter card or bank details: the API refuses payment data.">
            <TextInput value={ref} onChange={(e) => setRef(e.target.value)} maxLength={500} autoComplete="off" />
          </Field>
        </fieldset>
        <p className="text-xs leading-relaxed text-zs-dim">
          Recording an invoice changes no subscription and writes no audit row. There is no route in this plane to list or edit invoice references.
        </p>
        {action.error ? <Callout tone="err">{action.error}</Callout> : null}
        <div><Button type="submit" variant="primary" busy={action.busy} disabled={!enabled}>Record invoice</Button></div>
      </form>
    </Card>
  );
}

// ---------------------------------------------------------------------------

function MovesCard() {
  const moves: Array<[string, string]> = [
    ["Provider webhook", "With a configured provider and webhook secret, each signed event is applied once and can change a subscription’s status."],
    ["Trial expiry sweep", "Moves an overdue trial and its TRIALING subscription to EXPIRED. An operator runs it; nothing schedules it."],
    ["Operator creates a record", "“New subscription” on the Subscriptions tab adds a record. It is the only subscription write in this plane."],
    ["Tenant action", "A tenant changes plan or cancels from its own billing page."],
  ];
  return (
    <Card labelledBy="h-moves">
      <CardHead id="h-moves" title="What moves a subscription" sub="Every path that changes a subscription’s status." />
      <ul className="mt-3 grid gap-3 text-[13px]">
        {moves.map(([title, text]) => (
          <li key={title}><b className="block font-medium text-zs-text">{title}</b><span className="block text-xs leading-relaxed text-zs-dim">{text}</span></li>
        ))}
      </ul>
      <p className="mt-4 text-xs leading-relaxed text-zs-dim">
        Nothing renews a subscription or applies “cancel at period end”. A past-due subscription keeps its plan’s entitlements and limits until an event changes it.
      </p>
    </Card>
  );
}
