"use client";

import { useMemo, useState, type FormEvent } from "react";
import { cn } from "@/lib/utils";
import { AuditNote, Def } from "./commercial-bits";
import { LIST_CAP, type CommercialData } from "./commercial-data";
import {
  ENFORCED_QUOTAS, PLAN_STATUSES, PLAN_STATUS_EFFECT, PRODUCT_MODES, QUOTA_DIMENSIONS, QUOTA_ENFORCEMENT_NOTE,
  featureLabel, formatQuota, modeLabel, planStatusTone, signupPlanCode,
} from "./commercial-info";
import { ConfirmPanel } from "./confirm-panel";
import { formatDate, humanize, shortId } from "./format";
import { Button, Callout, Card, CardHead, Dot, Field, Mono, Pill, Select, Src, TableWrap, Td, TextArea, TextInput, Th } from "./primitives";
import { EmptyBlock, LoadingBlock, Section, Skeleton } from "./states";
import type { FeatureRow, PlanEntitlementRow, PlanRow, PlanVersionRow } from "./types";
import { postJson, useAction, useAdminData } from "./use-admin-data";

/**
 * Plans and their versions. A plan is a name plus a stack of immutable
 * versions: saving a change creates the next version, and a subscription
 * stays on the version it was created against (PlansService.updatePlan).
 *
 * Everything the form can do is something POST /platform/plans, /plans/:id
 * or /plans/:id/status accepts. Where the API's answer is thinner than the
 * action needs, the screen says so and holds the action back: a new version
 * REPLACES the entitlement set, so it is never offered unless the current
 * entitlements were actually returned to copy from.
 */

type Pending = "version" | "status" | null;

export function PlansPanel({ data }: { data: CommercialData }) {
  const [selected, setSelected] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const productMode = data.release.status === "ready" ? data.release.data.productMode : undefined;
  const signupCode = signupPlanCode(productMode);
  const plans = data.plans.status === "ready" ? data.plans.data.items : null;
  const signupBlocked =
    plans !== null && signupCode !== null &&
    !plans.some((p) => p.code === signupCode && p.status === "ACTIVE" && p.latestVersion !== null);
  const current = plans?.find((p) => p.id === selected) ?? null;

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
      {signupBlocked && signupCode ? (
        <Callout tone="warn" title="Signup would be refused right now">
          New signups on this deployment ({modeLabel(productMode)} mode) are given the <Mono>{signupCode}</Mono> plan,
          and that plan is not ACTIVE with a version. Until it is, the API rejects every signup.
        </Callout>
      ) : null}

      <div className="flex flex-wrap items-start gap-4">
        <Card padded={false} labelledBy="h-plans" className="flex-[2_1_320px] max-w-full">
          <CardHead
            className="p-5 pb-4"
            id="h-plans"
            title="Plans"
            sub="Select a plan to see its quotas and entitlements."
            right={<><Src>GET /platform/plans</Src><Button onClick={() => { setCreating(true); setNotice(null); }}>New plan…</Button></>}
          />
          <Section state={data.plans} bare inset onRetry={data.reload.plans} loading={<Skeleton className="h-[220px]" />}>
            {({ items }) => items.length === 0 ? (
              <div className="px-5 pb-5"><EmptyBlock title="No plans yet" action={<Button onClick={() => { setCreating(true); setNotice(null); }}>New plan…</Button>} /></div>
            ) : (
              <TableWrap label="Plans" minWidth={320}>
                <thead><tr><Th>Plan</Th><Th>Status</Th><Th>Version</Th></tr></thead>
                <tbody>
                  {items.map((p) => {
                    const open = !creating && selected === p.id;
                    return (
                      <tr key={p.id} className={open ? "bg-zs-hover" : undefined}>
                        <Td>
                          <button
                            type="button"
                            aria-pressed={open}
                            onClick={() => { setSelected(p.id); setCreating(false); }}
                            className="block min-h-10 w-full text-left [@media(pointer:coarse)]:min-h-11"
                          >
                            <span className="block font-medium text-zs-text">{p.name}</span>
                            <Mono className="text-zs-dim">{p.code}</Mono>
                          </button>
                        </Td>
                        <Td><Pill tone={planStatusTone(p.status)}>{humanize(p.status)}</Pill></Td>
                        <Td><Mono>{p.latestVersion ? `v${p.latestVersion.version}` : "—"}</Mono></Td>
                      </tr>
                    );
                  })}
                </tbody>
              </TableWrap>
            )}
          </Section>
        </Card>

        {creating || current ? (
          <div className="grid min-w-0 flex-[3_1_480px] max-w-full gap-4">
            {creating ? (
              <NewPlanForm
                plans={plans ?? []}
                defaultMode={productMode}
                onCancel={() => setCreating(false)}
                onCreated={(id, message) => { setCreating(false); setSelected(id); setNotice(message); data.reload.plans(); }}
              />
            ) : current ? (
              <PlanDetail
                key={current.id}
                plan={current}
                data={data}
                signupCode={signupCode}
                onChanged={(message) => { setNotice(message); data.reload.plans(); }}
              />
            ) : null}
          </div>
        ) : null}
      </div>

      <Card labelledBy="h-how-plans">
        <CardHead title="How plans work" id="h-how-plans" />
        <ul className="mt-4 grid gap-4 text-[13px] min-[1100px]:grid-cols-3">
          <li>
            <b className="block font-medium text-zs-text">Versions are immutable</b>
            <span className="mt-1 block text-xs leading-relaxed text-zs-dim">Saving a change creates the next version. A subscription stays on the version it was created against, so existing customers are not moved.</span>
          </li>
          <li>
            <b className="block font-medium text-zs-text">Status controls the catalog</b>
            <span className="mt-1 block text-xs leading-relaxed text-zs-dim">Only ACTIVE plans are listed to tenants and used for signup. Draft, deprecated and retired plans are hidden, and subscriptions already on them keep working.</span>
          </li>
          <li>
            <b className="block font-medium text-zs-text">Signup needs its default plan</b>
            <span className="mt-1 block text-xs leading-relaxed text-zs-dim">
              {signupCode
                ? <>On this deployment ({modeLabel(productMode)} mode) new signups get <Mono>{signupCode}</Mono>. While that plan is not ACTIVE, signup stops.</>
                : "The plan a new signup gets depends on the product mode. While that plan is not ACTIVE, signup stops."}
            </span>
          </li>
        </ul>
      </Card>
    </div>
  );
}

// ---------------------------------------------------------------------------

function PlanDetail({
  plan, data, signupCode, onChanged,
}: { plan: PlanRow; data: CommercialData; signupCode: string | null; onChanged: (message: string) => void }) {
  const [pending, setPending] = useState<Pending>(null);
  const v = plan.latestVersion;
  const ents = v?.entitlements;
  const onCount = ents ? ents.filter((e) => e.enabled).length : null;

  const subs = data.subs.status === "ready" ? data.subs.data.items : null;
  const subsCount = subs ? subs.filter((s) => s.planVersion?.plan?.code === plan.code).length : null;
  const subsCapped = subs !== null && subs.length >= LIST_CAP;

  const quotas = v?.quotas ?? {};
  const extraQuotaKeys = Object.keys(quotas).filter((k) => !(QUOTA_DIMENSIONS as readonly string[]).includes(k));

  return (
    <>
      <Card labelledBy="h-plan" highlight>
        <CardHead
          id="h-plan"
          title={plan.name}
          sub={<><Mono>{plan.code}</Mono> · id <Mono title={plan.id}>{shortId(plan.id)}…</Mono></>}
          right={<Src>GET /platform/plans</Src>}
        />
        <div className="mt-4 flex flex-wrap gap-2">
          <Pill tone={planStatusTone(plan.status)}>{humanize(plan.status)}</Pill>
          <Pill>{modeLabel(plan.productMode)}</Pill>
          {v ? <Pill>v{v.version}</Pill> : null}
        </div>
        {plan.description ? <p className="mt-3 text-[13px] leading-relaxed text-zs-muted">{plan.description}</p> : null}
        <dl className="mt-4 grid grid-cols-[auto_1fr] gap-x-5 gap-y-3 text-[13px]">
          <Def label="Current version">{v ? <Mono>{`v${v.version}${v.createdAt ? ` · since ${formatDate(v.createdAt)}` : ""}`}</Mono> : "No version"}</Def>
          <Def label="Features switched on">
            {onCount !== null && ents ? <Mono>{`${onCount} of ${ents.length}`}</Mono> : <span className="text-zs-dim">Not returned by this API</span>}
          </Def>
          <Def label="Subscriptions">
            {subsCount !== null
              ? <><Mono>{subsCount}</Mono>{subsCapped ? <span className="block text-xs text-zs-dim">in the {LIST_CAP} most recent</span> : null}</>
              : "—"}
          </Def>
          <Def label="Created"><Mono>{formatDate(plan.createdAt)}</Mono></Def>
        </dl>
        <p className="mt-4 text-xs leading-relaxed text-zs-dim">{PLAN_STATUS_EFFECT[plan.status] ?? "Unrecognised status."}</p>
      </Card>

      <Card labelledBy="h-quotas" padded={false}>
        <CardHead
          className="p-5 pb-3"
          id="h-quotas"
          title="Quotas"
          sub="Per organization. Copied onto an organization as quota policies when its subscription is created. “Unlimited” is an explicit no-cap entry; “Not set” means this version has no entry for that dimension."
        />
        {v ? (
          <TableWrap label={`Quotas of ${plan.code}`} minWidth={420}>
            <thead><tr><Th>Dimension</Th><Th>Limit</Th><Th>Checked by the API</Th></tr></thead>
            <tbody>
              {QUOTA_DIMENSIONS.map((d) => (
                <tr key={d}>
                  <Td><Mono className="text-zs-text">{d}</Mono></Td>
                  <Td className="tabular-nums text-zs-text">{formatQuota(d, quotas[d])}</Td>
                  <Td>{ENFORCED_QUOTAS.has(d) ? "At scan start" : <span className="text-zs-dim">Not checked</span>}</Td>
                </tr>
              ))}
              {extraQuotaKeys.map((k) => (
                <tr key={k}>
                  <Td><Mono className="text-zs-text">{k}</Mono></Td>
                  <Td className="tabular-nums text-zs-text">{formatQuota(k, quotas[k])}</Td>
                  <Td><span className="text-zs-dim">Not a known dimension — never read</span></Td>
                </tr>
              ))}
            </tbody>
          </TableWrap>
        ) : (
          <div className="px-5 pb-5"><EmptyBlock title="This plan has no version" action={<Button onClick={data.reload.plans}>Check again</Button>}>The API returned no version for this plan.</EmptyBlock></div>
        )}
        <p className="px-5 pb-5 pt-3 text-xs leading-relaxed text-zs-dim">{QUOTA_ENFORCEMENT_NOTE}</p>
      </Card>

      <Card labelledBy="h-ents">
        <CardHead id="h-ents" title="Entitlements" sub="The features this plan version switches on." />
        {ents ? (
          ents.length === 0 ? (
            <div className="mt-3"><EmptyBlock title="No entitlements" action={<Button onClick={() => setPending("version")}>New version…</Button>}>This version switches no feature on.</EmptyBlock></div>
          ) : (
            <ul aria-label={`Entitlements of ${plan.code}`} className="mt-3 grid grid-cols-[repeat(auto-fill,minmax(210px,1fr))] gap-x-4 gap-y-2 text-[13px]">
              {[...ents].sort((a, b) => Number(b.enabled) - Number(a.enabled) || a.featureKey.localeCompare(b.featureKey)).map((e) => (
                <li key={e.featureKey} className={cn("flex items-start gap-3", e.enabled ? "text-zs-text" : "text-zs-dim")}>
                  <Dot tone={e.enabled ? "ok" : "neutral"} className="mt-1.5" />
                  <span>
                    {featureLabel(e.featureKey)}
                    <span className="sr-only">{e.enabled ? " — on" : " — off"}</span>
                    {e.limit !== null && e.limit !== undefined ? <span className="text-zs-dim"> · limit {e.limit}</span> : null}
                  </span>
                </li>
              ))}
            </ul>
          )
        ) : (
          <div className="mt-3">
            <Callout tone="info" title="This API version does not return entitlements">
              GET /platform/plans returns each plan’s latest version without its entitlement rows, so they cannot be shown here. Update the API
              (the patch that adds them to the plan list) to see them and to edit them from this screen.
            </Callout>
          </div>
        )}
      </Card>

      <Card labelledBy="h-plan-actions">
        <CardHead id="h-plan-actions" title="Operator actions" sub="Platform administrators only." />
        <div className="mt-3 flex flex-wrap gap-2">
          <Button
            aria-expanded={pending === "version"}
            disabled={!v || !ents}
            onClick={() => setPending(pending === "version" ? null : "version")}
          >
            New version…
          </Button>
          <Button aria-expanded={pending === "status"} onClick={() => setPending(pending === "status" ? null : "status")}>Change status…</Button>
        </div>
        {v && !ents ? (
          <p className="mt-3 text-xs leading-relaxed text-zs-dim">
            New version is unavailable: saving one replaces the plan’s whole entitlement set, and this API did not return the current set to copy from.
          </p>
        ) : null}
        {!v ? <p className="mt-3 text-xs leading-relaxed text-zs-dim">New version is unavailable: this plan has no version to copy from.</p> : null}

        {pending === "version" && v && ents ? (
          <div className="zs-enter mt-4">
            <VersionForm
              plan={plan}
              version={v}
              entitlements={ents}
              onCancel={() => setPending(null)}
              onSaved={(message) => { setPending(null); onChanged(message); }}
            />
          </div>
        ) : null}
        {pending === "status" ? (
          <div className="zs-enter mt-4">
            <StatusForm
              plan={plan}
              ents={ents}
              signupCode={signupCode}
              onCancel={() => setPending(null)}
              onSaved={(message) => { setPending(null); onChanged(message); }}
            />
          </div>
        ) : null}
      </Card>
    </>
  );
}

// ---------------------------------------------------------------------------

function NewPlanForm({
  plans, defaultMode, onCancel, onCreated,
}: {
  plans: PlanRow[]; defaultMode: string | undefined; onCancel: () => void; onCreated: (id: string, message: string) => void;
}) {
  const [code, setCode] = useState("");
  const [name, setName] = useState("");
  const [mode, setMode] = useState<string>(defaultMode && (PRODUCT_MODES as readonly string[]).includes(defaultMode) ? defaultMode : "SAAS");
  const [description, setDescription] = useState("");
  const [touched, setTouched] = useState(false);
  const action = useAction();

  const c = code.trim();
  const codeError =
    c.length < 2 || c.length > 64 ? "2 to 64 characters."
    : plans.some((p) => p.code === c) ? "A plan with this code already exists."
    : null;
  const nameError = name.trim().length < 1 || name.trim().length > 160 ? "1 to 160 characters." : null;
  const descError = description.length > 1000 ? "At most 1000 characters." : null;
  const conventional = /^[A-Z][A-Z0-9_]*$/.test(c);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setTouched(true);
    if (codeError || nameError || descError) return;
    let createdId = "";
    const ok = await action.run(async () => {
      const row = await postJson<{ id: string }>("/platform/plans", {
        code: c, name: name.trim(), productMode: mode, entitlements: [],
        ...(description.trim() ? { description: description.trim() } : {}),
      });
      createdId = row.id;
    }, "");
    if (ok) onCreated(createdId, `Created plan ${c} as a draft, version 1, with no entitlements and no quotas. Audited as PLAN_CREATED.`);
  }

  return (
    <Card labelledBy="h-new-plan" highlight>
      <CardHead id="h-new-plan" title="New plan" sub="Creates version 1 as a DRAFT with no entitlements and no quotas. Add them with “New version…”, then activate it." right={<Src>POST /platform/plans</Src>} />
      <form onSubmit={submit} className="mt-4 grid gap-4" noValidate>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Plan code" error={touched ? codeError : null} hint={conventional || c === "" ? "Used in the API and as the signup default; it cannot be changed later. Convention: UPPER_SNAKE_CASE." : "Any 2 to 64 characters work; the convention is UPPER_SNAKE_CASE, like SAAS_STARTER."}>
            <TextInput value={code} onChange={(e) => setCode(e.target.value)} className="font-mono" autoComplete="off" spellCheck={false} maxLength={64} />
          </Field>
          <Field label="Name" error={touched ? nameError : null} hint="Shown to tenants.">
            <TextInput value={name} onChange={(e) => setName(e.target.value)} maxLength={160} />
          </Field>
        </div>
        <Field label="Product mode" hint="The deployment mode this plan is meant for. It is recorded; it does not by itself restrict where the plan can be used.">
          <Select value={mode} onChange={(e) => setMode(e.target.value)}>
            {PRODUCT_MODES.map((m) => <option key={m} value={m}>{modeLabel(m)}</option>)}
          </Select>
        </Field>
        <Field label="Description (optional)" error={touched ? descError : null}>
          <TextArea value={description} onChange={(e) => setDescription(e.target.value)} maxLength={1000} rows={3} />
        </Field>
        <AuditNote action="PLAN_CREATED">code and product mode</AuditNote>
        {action.error ? <Callout tone="err">{action.error}</Callout> : null}
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" variant="primary" busy={action.busy}>Create plan</Button>
          <Button variant="ghost" onClick={onCancel} disabled={action.busy}>Cancel</Button>
        </div>
      </form>
    </Card>
  );
}

// ---------------------------------------------------------------------------

type QuotaMode = "unset" | "unlimited" | "limit";

function VersionForm({
  plan, version, entitlements, onCancel, onSaved,
}: {
  plan: PlanRow; version: PlanVersionRow; entitlements: PlanEntitlementRow[]; onCancel: () => void; onSaved: (message: string) => void;
}) {
  const features = useAdminData<{ items: FeatureRow[] }>("/platform/features");
  return (
    <Section state={features.state} bare onRetry={features.reload} loading={<LoadingBlock label="Loading the feature registry" rows={4} />}>
      {({ items }) => (
        <VersionEditor plan={plan} version={version} entitlements={entitlements} features={items} onCancel={onCancel} onSaved={onSaved} />
      )}
    </Section>
  );
}

function VersionEditor({
  plan, version, entitlements, features, onCancel, onSaved,
}: {
  plan: PlanRow; version: PlanVersionRow; entitlements: PlanEntitlementRow[]; features: FeatureRow[];
  onCancel: () => void; onSaved: (message: string) => void;
}) {
  const action = useAction();
  const byKey = useMemo(() => new Map(entitlements.map((e) => [e.featureKey, e])), [entitlements]);
  const [on, setOn] = useState<Record<string, boolean>>(() => {
    const init: Record<string, boolean> = {};
    for (const f of features) init[f.key] = byKey.get(f.key)?.enabled ?? false;
    return init;
  });
  const [qMode, setQMode] = useState<Record<string, QuotaMode>>(() => {
    const init: Record<string, QuotaMode> = {};
    for (const d of QUOTA_DIMENSIONS) {
      const q = version.quotas?.[d];
      init[d] = q === undefined ? "unset" : q === null ? "unlimited" : "limit";
    }
    return init;
  });
  const [qVal, setQVal] = useState<Record<string, string>>(() => {
    const init: Record<string, string> = {};
    for (const d of QUOTA_DIMENSIONS) {
      const q = version.quotas?.[d];
      init[d] = typeof q === "number" ? String(q) : "";
    }
    return init;
  });

  const parsed = useMemo(() => {
    const errors: Record<string, string> = {};
    const quotas: Record<string, number | null> = {};
    // Entries for dimensions this screen does not edit are carried over untouched, so saving never drops them.
    for (const [k, val] of Object.entries(version.quotas ?? {})) {
      if (!(QUOTA_DIMENSIONS as readonly string[]).includes(k)) quotas[k] = val;
    }
    for (const d of QUOTA_DIMENSIONS) {
      const mode = qMode[d];
      if (mode === "unset") continue;
      if (mode === "unlimited") { quotas[d] = null; continue; }
      const raw = (qVal[d] ?? "").trim();
      if (!/^\d+$/.test(raw)) { errors[d] = "Enter a whole number, 0 or more."; continue; }
      const n = Number(raw);
      if (!Number.isSafeInteger(n)) { errors[d] = "That number is too large."; continue; }
      quotas[d] = n;
    }
    return { quotas, errors };
  }, [qMode, qVal, version.quotas]);

  const payload = useMemo(() => {
    const list: Array<{ featureKey: string; enabled: boolean; limit: number | null; configuration?: Record<string, unknown> }> = [];
    const seen = new Set<string>();
    for (const f of features) {
      seen.add(f.key);
      const existing = byKey.get(f.key);
      const enabled = on[f.key] ?? false;
      if (!existing && !enabled) continue;
      list.push({
        featureKey: f.key, enabled, limit: existing?.limit ?? null,
        ...(existing?.configuration ? { configuration: existing.configuration } : {}),
      });
    }
    // Rows for keys the registry does not list are carried over as stored; the API is the judge of them.
    for (const e of entitlements) {
      if (seen.has(e.featureKey)) continue;
      list.push({ featureKey: e.featureKey, enabled: e.enabled, limit: e.limit ?? null, ...(e.configuration ? { configuration: e.configuration } : {}) });
    }
    return list;
  }, [features, byKey, on, entitlements]);

  const switchedOn = features.filter((f) => on[f.key] && !(byKey.get(f.key)?.enabled ?? false)).length;
  const switchedOff = features.filter((f) => !on[f.key] && (byKey.get(f.key)?.enabled ?? false)).length;
  const quotaChanges = QUOTA_DIMENSIONS.filter((d) => parsed.quotas[d] !== version.quotas?.[d]).length;
  const changed = switchedOn + switchedOff + quotaChanges > 0;
  const hasErrors = Object.keys(parsed.errors).length > 0;
  const nextVersion = version.version + 1;

  const nameOf = (key: string) => features.find((f) => f.key === key)?.displayName ?? humanize(key);
  const dependencyWarnings = features
    .filter((f) => on[f.key] && f.productDependency && !on[f.productDependency])
    .map((f) => `${f.displayName} is on, but it depends on ${nameOf(f.productDependency as string)}, which is off. The API does not enforce feature dependencies, so nothing stops this.`);

  async function save() {
    if (!changed || hasErrors) return;
    let saved = nextVersion;
    const ok = await action.run(async () => {
      const row = await postJson<{ version?: number }>(`/platform/plans/${encodeURIComponent(plan.id)}`, { entitlements: payload, quotas: parsed.quotas });
      if (typeof row?.version === "number") saved = row.version;
    }, "");
    if (ok) onSaved(`Saved version ${saved} of ${plan.code}. Subscriptions keep the version they were created against. Audited as PLAN_UPDATED.`);
  }

  return (
    <form onSubmit={(e) => { e.preventDefault(); void save(); }} aria-label={`New version of ${plan.code}`} className="grid gap-4 rounded-lg border border-zs-ctl bg-zs-inset p-4">
      <div>
        <p className="text-[13px] font-medium text-zs-text">New version of {plan.code}</p>
        <p className="mt-1 text-xs leading-relaxed text-zs-dim">
          Versions are immutable: this saves everything below as version {nextVersion}. Subscriptions keep the version they were created against.
        </p>
      </div>
      {plan.status === "ACTIVE" ? (
        <Callout tone="warn">This plan is ACTIVE, so version {nextVersion} applies to new signups and new subscriptions as soon as it is saved.</Callout>
      ) : null}

      <fieldset className="grid gap-2">
        <legend className="mb-1 text-xs font-medium text-zs-muted">Entitlements <span className="font-normal text-zs-dim">— tick the features this version switches on</span></legend>
        <div className="grid grid-cols-[repeat(auto-fill,minmax(230px,1fr))] gap-x-4 gap-y-1">
          {features.map((f) => (
            <label key={f.key} className="flex min-h-9 items-start gap-3 py-2 text-[13px] text-zs-text [@media(pointer:coarse)]:min-h-11 [@media(pointer:coarse)]:py-3">
              <input
                type="checkbox"
                checked={on[f.key] ?? false}
                onChange={(e) => setOn((s) => ({ ...s, [f.key]: e.target.checked }))}
                className="mt-0.5 size-4 flex-none accent-zs-accent"
              />
              <span>
                {f.displayName}
                {f.productDependency ? <span className="block text-xs text-zs-dim">needs {nameOf(f.productDependency)}</span> : null}
              </span>
            </label>
          ))}
        </div>
      </fieldset>

      <fieldset className="grid gap-2">
        <legend className="mb-1 text-xs font-medium text-zs-muted">Quotas <span className="font-normal text-zs-dim">— “Not set” leaves the dimension out of this version</span></legend>
        {QUOTA_DIMENSIONS.map((d) => (
          <div key={d} className="flex flex-wrap items-start gap-x-3 gap-y-1">
            <div className="min-w-[170px] flex-[1_1_170px] max-w-full pt-2.5">
              <Mono className="text-zs-text">{d}</Mono>
              <span className="block text-xs text-zs-dim">{ENFORCED_QUOTAS.has(d) ? "checked at scan start" : "not checked by the API"}{d === "STORAGE_BYTES" ? " · bytes" : ""}</span>
            </div>
            <Select
              aria-label={`${d}: how the limit is set`}
              value={qMode[d]}
              onChange={(e) => setQMode((s) => ({ ...s, [d]: e.target.value as QuotaMode }))}
              className="w-[150px] flex-none"
            >
              <option value="unset">Not set</option>
              <option value="unlimited">Unlimited</option>
              <option value="limit">Limit…</option>
            </Select>
            {qMode[d] === "limit" ? (
              <div className="w-[170px] flex-none">
                <TextInput
                  aria-label={`${d}: limit`}
                  aria-invalid={parsed.errors[d] ? true : undefined}
                  inputMode="numeric"
                  value={qVal[d]}
                  onChange={(e) => setQVal((s) => ({ ...s, [d]: e.target.value }))}
                  className="font-mono"
                  autoComplete="off"
                />
                {parsed.errors[d] ? <p role="alert" className="mt-1 text-xs text-zs-err-t">{parsed.errors[d]}</p> : null}
              </div>
            ) : null}
          </div>
        ))}
      </fieldset>

      {dependencyWarnings.map((w) => <Callout key={w} tone="warn">{w}</Callout>)}
      <p className="text-xs text-zs-muted" aria-live="polite">
        {changed
          ? `Version ${nextVersion}: ${switchedOn} feature${switchedOn === 1 ? "" : "s"} switched on, ${switchedOff} switched off, ${quotaChanges} quota${quotaChanges === 1 ? "" : "s"} changed.`
          : "Nothing has changed yet."}
      </p>
      <AuditNote action="PLAN_UPDATED">the new version number</AuditNote>
      {action.error ? <Callout tone="err">{action.error}</Callout> : null}
      <div className="flex flex-wrap items-center gap-2">
        <Button type="submit" variant="primary" busy={action.busy} disabled={!changed || hasErrors}>Save version {nextVersion}</Button>
        <Button variant="ghost" onClick={onCancel} disabled={action.busy}>Cancel</Button>
      </div>
    </form>
  );
}

// ---------------------------------------------------------------------------

function StatusForm({
  plan, ents, signupCode, onCancel, onSaved,
}: {
  plan: PlanRow; ents: PlanEntitlementRow[] | undefined; signupCode: string | null; onCancel: () => void; onSaved: (message: string) => void;
}) {
  const options = PLAN_STATUSES.filter((s) => s !== plan.status);
  const [target, setTarget] = useState<string>(options[0]);
  const action = useAction();
  const leavingActive = plan.status === "ACTIVE" && target !== "ACTIVE";
  const emptyVersion = target === "ACTIVE" && ents !== undefined && !ents.some((e) => e.enabled);
  const auditCode = target === "ACTIVE" ? "PLAN_ACTIVATED" : "PLAN_UPDATED";

  async function confirm() {
    const ok = await action.run(() => postJson(`/platform/plans/${encodeURIComponent(plan.id)}/status`, { status: target }), "");
    if (ok) onSaved(`${plan.code} is now ${humanize(target).toLowerCase()}. Audited as ${auditCode}.`);
  }

  return (
    <div className="grid gap-3">
      <Field label={`Change the status of ${plan.code}`} hint="The API allows any status to any other; there is no enforced order.">
        <Select value={target} onChange={(e) => { action.clear(); setTarget(e.target.value); }}>
          {options.map((s) => <option key={s} value={s}>{humanize(s)}</option>)}
        </Select>
      </Field>
      <ConfirmPanel
        key={target}
        title={`Set ${plan.code} to ${humanize(target).toLowerCase()}?`}
        variant={leavingActive ? "danger" : "primary"}
        confirmLabel={`Set to ${humanize(target).toLowerCase()}`}
        busy={action.busy}
        error={action.error}
        onConfirm={() => void confirm()}
        onCancel={onCancel}
      >
        <p>{PLAN_STATUS_EFFECT[target]}</p>
        {leavingActive && signupCode !== null && plan.code === signupCode ? (
          <p className="mt-2 text-zs-warn">This is the plan new signups get. While it is not ACTIVE, signup is refused.</p>
        ) : null}
        {emptyVersion ? <p className="mt-2 text-zs-warn">The current version switches no feature on, so tenants would be offered an empty plan.</p> : null}
        <p className="mt-2 text-xs text-zs-dim">Audited as <Src>{auditCode}</Src>{target === "ACTIVE" ? "" : " — the old and new status are in its metadata"}.</p>
      </ConfirmPanel>
    </div>
  );
}
