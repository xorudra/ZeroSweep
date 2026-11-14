"use client";

import { useState } from "react";
import { BillingPanel } from "./billing-panel";
import { useCommercialData } from "./commercial-data";
import { billingLabel, modeLabel } from "./commercial-info";
import { FeaturesPanel } from "./features-panel";
import { formatCount } from "./format";
import { LicensesPanel } from "./licenses-panel";
import { PlansPanel } from "./plans-panel";
import { Button, Callout, Card, Kpi, PageTitle, Pill, Tabs } from "./primitives";
import { ForbiddenBlock } from "./states";
import { SubscriptionsPanel } from "./subscriptions-panel";
import { UsagePanel } from "./usage-panel";

export type CommercialTab = "plans" | "subs" | "licenses" | "usage" | "billing" | "features";

const ID = "commercial";

/**
 * Plans & licenses: the commercial plane. Plans and subscriptions decide what
 * an organization may use; trials, licenses and quota overrides adjust it;
 * billing records how it is paid for. Everything here reads the real
 * /platform/* endpoints, and every statement about what the API enforces was
 * checked against the code that enforces it (see commercial-info.ts).
 */
export function CommercialScreen({ initialTab = "plans" }: { initialTab?: CommercialTab }) {
  const [tab, setTab] = useState<CommercialTab>(initialTab);
  const data = useCommercialData();

  const rel = data.release.status === "ready" ? data.release.data : null;
  const subs = data.subs.status === "ready" ? data.subs.data.items : null;
  const trials = data.trials.status === "ready" ? data.trials.data.items : null;
  const plans = data.plans.status === "ready" ? data.plans.data.items : null;
  const now = Date.now();
  const pastDue = subs ? subs.filter((s) => s.status === "PAST_DUE").length : null;
  const overdue = trials ? trials.filter((t) => t.status === "ACTIVE" && Date.parse(t.expiresAt) <= now).length : null;
  const dash = "—";

  // One 403 means the account is not a platform administrator: every endpoint here needs that.
  const closed = [data.release, data.plans, data.subs, data.trials, data.orgs].some((s) => s.status === "forbidden");
  const loading = [data.release, data.plans, data.subs, data.trials, data.orgs].every((s) => s.status === "loading");

  const tabs: Array<{ id: CommercialTab; label: string }> = [
    { id: "plans", label: plans ? `Plans (${plans.length})` : "Plans" },
    { id: "subs", label: subs ? `Subscriptions & trials (${subs.length})` : "Subscriptions & trials" },
    { id: "licenses", label: "Licenses" },
    { id: "usage", label: "Usage & quotas" },
    { id: "billing", label: "Billing" },
    { id: "features", label: "Features" },
  ];

  return (
    <div>
      <PageTitle
        title="Plans & licenses"
        lead="What each organization may use and how it is paid for: plans and their versions, subscriptions and trials, installed licenses, usage, quota overrides, billing, and the feature registry. Only the things the API enforces are described as enforced."
        actions={<Button onClick={data.reload.all} disabled={loading}>Refresh</Button>}
      />
      {closed ? (
        <Card><ForbiddenBlock /></Card>
      ) : (
        <div className="grid gap-4">
          <div className="grid grid-cols-[repeat(auto-fit,minmax(min(170px,100%),1fr))] gap-4">
            <Kpi
              label="Release"
              swatch="#6C5CE7"
              value={rel ? <span className="break-all text-[24px]">{rel.version}</span> : dash}
              foot={rel ? <span>{modeLabel(rel.productMode)} mode</span> : null}
            />
            <Kpi
              label="Billing"
              swatch="#57C7FF"
              value={rel ? <span className="text-[24px]">{billingLabel(rel.billing.status)}</span> : dash}
              foot={rel ? <span>{rel.billing.provider ? `Provider: ${rel.billing.provider}` : "No provider"}</span> : null}
            />
            <Kpi
              label="Licensing"
              swatch="#CB3CFF"
              value={rel ? (rel.licensingEnabled ? "On" : "Off") : dash}
              foot={rel ? <span>{rel.licensingEnabled ? "Signed licenses are verified" : "No verification key configured"}</span> : null}
            />
            <Kpi
              label="Past-due subscriptions"
              swatch="#F5C542"
              value={pastDue !== null ? <span className={pastDue > 0 ? "text-zs-warn" : undefined}>{formatCount(pastDue)}</span> : dash}
              foot={subs ? <span>of {formatCount(subs.length)} loaded</span> : null}
            />
            <Kpi
              label="Overdue trials"
              swatch="#FF5C7A"
              value={overdue !== null ? <span className={overdue > 0 ? "text-zs-warn" : undefined}>{formatCount(overdue)}</span> : dash}
              foot={
                overdue === null ? null
                : overdue > 0 ? <><Pill tone="warn">Needs the sweep</Pill><span>Subscriptions & trials tab</span></>
                : <span>None past their end</span>
              }
            />
          </div>

          {data.release.status === "error" ? (
            <Callout tone="warn" title="Release information could not be loaded">
              The release, billing and licensing figures above, and the manual-invoice form, depend on it.{" "}
              <button type="button" onClick={data.reload.release} className="underline underline-offset-2 hover:text-zs-text">Retry</button>
            </Callout>
          ) : null}

          <Tabs label="Plans & licenses sections" idPrefix={ID} tabs={tabs} value={tab} onChange={setTab} />
          <div role="tabpanel" id={`${ID}-panel-${tab}`} aria-labelledby={`${ID}-tab-${tab}`} tabIndex={-1}>
            {tab === "plans" ? <PlansPanel data={data} /> : null}
            {tab === "subs" ? <SubscriptionsPanel data={data} /> : null}
            {tab === "licenses" ? <LicensesPanel data={data} /> : null}
            {tab === "usage" ? <UsagePanel data={data} /> : null}
            {tab === "billing" ? <BillingPanel data={data} /> : null}
            {tab === "features" ? <FeaturesPanel /> : null}
          </div>
        </div>
      )}
    </div>
  );
}
