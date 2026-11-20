"use client";

import { useCallback, useMemo } from "react";
import { shortId } from "./format";
import type { OrgRow, PlanRow, ReleaseInfo, SubscriptionRow, TrialRow } from "./types";
import { useAdminData, type LoadState } from "./use-admin-data";

/**
 * The data every Plans & licenses panel shares, loaded once by the screen.
 * Panels that need more (licenses, usage, features) load it themselves, so
 * a tab nobody opens costs no request.
 *
 * The API caps these lists (subscriptions, trials and organizations at 200,
 * newest first); `capped` says when a list may be showing only part of the
 * truth so a count is never presented as a total.
 */
export const LIST_CAP = 200;

export interface CommercialData {
  release: LoadState<ReleaseInfo>;
  plans: LoadState<{ items: PlanRow[] }>;
  subs: LoadState<{ items: SubscriptionRow[] }>;
  trials: LoadState<{ items: TrialRow[] }>;
  orgs: LoadState<{ items: OrgRow[] }>;
  reload: { release: () => void; plans: () => void; subs: () => void; trials: () => void; orgs: () => void; all: () => void };
  /** The organization's name, or null when it is not in the loaded list. */
  orgName: (id: string) => string | null;
}

export function useCommercialData(): CommercialData {
  const release = useAdminData<ReleaseInfo>("/platform/release");
  const plans = useAdminData<{ items: PlanRow[] }>("/platform/plans");
  const subs = useAdminData<{ items: SubscriptionRow[] }>("/platform/subscriptions");
  const trials = useAdminData<{ items: TrialRow[] }>("/platform/trials");
  const orgs = useAdminData<{ items: OrgRow[] }>("/platform/organizations");

  const names = useMemo(() => {
    const m = new Map<string, string>();
    if (orgs.state.status === "ready") for (const o of orgs.state.data.items) m.set(o.id, o.name);
    return m;
  }, [orgs.state]);
  const orgName = useCallback((id: string) => names.get(id) ?? null, [names]);

  const reloadRelease = release.reload, reloadPlans = plans.reload, reloadSubs = subs.reload;
  const reloadTrials = trials.reload, reloadOrgs = orgs.reload;
  const all = useCallback(() => {
    reloadRelease(); reloadPlans(); reloadSubs(); reloadTrials(); reloadOrgs();
  }, [reloadRelease, reloadPlans, reloadSubs, reloadTrials, reloadOrgs]);

  return {
    release: release.state, plans: plans.state, subs: subs.state, trials: trials.state, orgs: orgs.state,
    reload: { release: reloadRelease, plans: reloadPlans, subs: reloadSubs, trials: reloadTrials, orgs: reloadOrgs, all },
    orgName,
  };
}

/** An organization shown by name with its short id, or by short id alone when the name is not loaded. */
export function orgLabel(name: string | null, id: string): { primary: string; secondary: string | null } {
  return name ? { primary: name, secondary: shortId(id) } : { primary: shortId(id), secondary: null };
}
