"use client";

import { LIST_CAP, type CommercialData } from "./commercial-data";
import { OrgCell } from "./commercial-bits";
import { effectiveLicense, licenseLabel } from "./commercial-info";
import { formatDate, formatDateUtc, formatRelative } from "./format";
import { Button, Callout, Card, CardHead, Mono, Pill, Src, TableWrap, Td, Th } from "./primitives";
import { EmptyBlock, Section, Skeleton } from "./states";
import type { LicenseRow } from "./types";
import { useAdminData } from "./use-admin-data";

/**
 * Installed licenses, read-only. A tenant installs a signed license
 * (POST /product/license/install, MANAGE_LICENSE); the platform verifies the
 * signature and dates and stores the result. This plane never creates, edits
 * or revokes one.
 *
 * The stored status is only refreshed when a tenant opens its own license
 * view, so it can lag the dates. The status pill is recalculated from the
 * dates, and the stored value is shown beside it whenever the two differ.
 */
export function LicensesPanel({ data }: { data: CommercialData }) {
  const list = useAdminData<{ items: LicenseRow[] }>("/platform/licenses");
  const licensingEnabled = data.release.status === "ready" ? data.release.data.licensingEnabled : null;
  const now = Date.now();

  return (
    <div className="grid gap-4">
      {licensingEnabled === false ? (
        <Callout tone="info" title="Licensing is not enabled on this deployment">
          No license verification public key is configured (PRODUCT_LICENSE_PUBLIC_KEY), so signed licenses are neither accepted nor evaluated.
          Plans and subscriptions are the only source of entitlements here. Anything listed below was stored before the key was removed.
        </Callout>
      ) : null}

      <Card padded={false} labelledBy="h-licenses">
        <CardHead
          className="p-5 pb-4"
          id="h-licenses"
          title="Installed licenses"
          sub="Read-only. Licenses are installed by tenants and cannot be edited or revoked from this plane."
          right={<><Src>GET /platform/licenses</Src><Button variant="ghost" onClick={list.reload} disabled={list.state.status === "loading"}>Refresh</Button></>}
        />
        <Section state={list.state} bare inset onRetry={list.reload} loading={<Skeleton className="h-[220px]" />}>
          {({ items }) => items.length === 0 ? (
            <div className="px-5 pb-5">
              <EmptyBlock title="No licenses installed" action={<Button onClick={list.reload}>Check again</Button>}>A license appears here after a tenant installs a signed license document. Nothing has been installed on this deployment yet.</EmptyBlock>
            </div>
          ) : (
            <>
              <TableWrap label="Installed licenses" minWidth={760}>
                <thead><tr><Th>License</Th><Th>Organization</Th><Th>Status</Th><Th>Valid (UTC)</Th></tr></thead>
                <tbody>
                  {items.map((l) => {
                    const eff = effectiveLicense(l.status, l.validFrom, l.expiresAt, now);
                    const enabledCount = Array.isArray(l.entitlements) ? l.entitlements.filter((e) => e.enabled !== false).length : null;
                    const lagging = eff.status !== l.status;
                    return (
                      <tr key={l.id}>
                        <Td>
                          <Mono className="text-zs-text" title={l.licenseId}>{l.licenseId}</Mono>
                          <span className="block text-xs text-zs-dim">
                            {l.edition}{enabledCount !== null ? ` · ${enabledCount} feature${enabledCount === 1 ? "" : "s"}` : ""} · installed {formatDate(l.installedAt)}
                          </span>
                        </Td>
                        <Td>
                          {l.organizationId
                            ? <OrgCell name={data.orgName(l.organizationId)} id={l.organizationId} />
                            : <span className="block font-medium text-zs-text">Platform-wide</span>}
                          {l.organization ? <span className="block text-xs text-zs-dim">licensed to {l.organization}</span> : null}
                        </Td>
                        <Td>
                          <Pill tone={eff.tone}>{licenseLabel(eff.status)}</Pill>
                          {lagging ? <span className="mt-1 block text-xs text-zs-dim">stored: {licenseLabel(l.status)}</span> : null}
                        </Td>
                        <Td>
                          <Mono>{`${formatDateUtc(l.validFrom)} → ${formatDateUtc(l.expiresAt)}`}</Mono>
                          {l.expiresAt ? (
                            <span className="block text-xs text-zs-dim">
                              {eff.daysLeft !== null && eff.daysLeft < 0 ? `ended ${formatRelative(l.expiresAt, now)}` : `ends ${formatRelative(l.expiresAt, now)}`}
                            </span>
                          ) : null}
                        </Td>
                      </tr>
                    );
                  })}
                </tbody>
              </TableWrap>
              <p className="px-5 pb-5 pt-3 text-xs leading-relaxed text-zs-dim">
                The status pill is recalculated from the dates as of now. The “stored” line is what the API holds, which is only refreshed when a tenant opens
                its license view.{items.length >= LIST_CAP ? ` The API lists the ${LIST_CAP} most recently installed licenses.` : ""}
              </p>
            </>
          )}
        </Section>
      </Card>

      <Card labelledBy="h-lic-how">
        <CardHead title="How licenses behave" id="h-lic-how" />
        <ul className="mt-3 grid gap-4 text-[13px] sm:grid-cols-2">
          <li>
            <b className="block font-medium text-zs-text">Tenants install them</b>
            <span className="mt-1 block text-xs leading-relaxed text-zs-dim">A tenant with the MANAGE_LICENSE permission installs a signed (Ed25519) license. The platform checks the signature and dates and stores the result. This plane never creates or edits licenses.</span>
          </li>
          <li>
            <b className="block font-medium text-zs-text">Stored is not always current</b>
            <span className="mt-1 block text-xs leading-relaxed text-zs-dim">The stored status is refreshed only when a tenant opens its license view, so a license can still read Expiring after its end date. That refresh also records LICENSE_EXPIRED.</span>
          </li>
          <li>
            <b className="block font-medium text-zs-text">Expiry and grace</b>
            <span className="mt-1 block text-xs leading-relaxed text-zs-dim">A license reads Expiring for its last 30 days. After the end date a grace period applies (PRODUCT_LICENSE_GRACE_DAYS, default 14) and paid capabilities keep working. After that they are restricted; data, login and export are preserved.</span>
          </li>
          <li>
            <b className="block font-medium text-zs-text">No revocation yet</b>
            <span className="mt-1 block text-xs leading-relaxed text-zs-dim">Nothing passes a revocation list to the check and there is no revoke route, so a Revoked status cannot occur today.</span>
          </li>
        </ul>
      </Card>
    </div>
  );
}
