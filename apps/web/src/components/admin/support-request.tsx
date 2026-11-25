"use client";

import { useState, type FormEvent } from "react";
import { AuditNote, OrgSelect } from "./commercial-bits";
import { LIST_CAP } from "./commercial-data";
import { formatDateTimeUtc } from "./format";
import { Button, Callout, Card, CardHead, chipClass, Field, Src, TextArea, TextInput } from "./primitives";
import { AREA_SUGGESTIONS, DURATION_PRESETS } from "./support-info";
import type { OrgRow, SupportSession } from "./types";
import { postJson, useAction } from "./use-admin-data";

const MAX_AREAS = 16;
const LONG_WINDOW_HOURS = 72;

/**
 * Request support access (POST /platform/support-access). The session starts
 * PENDING_APPROVAL and grants nothing until an OWNER or ADMIN of that
 * organization approves it. The window's clock starts now, at the request, so
 * a slow approval shortens the access. A tenant-approved flag is never sent:
 * the API ignores it by design.
 */
export function RequestForm({
  orgs, orgsReady, onRetryOrgs, onCreated,
}: {
  orgs: OrgRow[]; orgsReady: boolean; onRetryOrgs: () => void;
  onCreated: (session: SupportSession, orgName: string) => void;
}) {
  const [orgId, setOrgId] = useState("");
  const [reason, setReason] = useState("");
  const [areas, setAreas] = useState<string[]>([]);
  const [custom, setCustom] = useState("");
  const [customError, setCustomError] = useState<string | null>(null);
  const [hours, setHours] = useState("8");
  const [touched, setTouched] = useState(false);
  const action = useAction();

  const org = orgs.find((o) => o.id === orgId) ?? null;
  const reasonLen = reason.trim().length;
  const reasonError = reasonLen < 10 ? "Give a reason of at least 10 characters." : reason.length > 1000 ? "At most 1,000 characters." : null;
  const orgError = orgId ? null : "Choose an organization.";
  const areasError = areas.length === 0 ? "Pick at least one area so the approver knows what they are approving." : null;
  const rawHours = hours.trim();
  const hoursN = /^\d+$/.test(rawHours) ? Number(rawHours) : NaN;
  const hoursError = !Number.isInteger(hoursN) || hoursN < 1 || hoursN > 168 ? "A whole number of hours, 1 to 168." : null;
  const closes = Number.isInteger(hoursN) && !hoursError ? new Date(Date.now() + hoursN * 3_600_000) : null;

  function toggleArea(label: string) {
    setAreas((a) => (a.includes(label) ? a.filter((x) => x !== label) : a.length < MAX_AREAS ? [...a, label] : a));
  }
  function addCustom() {
    const label = custom.trim();
    if (!label) return;
    if (label.length > 64) { setCustomError("At most 64 characters."); return; }
    if (areas.some((a) => a.toLowerCase() === label.toLowerCase())) { setCustomError("That area is already listed."); return; }
    if (areas.length >= MAX_AREAS) { setCustomError(`At most ${MAX_AREAS} areas.`); return; }
    setAreas((a) => [...a, label]);
    setCustom("");
    setCustomError(null);
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setTouched(true);
    if (orgError || reasonError || areasError || hoursError || !org) return;
    // A holder object, not a `let`: TypeScript would narrow a `let` assigned only inside the callback to `null`.
    const result: { session: SupportSession | null } = { session: null };
    const ok = await action.run(async () => {
      result.session = await postJson<SupportSession>("/platform/support-access", {
        organizationId: org.id, reason: reason.trim(), scope: { areas }, expiresInHours: hoursN,
      });
    }, "");
    if (ok && result.session) {
      onCreated(result.session, org.name);
      setReason(""); setAreas([]); setCustom(""); setHours("8"); setTouched(false);
    }
  }

  return (
    <Card labelledBy="h-request">
      <CardHead
        id="h-request"
        title="Request support access"
        sub="Asks a tenant for time-boxed access. The request starts as awaiting approval and grants nothing until an OWNER or ADMIN of that organization approves it."
        right={<Src>POST /platform/support-access</Src>}
      />
      <form onSubmit={submit} aria-label="Request support access" noValidate className="mt-4 grid gap-4">
        {!orgsReady ? (
          <Callout tone="warn" title="Organizations could not be loaded">
            The organization list is needed to choose where access is requested.{" "}
            <button type="button" onClick={onRetryOrgs} className="underline underline-offset-2 hover:text-zs-text">Retry</button>
          </Callout>
        ) : null}
        <div className="grid gap-4 min-[1100px]:grid-cols-2 min-[1100px]:gap-x-8">
          <div className="grid content-start gap-4">
            <Field label="Organization" error={touched ? orgError : null} hint={orgs.length >= LIST_CAP ? `Only the ${LIST_CAP} most recent organizations are listed.` : undefined}>
              <OrgSelect orgs={orgs} value={orgId} onChange={setOrgId} />
            </Field>
            <Field
              label="Reason"
              error={touched ? reasonError : null}
              hint={`${reasonLen} / 1,000 · 10 characters at least. Stored in the audit log: never put secrets, tokens or customer data in it.`}
            >
              <TextArea value={reason} onChange={(e) => setReason(e.target.value)} rows={3} maxLength={1000} />
            </Field>
          </div>
          <div className="grid content-start gap-4">
            <fieldset className="grid gap-2">
              <legend className="mb-1 text-xs font-medium text-zs-muted">Areas in scope <span className="font-normal text-zs-dim">— metadata only; free-text labels the API records but does not enforce</span></legend>
              <div className="flex flex-wrap gap-2">
                {AREA_SUGGESTIONS.map((label) => (
                  <button
                    key={label}
                    type="button"
                    aria-pressed={areas.includes(label)}
                    onClick={() => toggleArea(label)}
                    className={chipClass(areas.includes(label))}
                  >
                    {label}
                  </button>
                ))}
              </div>
              {areas.filter((a) => !(AREA_SUGGESTIONS as readonly string[]).includes(a)).length > 0 ? (
                <ul aria-label="Custom areas" className="flex flex-wrap gap-2">
                  {areas.filter((a) => !(AREA_SUGGESTIONS as readonly string[]).includes(a)).map((a) => (
                    <li key={a} className="inline-flex items-center gap-2 rounded-lg border border-zs-ctl bg-zs-inset py-1 pl-3 pr-1 text-[13px] text-zs-text [@media(pointer:coarse)]:py-0">
                      {a}
                      <button type="button" aria-label={`Remove ${a}`} onClick={() => toggleArea(a)} className="grid size-6 place-items-center rounded-md text-zs-dim hover:bg-zs-hover hover:text-zs-text [@media(pointer:coarse)]:size-11">×</button>
                    </li>
                  ))}
                </ul>
              ) : null}
              <div className="flex flex-wrap items-start gap-2">
                <div className="min-w-[200px] flex-[1_1_200px] max-w-full">
                  <TextInput
                    aria-label="Add another area"
                    placeholder="Another area…"
                    value={custom}
                    maxLength={64}
                    onChange={(e) => { setCustom(e.target.value); setCustomError(null); }}
                    onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); addCustom(); } }}
                  />
                  {customError ? <p role="alert" className="mt-1 text-xs text-zs-err-t">{customError}</p> : null}
                </div>
                <Button onClick={addCustom} disabled={custom.trim() === ""}>Add area</Button>
              </div>
              {touched && areasError ? <p role="alert" className="text-xs text-zs-err-t">{areasError}</p> : (
                <p className="text-xs text-zs-dim">The API accepts an empty list; this form asks for at least one so the approver can see what the request covers.</p>
              )}
            </fieldset>

            <fieldset className="grid gap-2">
              <legend className="mb-1 text-xs font-medium text-zs-muted">Duration <span className="font-normal text-zs-dim">— hours, 1 to 168</span></legend>
              <div className="flex flex-wrap items-center gap-2">
                {DURATION_PRESETS.map((h) => (
                  <button
                    key={h}
                    type="button"
                    aria-pressed={rawHours === String(h)}
                    onClick={() => setHours(String(h))}
                    className={chipClass(rawHours === String(h), "tabular-nums")}
                  >
                    {h < 24 ? `${h} h` : `${h / 24} d`}
                  </button>
                ))}
                <div className="w-[110px]">
                  <TextInput aria-label="Custom duration in hours" inputMode="numeric" value={hours} onChange={(e) => setHours(e.target.value)} className="font-mono" autoComplete="off" />
                </div>
              </div>
              {touched && hoursError ? <p role="alert" className="text-xs text-zs-err-t">{hoursError}</p> : null}
            </fieldset>
          </div>
        </div>

        <div className="grid max-w-3xl gap-4">
          {hoursN >= LONG_WINDOW_HOURS && !hoursError ? (
            <Callout tone="warn">A window this long leaves access open for the whole period once approved. Prefer a short window and request again if more time is needed.</Callout>
          ) : null}
          <p className="text-xs leading-relaxed text-zs-muted" aria-live="polite">
            {closes
              ? `The window closes ${formatDateTimeUtc(closes)} UTC — ${hoursN} h after you send, whether or not it has been approved by then.`
              : "Choose a duration to see when the window closes."}
          </p>
          <AuditNote action="SUPPORT_ACCESS_STARTED">the reason, areas and expiry go into the audit row</AuditNote>
          <Callout tone="info">
            Nothing notifies the tenant: an OWNER or ADMIN of the organization approves from their side, in Settings · Support Access. Nothing stops a
            platform administrator who is also an OWNER or ADMIN of that organization from approving their own request; the session then shows a “Same account” flag.
          </Callout>
          {action.error ? <Callout tone="err">{action.error}</Callout> : null}
          <div><Button type="submit" variant="primary" busy={action.busy} disabled={!orgsReady}>Send request</Button></div>
        </div>
      </form>
    </Card>
  );
}
