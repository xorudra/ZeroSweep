"use client";

import type { ReactNode } from "react";
import { orgLabel } from "./commercial-data";
import { Mono, Select, Src } from "./primitives";
import type { OrgRow } from "./types";

/** An organization as a table cell: its name with a short id, or the short id alone when the name is not loaded. */
export function OrgCell({ name, id }: { name: string | null; id: string }) {
  const l = orgLabel(name, id);
  return (
    <>
      <span className="block font-semibold text-zs-text">{l.primary}</span>
      {l.secondary ? <Mono className="text-zs-dim" title={id}>{l.secondary}…</Mono> : <Mono className="text-zs-dim" title={id}>id only</Mono>}
    </>
  );
}

/**
 * Organization picker for the forms. The list is the 200 most recent
 * organizations (GET /platform/organizations); the form's hint says so when
 * the list is full, rather than implying it is complete.
 */
export function OrgSelect({
  orgs, value, onChange, id,
}: { orgs: OrgRow[]; value: string; onChange: (id: string) => void; id?: string }) {
  return (
    <Select id={id} value={value} onChange={(e) => onChange(e.target.value)}>
      <option value="">Choose an organization…</option>
      {orgs.map((o) => <option key={o.id} value={o.id}>{o.name} ({o.slug})</option>)}
    </Select>
  );
}

/** "Audited as ACTION" — the audit code the API writes for an action, or an honest statement that it writes none. */
export function AuditNote({ action, children }: { action: string | null; children?: ReactNode }) {
  return (
    <p className="text-xs leading-relaxed text-zs-dim">
      {action ? <>Audited as <Src>{action}</Src>{children ? <> · {children}</> : null}</> : children}
    </p>
  );
}

/** A small stacked definition row used by the detail cards. */
export function Def({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-zs-dim">{label}</dt>
      <dd className="text-right text-zs-text">{children}</dd>
    </>
  );
}

/** A filter chip group (single choice), identical in look to the Organizations filter. */
export function Chips<T extends string>({
  label, options, value, onChange,
}: { label: string; options: Array<{ key: T; label: string; count?: number }>; value: T; onChange: (key: T) => void }) {
  return (
    <div role="group" aria-label={label} className="flex flex-wrap gap-2">
      {options.map((o) => (
        <button
          key={o.key}
          type="button"
          aria-pressed={value === o.key}
          onClick={() => onChange(o.key)}
          className={
            "inline-flex min-h-[36px] items-center gap-2 rounded-full border px-3.5 text-[13px] transition-colors " +
            (value === o.key ? "border-zs-accent bg-zs-accent/15 font-semibold text-zs-text" : "border-zs-line bg-zs-inset text-zs-muted hover:bg-zs-hover hover:text-zs-text")
          }
        >
          {o.label}
          {o.count !== undefined ? <span className="tabular-nums text-zs-dim">{o.count}</span> : null}
        </button>
      ))}
    </div>
  );
}
