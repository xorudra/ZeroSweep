import Link from "next/link";
import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode, SelectHTMLAttributes, TextareaHTMLAttributes } from "react";
import { cn } from "@/lib/utils";
import { formatDateTime, formatRelative } from "./format";

/**
 * Admin plane building blocks (dark "Dashdark" skin, tokens in
 * app/admin/admin.css). Status is never colour alone: every Dot/Pill sits
 * next to, or contains, a text label.
 */

export type Tone = "ok" | "warn" | "err" | "info" | "accent" | "neutral";

const PILL: Record<Tone, string> = {
  ok: "bg-zs-ok/15 text-zs-ok",
  warn: "bg-zs-warn/15 text-zs-warn",
  err: "bg-zs-err/15 text-zs-err-t",
  info: "bg-zs-info/15 text-zs-info",
  accent: "bg-zs-accent/15 text-zs-accent-t",
  neutral: "bg-zs-line text-zs-chip",
};
const DOT: Record<Tone, string> = {
  ok: "bg-zs-ok", warn: "bg-zs-warn", err: "bg-zs-err", info: "bg-zs-info", accent: "bg-zs-accent", neutral: "bg-zs-dim",
};
const TEXT: Record<Tone, string> = {
  ok: "text-zs-ok", warn: "text-zs-warn", err: "text-zs-err-t", info: "text-zs-info", accent: "text-zs-accent-t", neutral: "text-zs-muted",
};
export const toneText = (tone: Tone): string => TEXT[tone];

export function Pill({ tone = "neutral", children, className }: { tone?: Tone; children: ReactNode; className?: string }) {
  return (
    <span className={cn("inline-flex min-h-[22px] items-center gap-1 whitespace-nowrap rounded-full px-2.5 text-[11px] font-semibold", PILL[tone], className)}>
      {children}
    </span>
  );
}

export function Dot({ tone = "neutral", className }: { tone?: Tone; className?: string }) {
  return <span aria-hidden="true" className={cn("inline-block h-2 w-2 flex-none rounded-full", DOT[tone], className)} />;
}

export function Card({
  children, className, highlight = false, padded = true, labelledBy,
}: { children: ReactNode; className?: string; highlight?: boolean; padded?: boolean; labelledBy?: string }) {
  return (
    <section
      aria-labelledby={labelledBy}
      className={cn("relative min-w-0 rounded-xl border border-zs-line bg-zs-panel", padded && "p-5", highlight && "zs-hl", className)}
    >
      {children}
    </section>
  );
}

export function CardHead({ title, sub, right, id, className }: { title: ReactNode; sub?: ReactNode; right?: ReactNode; id?: string; className?: string }) {
  return (
    <div className={cn("flex flex-wrap items-start justify-between gap-x-4 gap-y-2", className)}>
      <div className="min-w-0">
        <h2 id={id} tabIndex={id ? -1 : undefined} className="text-[15px] font-semibold leading-snug text-zs-text">{title}</h2>
        {sub ? <p className="mt-1 text-xs leading-relaxed text-zs-dim">{sub}</p> : null}
      </div>
      {right ? <div className="flex flex-wrap items-center gap-2">{right}</div> : null}
    </div>
  );
}

/** The endpoint a card reads from — every number on these screens is traceable. */
export function Src({ children }: { children: ReactNode }) {
  return (
    <span className="inline-flex max-w-full min-h-[22px] items-center break-all rounded-md border border-zs-line bg-zs-inset px-2 py-0.5 font-mono text-[11px] leading-snug text-zs-muted">
      {children}
    </span>
  );
}

export function PageTitle({ title, lead, actions }: { title: string; lead?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <h1 className="text-[28px] font-semibold leading-tight tracking-[-0.01em] text-zs-text">{title}</h1>
        {lead ? <p className="mt-1.5 max-w-3xl text-[13px] leading-relaxed text-zs-muted">{lead}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function Kpi({ label, value, swatch, foot }: { label: string; value: ReactNode; swatch?: string; foot?: ReactNode }) {
  return (
    <Card>
      <p className="flex items-center gap-2 text-[13px] font-medium text-zs-muted">
        {swatch ? <span aria-hidden="true" className="inline-block h-2.5 w-2.5 flex-none rounded-[4px]" style={{ background: swatch }} /> : null}
        {label}
      </p>
      <p className="mt-3.5 text-[30px] font-semibold leading-none tabular-nums text-zs-text">{value}</p>
      {foot ? <div className="mt-3.5 flex flex-wrap items-center gap-2 text-xs text-zs-dim">{foot}</div> : null}
    </Card>
  );
}

const CALLOUT: Record<Exclude<Tone, "neutral" | "accent">, { box: string; title: string }> = {
  info: { box: "border-zs-info/40 bg-zs-info/10", title: "text-zs-info" },
  ok: { box: "border-zs-ok/40 bg-zs-ok/10", title: "text-zs-ok" },
  warn: { box: "border-zs-warn/40 bg-zs-warn/10", title: "text-zs-warn" },
  err: { box: "border-zs-err/45 bg-zs-err/10", title: "text-zs-err-t" },
};

export function Callout({ tone = "info", title, children, className }: { tone?: keyof typeof CALLOUT; title?: string; children?: ReactNode; className?: string }) {
  const t = CALLOUT[tone];
  return (
    <div role={tone === "err" ? "alert" : "status"} className={cn("rounded-lg border px-3.5 py-3 text-[13px] leading-relaxed text-zs-text", t.box, className)}>
      {title ? <p className={cn("font-semibold", t.title)}>{title}</p> : null}
      {children ? <div className={title ? "mt-1 text-zs-muted" : "text-zs-muted"}>{children}</div> : null}
    </div>
  );
}

// ---- controls --------------------------------------------------------------

type ButtonVariant = "primary" | "secondary" | "ghost" | "danger";
const BUTTON: Record<ButtonVariant, string> = {
  primary: "border-transparent bg-zs-accent text-zs-on-accent hover:bg-zs-accent-h",
  secondary: "border-zs-ctl bg-zs-inset text-zs-text hover:bg-zs-hover",
  ghost: "border-transparent bg-transparent text-zs-muted hover:bg-zs-hover hover:text-zs-text",
  danger: "border-zs-err/50 bg-zs-err/10 text-zs-err-t hover:bg-zs-err/20",
};

export function Spinner({ className }: { className?: string }) {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" className={cn("h-4 w-4 animate-spin motion-reduce:animate-none", className)} fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round">
      <circle cx="12" cy="12" r="9" opacity="0.25" />
      <path d="M21 12a9 9 0 0 0-9-9" />
    </svg>
  );
}

export function Button({
  variant = "secondary", busy = false, className, children, disabled, type = "button", ...rest
}: { variant?: ButtonVariant; busy?: boolean } & ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button
      type={type}
      disabled={disabled || busy}
      aria-busy={busy || undefined}
      className={cn(
        "inline-flex min-h-[40px] items-center justify-center gap-2 whitespace-nowrap rounded-lg border px-4 text-[13px] font-semibold transition-colors",
        "disabled:cursor-not-allowed disabled:opacity-50 [@media(pointer:coarse)]:min-h-[44px]",
        BUTTON[variant], className,
      )}
      {...rest}
    >
      {busy ? <Spinner /> : null}
      {children}
    </button>
  );
}

const CONTROL =
  "min-h-[40px] w-full rounded-lg border border-zs-ctl bg-zs-inset px-3 text-[13px] text-zs-text placeholder:text-zs-dim disabled:opacity-50 [@media(pointer:coarse)]:min-h-[44px]";

export function TextInput({ className, ...rest }: InputHTMLAttributes<HTMLInputElement>) {
  return <input className={cn(CONTROL, className)} {...rest} />;
}
export function Select({ className, children, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) {
  return <select className={cn(CONTROL, "pr-8", className)} {...rest}>{children}</select>;
}
export function TextArea({ className, ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea className={cn(CONTROL, "min-h-[84px] py-2.5 leading-relaxed", className)} {...rest} />;
}

/** A label that wraps its control (implicit association), with optional hint and error. */
export function Field({ label, hint, error, children, className }: { label: string; hint?: ReactNode; error?: string | null; children: ReactNode; className?: string }) {
  return (
    <div className={cn("grid content-start gap-1.5", className)}>
      <label className="grid content-start gap-1.5">
        <span className="text-xs font-semibold text-zs-muted">{label}</span>
        {children}
      </label>
      {hint && !error ? <p className="text-[11px] leading-relaxed text-zs-dim">{hint}</p> : null}
      {error ? <p role="alert" className="text-[11px] leading-relaxed text-zs-err-t">{error}</p> : null}
    </div>
  );
}

// ---- tables ----------------------------------------------------------------

export function TableWrap({ children, label, minWidth = 640 }: { children: ReactNode; label: string; minWidth?: number }) {
  return (
    <div className="relative max-w-full overflow-x-auto">
      <table aria-label={label} className="w-full border-collapse text-left text-[13px]" style={{ minWidth }}>
        {children}
      </table>
    </div>
  );
}
export function Th({ children, className }: { children?: ReactNode; className?: string }) {
  return (
    <th scope="col" className={cn("whitespace-nowrap border-b border-zs-line px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.08em] text-zs-dim", className)}>
      {children}
    </th>
  );
}
export function Td({ children, className, colSpan }: { children?: ReactNode; className?: string; colSpan?: number }) {
  return <td colSpan={colSpan} className={cn("border-b border-zs-line2 px-4 py-3 align-middle text-zs-muted", className)}>{children}</td>;
}

export function Mono({ children, className, title }: { children: ReactNode; className?: string; title?: string }) {
  return <span title={title} className={cn("font-mono text-[12px]", className)}>{children}</span>;
}

/** A timestamp as "5 min ago" with the exact local date-time on hover and for assistive tech. */
export function When({ value }: { value: string | null | undefined }) {
  if (!value) return <>—</>;
  return <time dateTime={value} title={formatDateTime(value)}>{formatRelative(value)}</time>;
}

export function TextLink({ href, children, className }: { href: string; children: ReactNode; className?: string }) {
  return (
    <Link
      href={href}
      className={cn("inline-flex min-h-[36px] items-center gap-1 text-[13px] font-semibold text-zs-accent-t underline-offset-4 hover:underline", className)}
    >
      {children}
    </Link>
  );
}

/**
 * Tabs in the WAI-ARIA pattern: one tab in the page's tab order at a time,
 * arrow keys / Home / End move between tabs. The caller renders the panel
 * with role="tabpanel", id `${idPrefix}-panel-${id}` and aria-labelledby
 * `${idPrefix}-tab-${id}`.
 */
export function Tabs<T extends string>({
  label, tabs, value, onChange, idPrefix,
}: { label: string; tabs: Array<{ id: T; label: ReactNode }>; value: T; onChange: (id: T) => void; idPrefix: string }) {
  return (
    <div role="tablist" aria-label={label} className="flex flex-wrap gap-x-1 border-b border-zs-line">
      {tabs.map((t, i) => {
        const selected = t.id === value;
        return (
          <button
            key={t.id}
            type="button"
            role="tab"
            id={`${idPrefix}-tab-${t.id}`}
            aria-selected={selected}
            aria-controls={selected ? `${idPrefix}-panel-${t.id}` : undefined}
            tabIndex={selected ? 0 : -1}
            onClick={() => onChange(t.id)}
            onKeyDown={(e) => {
              let next = -1;
              if (e.key === "ArrowRight") next = (i + 1) % tabs.length;
              else if (e.key === "ArrowLeft") next = (i - 1 + tabs.length) % tabs.length;
              else if (e.key === "Home") next = 0;
              else if (e.key === "End") next = tabs.length - 1;
              if (next === -1) return;
              e.preventDefault();
              onChange(tabs[next].id);
              setTimeout(() => document.getElementById(`${idPrefix}-tab-${tabs[next].id}`)?.focus(), 0);
            }}
            className={cn(
              "-mb-px inline-flex min-h-[44px] items-center gap-2 border-b-2 px-4 text-[13px] font-semibold transition-colors",
              selected ? "border-zs-accent text-zs-text" : "border-transparent text-zs-dim hover:text-zs-text",
            )}
          >
            {t.label}
          </button>
        );
      })}
    </div>
  );
}
