"use client";

import Link from "next/link";
import {
  createContext, useContext, useEffect, useId, useRef,
  type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes,
} from "react";
import { cn } from "@/lib/utils";
import { formatDateTime, formatRelative } from "./format";
import { EdgeFade, useScrollEdges } from "./scroll-x";

/**
 * Admin plane building blocks (graphite skin with one teal accent, tokens in
 * app/admin/admin.css). Status is never colour alone: every Dot/Pill sits
 * next to, or contains, a text label.
 */

export type Tone = "ok" | "warn" | "err" | "info" | "accent" | "neutral";

const PILL: Record<Tone, string> = {
  ok: "text-zs-muted",
  warn: "text-zs-warn",
  err: "text-zs-err-t",
  info: "text-zs-muted",
  accent: "text-zs-accent-t",
  neutral: "text-zs-muted",
};
const DOT: Record<Tone, string> = {
  ok: "bg-zs-ok", warn: "bg-zs-warn", err: "bg-zs-err", info: "bg-zs-info", accent: "bg-zs-accent", neutral: "bg-zs-dim",
};
const TEXT: Record<Tone, string> = {
  ok: "text-zs-ok", warn: "text-zs-warn", err: "text-zs-err-t", info: "text-zs-info", accent: "text-zs-accent-t", neutral: "text-zs-muted",
};
export const toneText = (tone: Tone): string => TEXT[tone];

/** A status tag: a raised surface, a dot in the status colour and the label. The accent tone is a plain label (no dot). */
export function Pill({ tone = "neutral", dot, children, className }: { tone?: Tone; dot?: boolean; children: ReactNode; className?: string }) {
  const showDot = dot ?? tone !== "accent";
  return (
    <span className={cn("inline-flex min-h-6 items-center gap-1.5 whitespace-nowrap rounded-md bg-zs-inset px-2 text-xs font-medium", PILL[tone], className)}>
      {showDot ? <Dot tone={tone} className="size-1.5" /> : null}
      {children}
    </span>
  );
}

/** A toggle chip: the selected one steps up a surface and takes a visible hairline; the rest stay flat. */
export const chipClass = (selected: boolean, extra = ""): string =>
  cn(
    "inline-flex min-h-9 items-center gap-2 rounded-lg border px-3 text-[13px] transition-colors duration-150 ease-out motion-reduce:transition-none [@media(pointer:coarse)]:min-h-11",
    selected ? "border-zs-ctl bg-zs-hover font-medium text-zs-text" : "border-zs-line bg-zs-inset text-zs-muted hover:bg-zs-hover hover:text-zs-text",
    extra,
  );

export function Dot({ tone = "neutral", className }: { tone?: Tone; className?: string }) {
  return <span aria-hidden="true" className={cn("inline-block size-2 flex-none rounded-full", DOT[tone], className)} />;
}

export function Card({
  children, className, highlight = false, padded = true, labelledBy,
}: { children: ReactNode; className?: string; highlight?: boolean; padded?: boolean; labelledBy?: string }) {
  return (
    <section
      aria-labelledby={labelledBy}
      className={cn("relative min-w-0 rounded-xl border bg-zs-panel", highlight ? "border-zs-ctl" : "border-zs-line", padded && "p-5", className)}
    >
      {children}
    </section>
  );
}

export function CardHead({ title, sub, right, id, className }: { title: ReactNode; sub?: ReactNode; right?: ReactNode; id?: string; className?: string }) {
  return (
    <div className={cn("flex flex-wrap items-start justify-between gap-x-4 gap-y-2", className)}>
      <div className="min-w-0">
        <h2 id={id} tabIndex={id ? -1 : undefined} className="text-[15px] font-medium leading-snug text-zs-text text-balance">{title}</h2>
        {sub ? <p className="mt-1 text-xs leading-relaxed text-zs-dim">{sub}</p> : null}
      </div>
      {right ? <div className="flex flex-wrap items-center gap-2">{right}</div> : null}
    </div>
  );
}

/** The endpoint a card reads from — every number on these screens is traceable. Quiet mono text, not a chip. */
export function Src({ children }: { children: ReactNode }) {
  return <span className="inline-flex max-w-full items-center break-all font-mono text-xs leading-snug text-zs-dim">{children}</span>;
}

export function PageTitle({ title, lead, actions }: { title: string; lead?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <h1 className="text-[28px] font-medium leading-tight tracking-[-0.01em] text-zs-text text-balance">{title}</h1>
        {lead ? <p className="mt-2 max-w-[640px] text-[13px] leading-relaxed text-zs-muted">{lead}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

/**
 * The row of stat cards. Columns follow the card count so a row never ends in an orphan: four cards are 4 across
 * on a laptop and 2 x 2 below that, phones included; three are 3 across or stacked; five are 5 across or 2 across with the
 * last card spanning, so no row ends in a gap.
 * (The breakpoints are viewport widths because the page's sidebar takes a fixed share of them.)
 */
const KPI_COLS = {
  3: "grid-cols-1 min-[960px]:grid-cols-3",
  4: "grid-cols-2 min-[1190px]:grid-cols-4",
  5: "grid-cols-2 [&>:last-child:nth-child(odd)]:col-span-2 min-[1240px]:grid-cols-5 min-[1240px]:[&>:last-child:nth-child(odd)]:col-span-1",
} as const;
export function KpiGrid({ count, children }: { count: keyof typeof KPI_COLS; children: ReactNode }) {
  return <div className={cn("grid gap-3 min-[480px]:gap-4", KPI_COLS[count])}>{children}</div>;
}

export function Kpi({ label, value, foot }: { label: string; value: ReactNode; foot?: ReactNode }) {
  return (
    <Card className="p-4 min-[480px]:p-5">
      <p className="text-[13px] text-zs-muted">{label}</p>
      <p className="mt-4 text-[28px] font-medium leading-none tabular-nums text-zs-text">{value}</p>
      {foot ? <div className="mt-4 flex flex-wrap items-center gap-2 text-xs tabular-nums text-zs-dim">{foot}</div> : null}
    </Card>
  );
}

const CALLOUT: Record<Exclude<Tone, "neutral" | "accent">, { box: string; title: string }> = {
  info: { box: "border-zs-line", title: "text-zs-text" },
  ok: { box: "border-zs-line", title: "text-zs-text" },
  warn: { box: "border-zs-warn/30", title: "text-zs-warn" },
  err: { box: "border-zs-err/35", title: "text-zs-err-t" },
};

export function Callout({ tone = "info", title, children, className }: { tone?: keyof typeof CALLOUT; title?: string; children?: ReactNode; className?: string }) {
  const t = CALLOUT[tone];
  return (
    <div role={tone === "err" ? "alert" : "status"} className={cn("rounded-lg border bg-zs-inset px-4 py-3 text-[13px] leading-relaxed text-zs-text", t.box, className)}>
      {title ? <p className={cn("flex items-center gap-2 font-medium", t.title)}><Dot tone={tone} />{title}</p> : null}
      {children ? <div className={title ? "mt-1 text-zs-muted" : "text-zs-muted"}>{children}</div> : null}
    </div>
  );
}

// ---- controls --------------------------------------------------------------

type ButtonVariant = "primary" | "secondary" | "ghost" | "danger";
const BUTTON: Record<ButtonVariant, string> = {
  primary: "border-transparent bg-zs-text text-zs-on-accent hover:bg-zs-text/90",
  secondary: "border-zs-ctl bg-zs-inset text-zs-text hover:bg-zs-hover",
  ghost: "border-transparent bg-transparent text-zs-muted hover:bg-zs-hover hover:text-zs-text",
  danger: "border-zs-err/50 bg-zs-err/10 text-zs-err-t hover:bg-zs-err/20",
};

export function Spinner({ className }: { className?: string }) {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" className={cn("size-4 animate-spin motion-reduce:animate-pulse", className)} fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round">
      <circle cx="12" cy="12" r="9" opacity="0.25" />
      <path d="M21 12a9 9 0 0 0-9-9" />
    </svg>
  );
}

/**
 * While `busy`, the spinner sits over the label and the label stays where it is, hidden but still there. A spinner
 * beside the label made the button 24 px wider for as long as the action ran; this way it keeps its size, and the
 * label keeps the button's accessible name.
 */
export function Button({
  variant = "secondary", busy = false, className, children, disabled, type = "button", ...rest
}: { variant?: ButtonVariant; busy?: boolean } & ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button
      type={type}
      disabled={disabled || busy}
      aria-busy={busy || undefined}
      className={cn(
        "relative inline-flex min-h-10 items-center justify-center whitespace-nowrap rounded-lg border px-4 text-[13px] font-medium transition-[color,background-color,border-color,transform] duration-150 ease-out active:scale-[0.97] motion-reduce:transition-none",
        "disabled:cursor-not-allowed disabled:opacity-50 [@media(pointer:coarse)]:min-h-11",
        BUTTON[variant], className,
      )}
      {...rest}
    >
      {busy ? <Spinner className="absolute inset-0 m-auto" /> : null}
      <span className={cn("inline-flex items-center gap-2", busy && "opacity-0")}>{children}</span>
    </button>
  );
}

const CONTROL =
  "min-h-10 w-full rounded-lg border border-zs-ctl bg-zs-inset px-3 text-[13px] text-zs-text transition-colors duration-150 ease-out placeholder:text-zs-dim focus:border-zs-accent-t disabled:opacity-50 motion-reduce:transition-none [@media(pointer:coarse)]:min-h-11";

/** What a Field tells the control inside it: which note (the hint, or the error) describes it, and whether it is rejected. */
const FieldNote = createContext<{ id: string; has: boolean; invalid: boolean } | null>(null);

/** Ties a control to its Field's note. Props the caller sets on the control itself come later and win. */
function useFieldNote() {
  const note = useContext(FieldNote);
  return note ? { "aria-describedby": note.has ? note.id : undefined, "aria-invalid": note.invalid ? true : undefined } : {};
}

export function TextInput({ className, ...rest }: InputHTMLAttributes<HTMLInputElement>) {
  const note = useFieldNote();
  return <input className={cn(CONTROL, className)} {...note} {...rest} />;
}
export function Select({ className, children, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) {
  const note = useFieldNote();
  return <select className={cn(CONTROL, "pr-8", className)} {...note} {...rest}>{children}</select>;
}
export function TextArea({ className, ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  const note = useFieldNote();
  return <textarea className={cn(CONTROL, "min-h-[84px] py-2.5 leading-relaxed", className)} {...note} {...rest} />;
}

/**
 * A label that wraps its control (implicit association), with optional hint and error. The hint, or the error when
 * there is one, is the control's description, and an error also marks it invalid, so a screen reader reads either
 * when the field gets focus and not only when the error first appears.
 */
export function Field({ label, hint, error, children, className }: { label: string; hint?: ReactNode; error?: string | null; children: ReactNode; className?: string }) {
  const noteId = useId();
  const note = error ? (
    <p id={noteId} role="alert" className="text-xs leading-relaxed text-zs-err-t">{error}</p>
  ) : hint ? (
    <p id={noteId} className="text-xs leading-relaxed text-zs-dim">{hint}</p>
  ) : null;
  return (
    <FieldNote.Provider value={{ id: noteId, has: note !== null, invalid: Boolean(error) }}>
      <div className={cn("grid content-start gap-2", className)}>
        <label className="grid content-start gap-2">
          <span className="text-xs font-medium text-zs-muted">{label}</span>
          {children}
        </label>
        {note}
      </div>
    </FieldNote.Provider>
  );
}

// ---- tables ----------------------------------------------------------------

export function TableWrap({ children, label, minWidth = 640 }: { children: ReactNode; label: string; minWidth?: number }) {
  const ref = useRef<HTMLDivElement>(null);
  // Where the table is wider than its card it scrolls sideways: a fade at the cut edge says so (the stacked layout
  // below 660 px does not scroll, so no fade shows there).
  const { end } = useScrollEdges(ref);
  // Stacked layout (admin.css, narrow frames): each cell shows its column's
  // header as a label. The headers live in the thead, so stamp them onto the
  // cells by column after render; full-width (colSpan) cells keep no label.
  // A cell that spans columns uses up that many headers, so the column is
  // counted by span, not by cell: after a note that spans four columns, the
  // next cell belongs to the fifth header, not the second.
  useEffect(() => {
    const table = ref.current?.querySelector("table");
    if (!table) return;
    const heads = [...table.querySelectorAll("thead th")].map((th) => th.textContent?.trim() ?? "");
    table.querySelectorAll("tbody tr").forEach((tr) => {
      let col = 0;
      [...tr.children].forEach((cell) => {
        const at = col;
        col += (cell as HTMLTableCellElement).colSpan || 1;
        if (cell.tagName !== "TD") return;
        const td = cell as HTMLTableCellElement;
        if (td.colSpan > 1 || !heads[at]) td.removeAttribute("data-label");
        else td.dataset.label = heads[at];
        // A cell with nothing in it (an Actions cell with no action available)
        // would stack as a bare label; hide it in the stacked layout.
        const blank = (td.textContent ?? "").trim() === "" && !td.querySelector("button, a, input, select, textarea");
        td.classList.toggle("zs-cell-empty", blank);
      });
    });
  });
  return (
    <div className="relative">
      <div ref={ref} className="zs-tablewrap relative max-w-full overflow-x-auto [container-type:inline-size]">
        <table aria-label={label} className="w-full border-collapse text-left text-[13px]" style={{ minWidth }}>
          {children}
        </table>
      </div>
      <EdgeFade show={end} />
    </div>
  );
}
/**
 * Full-width content inside a table row (a form, a note). On a screen narrower than the table it stays pinned to the
 * visible part of the scrolling wrapper instead of running off the edge; where the table fits it is just the cell.
 */
export function RowBox({ children }: { children: ReactNode }) {
  return <div className="sticky left-4 w-[calc(100cqw-2rem)]">{children}</div>;
}
export function Th({ children, className }: { children?: ReactNode; className?: string }) {
  return (
    <th scope="col" className={cn("whitespace-nowrap border-b border-zs-line px-4 py-3 text-xs font-medium text-zs-dim", className)}>
      {children}
    </th>
  );
}
export function Td({ children, className, colSpan }: { children?: ReactNode; className?: string; colSpan?: number }) {
  return <td colSpan={colSpan} className={cn("border-b border-zs-line2 px-4 py-3 align-middle tabular-nums text-zs-muted", className)}>{children}</td>;
}

export function Mono({ children, className, title }: { children: ReactNode; className?: string; title?: string }) {
  return <span title={title} className={cn("font-mono text-[12px]", className)}>{children}</span>;
}

/** A timestamp as "5 min ago" with the exact local date-time on hover and for assistive tech. */
export function When({ value }: { value: string | null | undefined }) {
  if (!value) return <>—</>;
  return <time dateTime={value} title={formatDateTime(value)} className="tabular-nums">{formatRelative(value)}</time>;
}

export function TextLink({ href, children, className }: { href: string; children: ReactNode; className?: string }) {
  return (
    <Link
      href={href}
      className={cn("inline-flex min-h-9 items-center gap-1 text-[13px] font-medium text-zs-accent-t underline-offset-4 hover:underline [@media(pointer:coarse)]:min-h-11", className)}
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
/** A tab's text plus an optional count, in one format everywhere: the count is plain muted figures, not a badge. */
export function TabLabel({ children, count }: { children: ReactNode; count?: number | string | null }) {
  return <>{children}{count !== undefined && count !== null ? <span className="tabular-nums text-zs-dim">{count}</span> : null}</>;
}

/**
 * A row of tabs. When they do not fit the width the row scrolls sideways and says so with the same soft fade the
 * section menu and the tables use, and the selected tab is kept in view clear of the fades. `surface` names what the
 * row sits on: `panel` inside a card, `page` on the admin background.
 */
export function Tabs<T extends string>({
  label, tabs, value, onChange, idPrefix, surface = "panel",
}: {
  label: string; tabs: Array<{ id: T; label: ReactNode }>; value: T; onChange: (id: T) => void; idPrefix: string;
  surface?: "panel" | "page";
}) {
  const row = useRef<HTMLDivElement | null>(null);
  const { start, end } = useScrollEdges(row);
  // The browser scrolls a focused tab into view only when almost none of it shows, which would leave the one just
  // chosen half under a fade. So whenever the selection changes, bring it clear of both (the row's scroll padding is
  // their width). A row that fits has nothing to scroll.
  useEffect(() => {
    const el = row.current;
    const tab = el?.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]');
    if (!el || !tab || el.scrollWidth <= el.clientWidth) return;
    const css = getComputedStyle(el);
    const box = el.getBoundingClientRect();
    const at = tab.getBoundingClientRect();
    const before = at.left - (box.left + (parseFloat(css.scrollPaddingLeft) || 0));
    const after = at.right - (box.right - (parseFloat(css.scrollPaddingRight) || 0));
    if (before < 0) el.scrollLeft += before;
    else if (after > 0) el.scrollLeft += after;
  }, [value]);
  return (
    <div className="relative border-b border-zs-line">
      <div ref={row} role="tablist" aria-label={label} className="-mb-px flex scroll-px-10 gap-x-1 overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden">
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
                "inline-flex min-h-11 flex-none items-center gap-2 whitespace-nowrap border-b-2 px-4 text-[13px] font-medium transition-[color,background-color,border-color,transform] duration-150 ease-out active:scale-[0.97] motion-reduce:transition-none",
                selected ? "border-zs-accent text-zs-text" : "border-transparent text-zs-dim hover:text-zs-text",
              )}
            >
              {t.label}
            </button>
          );
        })}
      </div>
      <EdgeFade edge="start" show={start} surface={surface} />
      <EdgeFade show={end} surface={surface} />
    </div>
  );
}
