import { cn } from "@/lib/utils";
import { formatCount, formatRatio, formatTarget } from "./format";
import { Button, Card, Pill, Src } from "./primitives";
import { EmptyBlock, Section, Skeleton } from "./states";
import { sloLabel, sloTone } from "./tones";
import type { SloItem } from "./types";
import type { LoadState } from "./use-admin-data";

const UNMEASURED_KINDS = ["API_AVAILABILITY", "REPORT_GENERATION"];

export function SloSection({ state, onRetry }: { state: LoadState<{ items: SloItem[] }>; onRetry: () => void }) {
  return (
    <section aria-labelledby="h-slo">
      <div className="mb-3 flex flex-wrap items-end justify-between gap-x-4 gap-y-2">
        <div>
          <h2 id="h-slo" className="text-[15px] font-medium text-zs-text text-balance">Service level objectives</h2>
          <p className="mt-1 text-xs text-zs-dim">Measured from persisted rows only. Where nothing was measured, the status says so and no figure is claimed.</p>
        </div>
        <Src>GET /platform/slos</Src>
      </div>
      <Section
        state={state}
        onRetry={onRetry}
        loading={<div className="grid grid-cols-1 gap-4 min-[1130px]:grid-cols-3">{[0, 1, 2].map((i) => <Skeleton key={i} className="h-[220px]" />)}</div>}
      >
        {({ items }) =>
          items.length === 0 ? (
            <Card><EmptyBlock title="No SLO definitions" action={<Button onClick={onRetry}>Check again</Button>} /></Card>
          ) : (
            <div className="grid grid-cols-1 gap-4 min-[1130px]:grid-cols-3">
              {items.map((s) => <SloCard key={`${s.kind}-${s.name}`} s={s} />)}
            </div>
          )
        }
      </Section>
    </section>
  );
}

function SloCard({ s }: { s: SloItem }) {
  const r = s.result;
  const measured = r.ratio !== null;
  const budget = r.errorBudgetRemaining;
  const over = budget !== null && budget < 0;
  const left = budget === null ? 0 : Math.max(0, Math.min(1, budget));
  const budgetText =
    budget === null ? "not measured"
    : over ? `${formatCount(Math.round(-budget * 100))}% over budget`
    : `${Math.floor(left * 100)}% left`;
  return (
    <Card className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-x-3 gap-y-2">
        <div className="min-w-0">
          <h3 className="mb-2 text-[15px] font-medium leading-snug text-zs-text text-balance">{s.name}</h3>
          <Src>{s.kind}</Src>
        </div>
        <Pill tone={sloTone(r.status)}>{sloLabel(r.status)}</Pill>
      </div>
      {measured ? (
        <p className={cn("text-[32px] font-medium leading-none tabular-nums", r.status === "BREACHED" ? "text-zs-err-t" : "text-zs-text")}>{formatRatio(r.ratio)}</p>
      ) : (
        <p className="text-lg font-medium leading-snug text-zs-muted">No figure claimed</p>
      )}
      <p className="min-h-9 text-xs leading-relaxed tabular-nums text-zs-muted">
        {measured
          ? `Measured over ${formatCount(r.total)} samples · ${formatCount(r.successes)} succeeded.`
          : `No measured samples in the last ${s.windowDays} days.${UNMEASURED_KINDS.includes(s.kind) ? " This platform has no persisted measurement source for this SLI yet." : ""}`}
      </p>
      <div>
        <p className="flex justify-between text-xs font-medium text-zs-muted">
          <span>Error budget</span>
          <b className={cn("font-medium tabular-nums", over ? "text-zs-err-t" : "text-zs-text")}>{budgetText}</b>
        </p>
        <div aria-hidden="true" className="mt-2 h-1.5 rounded-sm bg-zs-line">
          <div className="h-1.5 rounded-sm bg-zs-ok" style={{ width: `${Math.floor(left * 100)}%` }} />
        </div>
      </div>
      <p className="mt-auto flex flex-wrap justify-between gap-x-3 gap-y-1 border-t border-zs-line2 pt-3 text-xs text-zs-dim">
        <span>Target {formatTarget(s.target)}</span>
        <span>Window {s.windowDays} days</span>
      </p>
    </Card>
  );
}
