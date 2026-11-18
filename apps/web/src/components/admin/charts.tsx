import { formatCount } from "./format";

/**
 * Small, dependency-free charts. Each series is drawn on its OWN scale
 * (0 → its own peak), and the figure next to it says so; the numbers are
 * the series as the API returned them, never smoothed or extended.
 *
 * One chart leads and the other is quieter: the main one takes the accent
 * and a flat tint under its line, a `compact` one is a neutral line only.
 * With `grow` the plot takes any height its card has left over (never less than its own).
 */

const W = 720;
const PAD_X = 6;
const TOP = 8;

/** Plot geometry for the full-size and the compact chart. */
const SIZES = { main: { h: 128, base: 120 }, compact: { h: 72, base: 64 } } as const;

function points(values: number[], base: number): Array<[number, number]> {
  const max = Math.max(...values, 0);
  const step = values.length > 1 ? (W - PAD_X * 2) / (values.length - 1) : 0;
  return values.map((v, i) => [PAD_X + i * step, max === 0 ? base : base - (v / max) * (base - TOP)]);
}

export function sparkSummary(values: number[]): { peak: number; total: number; low: number } {
  return { peak: Math.max(...values, 0), total: values.reduce((a, b) => a + b, 0), low: values.length ? Math.min(...values) : 0 };
}

/** "2026-10-31" → "10-31". */
const mmdd = (day: string) => day.slice(5);

export function Sparkline({ values, days, color, label, compact = false, grow = false }: { values: number[]; days: string[]; color: string; label: string; compact?: boolean; grow?: boolean }) {
  const { h, base } = compact ? SIZES.compact : SIZES.main;
  const pts = points(values, base);
  const line = pts.map(([x, y], i) => `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const area = !compact && pts.length ? `${line} L${pts[pts.length - 1][0].toFixed(1)},${base} L${pts[0][0].toFixed(1)},${base} Z` : "";
  const { peak, low } = sparkSummary(values);
  const ticks = [0, 3, 6, 9, values.length - 1].filter((i, n, a) => i >= 0 && a.indexOf(i) === n);
  return (
    <div className={grow ? "flex min-h-0 flex-1 flex-col" : undefined}>
      <svg
        viewBox={`0 0 ${W} ${h}`}
        preserveAspectRatio="none"
        role="img"
        aria-label={`${label} per day over the last ${values.length} days, from a low of ${formatCount(low)} to a peak of ${formatCount(peak)}`}
        className={grow ? "block w-full flex-1 overflow-visible" : "block w-full overflow-visible"}
        style={grow ? { minHeight: h } : { height: h }}
      >
        {[TOP, (TOP + base) / 2, base].map((y) => (
          <line key={y} x1="0" y1={y} x2={W} y2={y} stroke="rgb(var(--zs-line))" strokeWidth="1" strokeDasharray="3 5" vectorEffect="non-scaling-stroke" />
        ))}
        {area ? <path d={area} fill={color} fillOpacity="0.1" stroke="none" /> : null}
        {line ? <path d={line} fill="none" stroke={color} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" /> : null}
      </svg>
      <div className="zs-xl font-mono text-xs text-zs-dim" aria-hidden="true">
        {ticks.map((i, n) => {
          const edge = n === 0 ? "first" : n === ticks.length - 1 ? "last" : "mid";
          return (
            <span
              key={i}
              style={edge === "first" ? { left: 0, transform: "none" } : edge === "last" ? { left: "100%", transform: "translateX(-100%)" } : { left: `${(pts[i]?.[0] ?? 0) / W * 100}%` }}
            >
              {days[i] ? mmdd(days[i]) : ""}
            </span>
          );
        })}
      </div>
    </div>
  );
}

export function BarRow({ label, value, max, color }: { label: string; value: number; max: number; color: string }) {
  const pct = max > 0 ? Math.max(value > 0 ? 2 : 0, (value / max) * 100) : 0;
  return (
    <li>
      <p className="flex justify-between text-xs text-zs-muted">
        <span>{label}</span>
        <b className="font-medium tabular-nums text-zs-text">{formatCount(value)}</b>
      </p>
      <div className="mt-2 h-1.5 rounded-sm bg-zs-line">
        <div className="h-1.5 rounded-sm" style={{ width: `${pct}%`, background: color }} />
      </div>
    </li>
  );
}

export function StackBar({ segments }: { segments: Array<{ name: string; n: number; color: string }> }) {
  const live = segments.filter((s) => s.n > 0);
  return (
    <>
      <div aria-hidden="true" className="my-4 flex h-2 gap-0.5 overflow-hidden rounded-sm bg-zs-line">
        {live.map((s) => <span key={s.name} style={{ flex: `${s.n} 1 0%`, background: s.color }} />)}
      </div>
      <ul className="grid grid-cols-[repeat(auto-fit,minmax(min(132px,100%),1fr))] gap-x-4 gap-y-2">
        {segments.map((s) => (
          <li key={s.name} className="flex items-center gap-2 text-xs text-zs-muted">
            <span aria-hidden="true" className="inline-block h-2 w-2 flex-none rounded-sm" style={{ background: s.color }} />
            {s.name}
            <b className="ml-auto font-medium tabular-nums text-zs-text">{formatCount(s.n)}</b>
          </li>
        ))}
      </ul>
    </>
  );
}
