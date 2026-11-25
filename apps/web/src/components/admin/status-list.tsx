import { cn } from "@/lib/utils";
import { humanize } from "./format";
import { Dot, toneText, type Tone } from "./primitives";
import { nodeHealth } from "./Topology";
import type { HealthChecks } from "./types";

/**
 * The live health checks as a list — one source for the Overview "System
 * status" card and the Platform ops status card, so the two can never
 * disagree. A service the API did not report on reads "not reported",
 * never "healthy".
 */
const CHECK_ORDER = ["web", "api", "postgres", "redis", "minio", "worker", "ai"];
const CHECK_LABELS: Record<string, string> = {
  web: "Web console", api: "API", postgres: "Database", redis: "Queue / Redis", minio: "Object storage",
  worker: "Worker (background jobs)", ai: "AI copilot service",
};

export function checkKeys(checks: HealthChecks): string[] {
  return [...CHECK_ORDER.filter((k) => k in checks), ...Object.keys(checks).filter((k) => !CHECK_ORDER.includes(k))];
}

const checkName = (key: string) => CHECK_LABELS[key] ?? humanize(key);

/**
 * The services that are down or not configured, down first, named as the status list names them. A service the
 * API did not report on is left out: "not reported" is not a fault we can name.
 */
export function needsAttention(checks: HealthChecks): Array<{ key: string; name: string; status: string; tone: "err" | "warn" }> {
  const found: Array<{ key: string; name: string; status: string; tone: "err" | "warn" }> = [];
  for (const key of checkKeys(checks)) {
    const h = nodeHealth(checks, key);
    if (h.tone === "err" || h.tone === "warn") found.push({ key, name: checkName(key), status: h.label, tone: h.tone });
  }
  return [...found.filter((c) => c.tone === "err"), ...found.filter((c) => c.tone === "warn")];
}

export function overallStatus(status: string): { tone: Tone; text: string } {
  return status === "ok" ? { tone: "ok", text: "all healthy" } : status === "down" ? { tone: "err", text: "down" } : { tone: "warn", text: "degraded" };
}

export function StatusList({ checks }: { checks: HealthChecks }) {
  return (
    <ul className="mt-4">
      {checkKeys(checks).map((k) => {
        const h = nodeHealth(checks, k);
        const raw = checks[k]?.detail;
        // a detail that only repeats the status word adds nothing
        const detail = raw && raw.trim().toLowerCase() !== h.label ? raw : null;
        return (
          <li key={k} className="flex min-h-10 items-center justify-between gap-3 border-b border-zs-line2 text-[13px] last:border-b-0">
            <span className="flex items-center gap-3 text-zs-muted"><Dot tone={h.tone} />{checkName(k)}</span>
            <span className={cn("text-right", toneText(h.tone))}>{h.label}{detail ? <span className="block text-xs text-zs-dim">{detail}</span> : null}</span>
          </li>
        );
      })}
    </ul>
  );
}
