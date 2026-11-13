import { Dot, type Tone } from "./primitives";
import type { HealthChecks } from "./types";

/**
 * Seven monitored services as an isometric CSS-3D scene. Pad colour is the
 * tier (edge / app / data); the dot and the pad's glow are the LIVE health
 * of that service, taken from the same checks as the "System status" list.
 * A service the API did not report on is shown as "not reported", never as
 * healthy. The moving pulses on the links are decorative, not traffic.
 *
 * Geometry is fixed (a 680×400 stage scaled by container width in
 * admin.css); only status changes.
 */
interface Node {
  key: string; name: string; sub: string; tier: "edge" | "app" | "data";
  pad: { left: number; top: number }; label: { left: number; top: number };
}

const NODES: Node[] = [
  { key: "web", name: "Web console", sub: "Next.js", tier: "edge", pad: { left: -155.7, top: -320 }, label: { left: -179.7, top: -342 } },
  { key: "postgres", name: "Database", sub: "PostgreSQL", tier: "data", pad: { left: 260, top: -80 }, label: { left: 236, top: -102 } },
  { key: "api", name: "API", sub: "NestJS · /api/v1", tier: "app", pad: { left: -23.4, top: -69.2 }, label: { left: -47.4, top: -91.2 } },
  { key: "ai", name: "AI copilot", sub: "AI service", tier: "app", pad: { left: -301, top: -68.3 }, label: { left: -325, top: -90.3 } },
  { key: "worker", name: "Worker", sub: "background jobs", tier: "app", pad: { left: 133.5, top: 139 }, label: { left: 109.5, top: 117 } },
  { key: "redis", name: "Queue", sub: "Redis · BullMQ", tier: "data", pad: { left: -159.2, top: 166.1 }, label: { left: -183.2, top: 144.1 } },
  { key: "minio", name: "Object storage", sub: "S3-compatible", tier: "data", pad: { left: 20.3, top: 335.1 }, label: { left: -3.7, top: 313.1 } },
];

const EDGES: Array<{ left: number; top: number; width: number; rotate: number; delay: string }> = [
  { left: -109.7, top: -290, width: 283.5, rotate: 62.17, delay: "0s" },
  { left: 22.6, top: -39.2, width: 283.5, rotate: -2.17, delay: "-1.1s" },
  { left: 22.6, top: -39.2, width: 277.7, rotate: 179.81, delay: "-2s" },
  { left: 22.6, top: -39.2, width: 271.7, rotate: 120, delay: "-.7s" },
  { left: -113.2, top: 196.1, width: 294, rotate: -5.29, delay: "-1.6s" },
  { left: 179.5, top: 169, width: 226.4, rotate: 120, delay: "-2.6s" },
];

export type NodeHealth = { tone: Tone; label: string };

/** Map one health check to what the scene shows. */
export function nodeHealth(checks: HealthChecks, key: string): NodeHealth {
  const c = checks[key];
  if (!c) return { tone: "neutral", label: "not reported" };
  if (c.status === "ok") return { tone: "ok", label: "healthy" };
  if (c.status === "down") return { tone: "err", label: "down" };
  return { tone: "warn", label: "not configured" };
}

export function Topology({ checks }: { checks: HealthChecks }) {
  return (
    <div className="zs-topo">
      <div className="zs-topo-box" role="img" aria-label={`Platform topology: ${NODES.map((n) => `${n.name} ${nodeHealth(checks, n.key).label}`).join(", ")}.`}>
        <div className="zs-topo-scene" aria-hidden="true">
          <div className="zs-topo-plane">
            <div className="zs-topo-floor" />
            {EDGES.map((e, i) => (
              <div key={i} className="zs-topo-edge" style={{ left: e.left, top: e.top, width: e.width, transform: `rotate(${e.rotate}deg)` }}>
                <span className="zs-topo-pulse" style={{ animationDelay: e.delay }} />
              </div>
            ))}
            {NODES.map((n) => {
              const h = nodeHealth(checks, n.key);
              const cls = h.tone === "err" ? "zs-t-err" : h.tone === "warn" ? "zs-t-warn" : h.tone === "neutral" ? "zs-t-idle" : `zs-t-${n.tier}`;
              return <div key={`p-${n.key}`} className={`zs-topo-pad ${cls}`} style={{ left: n.pad.left, top: n.pad.top }} />;
            })}
            {NODES.map((n) => {
              const h = nodeHealth(checks, n.key);
              const cls = h.tone === "err" ? "zs-t-err" : h.tone === "warn" ? "zs-t-warn" : h.tone === "neutral" ? "zs-t-idle" : `zs-t-${n.tier}`;
              return (
                <div key={`l-${n.key}`} className={`zs-topo-node ${cls}`} style={{ left: n.label.left, top: n.label.top }}>
                  <b><Dot tone={h.tone} />{n.name}</b>
                  <i>{h.tone === "ok" ? n.sub : h.label}</i>
                </div>
              );
            })}
          </div>
        </div>
      </div>
      <p className="mt-1.5 flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-zs-dim">
        <span className="inline-flex items-center gap-2"><Dot tone="ok" />Healthy</span>
        <span className="inline-flex items-center gap-2"><Dot tone="warn" />Not configured</span>
        <span className="inline-flex items-center gap-2"><Dot tone="err" />Down</span>
        <span>Moving pulses are illustrative, not live traffic.</span>
      </p>
    </div>
  );
}
