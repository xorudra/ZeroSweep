import { cn } from "@/lib/utils";
import { Dot, type Tone } from "./primitives";
import type { HealthChecks } from "./types";

/**
 * Seven monitored services as a matte isometric CSS-3D scene. The only
 * colour in it is the LIVE health of each service, taken from the same
 * checks as the "System status" list: a green dot when healthy, and an
 * amber or red edge on the pad when it is not configured or down. A service
 * the API did not report on is shown as "not reported", never as healthy.
 *
 * Geometry is fixed (a 680×400 stage scaled by container width in
 * admin.css). On a card too narrow for a readable stage the same services
 * are shown as plain tiles instead of a shrunken scene.
 */
interface Node {
  key: string; name: string; sub: string;
  pad: { left: number; top: number }; label: { left: number; top: number };
}

const NODES: Node[] = [
  { key: "web", name: "Web console", sub: "Next.js", pad: { left: -155.7, top: -320 }, label: { left: -187.7, top: -346.0 } },
  { key: "postgres", name: "Database", sub: "PostgreSQL", pad: { left: 260, top: -80 }, label: { left: 228.0, top: -106.0 } },
  { key: "api", name: "API", sub: "NestJS · /api/v1", pad: { left: -23.4, top: -69.2 }, label: { left: -55.4, top: -95.2 } },
  { key: "ai", name: "AI copilot", sub: "AI service", pad: { left: -301, top: -68.3 }, label: { left: -333.0, top: -94.3 } },
  { key: "worker", name: "Worker", sub: "background jobs", pad: { left: 133.5, top: 139 }, label: { left: 101.5, top: 113.0 } },
  { key: "redis", name: "Queue", sub: "Redis · BullMQ", pad: { left: -159.2, top: 166.1 }, label: { left: -191.2, top: 140.1 } },
  { key: "minio", name: "Object storage", sub: "S3-compatible", pad: { left: 20.3, top: 335.1 }, label: { left: -11.7, top: 309.1 } },
];

const EDGES: Array<{ left: number; top: number; width: number; rotate: number }> = [
  { left: -109.7, top: -290, width: 283.5, rotate: 62.17 },
  { left: 22.6, top: -39.2, width: 283.5, rotate: -2.17 },
  { left: 22.6, top: -39.2, width: 277.7, rotate: 179.81 },
  { left: 22.6, top: -39.2, width: 271.7, rotate: 120 },
  { left: -113.2, top: 196.1, width: 294, rotate: -5.29 },
  { left: 179.5, top: 169, width: 226.4, rotate: 120 },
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

const toneClass = (tone: Tone) => (tone === "err" ? "zs-t-err" : tone === "warn" ? "zs-t-warn" : tone === "neutral" ? "zs-t-idle" : "zs-t-ok");

export function Topology({ checks }: { checks: HealthChecks }) {
  const summary = `Platform topology: ${NODES.map((n) => `${n.name} ${nodeHealth(checks, n.key).label}`).join(", ")}.`;
  return (
    <div className="zs-topo">
      <div className="zs-topo-box" role="img" aria-label={summary}>
        <div className="zs-topo-scene" aria-hidden="true">
          <div className="zs-topo-plane">
            {EDGES.map((e, i) => (
              <div key={i} className="zs-topo-edge" style={{ left: e.left, top: e.top, width: e.width, transform: `rotate(${e.rotate}deg)` }} />
            ))}
            {NODES.map((n) => (
              <div key={`p-${n.key}`} className={cn("zs-topo-pad", toneClass(nodeHealth(checks, n.key).tone))} style={{ left: n.pad.left, top: n.pad.top }} />
            ))}
            {NODES.map((n) => {
              const h = nodeHealth(checks, n.key);
              return (
                <div key={`l-${n.key}`} className={cn("zs-topo-node", toneClass(h.tone))} style={{ left: n.label.left, top: n.label.top }}>
                  <b><Dot tone={h.tone} />{n.name}</b>
                  <i>{h.tone === "ok" ? n.sub : h.label}</i>
                </div>
              );
            })}
          </div>
        </div>
      </div>
      <ul className="zs-topo-tiles grid-cols-2 gap-2" aria-label="Monitored services">
        {NODES.map((n) => {
          const h = nodeHealth(checks, n.key);
          return (
            <li key={n.key} className="rounded-lg border border-zs-line bg-zs-inset px-3 py-2">
              <b className="flex items-center gap-2 text-[13px] font-medium text-zs-text"><Dot tone={h.tone} />{n.name}</b>
              <span className="mt-1 block pl-4 text-xs text-zs-dim">{h.tone === "ok" ? n.sub : h.label}</span>
            </li>
          );
        })}
      </ul>
      <p className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-zs-dim">
        <span className="inline-flex items-center gap-2"><Dot tone="ok" />Healthy</span>
        <span className="inline-flex items-center gap-2"><Dot tone="warn" />Not configured</span>
        <span className="inline-flex items-center gap-2"><Dot tone="err" />Down</span>
        <span className="inline-flex items-center gap-2"><Dot tone="neutral" />Not reported</span>
      </p>
    </div>
  );
}
