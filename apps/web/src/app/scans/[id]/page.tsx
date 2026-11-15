"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import { PageHeader } from "@/components/Shell";
import { api, apiFetch, ApiError } from "@/lib/api-client";
import { Badge, Card, EmptyState } from "@zerosweep/ui";

/**
 * Live Scan page (Prompt 4 §42–§44). Polls the scan-details + durable-events
 * APIs (the SSE endpoint /scans/:id/stream serves the same event contract for
 * streaming clients). Raw process logs and secrets are never shown — only
 * server-generated lifecycle events, stage state and counters.
 */

interface StageRow {
  type: string;
  status: string;
  progress: number;
  dependencies?: string[];
  metadata?: { selectedAdapters?: { slug: string; simulation?: boolean }[] } | null;
  startedAt?: string | null;
  completedAt?: string | null;
}
interface ExecutionRow {
  id: string;
  status: string;
  toolId: string;
  tool?: { slug: string; name: string } | null;
  metrics?: Record<string, number> | null;
  exitCode?: number | null;
  error?: string | null;
  startedAt?: string | null;
  completedAt?: string | null;
}
interface ReconSummary {
  totalAssets: number;
  inScopeAssets: number;
  outOfScopeAssets: number;
  subdomains: number;
  resolvedHosts: number;
  httpServices: number;
  totalServices: number;
  technologies: number;
  totalEndpoints: number;
  historicalUrls: number;
  crawlUrls: number;
  outOfScopeEndpoints: number;
  bySource?: Record<string, number>;
  toolsRun?: { slug?: string; name?: string; status: string }[];
}
interface ScanFindingsSummary {
  totalFindings: number;
  uniqueFindings: number;
  duplicatesMerged: number;
  bySeverity: Record<string, number>;
  confirmed: number;
  likely: number;
  unverified: number;
  falsePositives: number;
  acceptedRisks: number;
  byTool: Record<string, { total: number; contributed: number }>;
}
interface WebSurfaceSummary {
  totalEndpoints: number;
  inScopeEndpoints: number;
  outOfScopeEndpoints: number;
  apiEndpoints: number;
  sensitiveRoutes: number;
  javascriptResources: number;
  parametersDiscovered: number;
  uniqueParameterNames: number;
  endpointsWithParameters: number;
  formsDiscovered: number;
  endpointsBySource?: Record<string, number>;
  endpointsByType?: Record<string, number>;
  endpointsByStatusClass?: Record<string, number>;
  contentDiscoveryToolsRun?: string[];
}
interface ScanDetails {
  id: string;
  status: string;
  progress: number;
  currentStage?: string | null;
  startedAt?: string | null;
  completedAt?: string | null;
  createdAt: string;
  stages?: StageRow[];
  executions?: ExecutionRow[];
  findingCounts?: Record<string, number>;
  assetCount?: number;
  workers?: { workerId: string; status: string; lastHeartbeat: string }[];
  assessment?: { name?: string; profile?: string; target?: { value?: string } };
}
interface ScanEvent { id: string; type: string; payload?: Record<string, unknown> | null; createdAt: string }

const TERMINAL = new Set(["COMPLETED", "PARTIAL", "FAILED", "CANCELLED"]);
const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"];

function stageTone(status: string): string {
  switch (status) {
    case "COMPLETED": return "bg-emerald-500/15 text-emerald-700";
    case "RUNNING": return "bg-sky-500/15 text-sky-700";
    case "FAILED": return "bg-red-500/15 text-red-700";
    case "PARTIAL": return "bg-amber-500/15 text-amber-700";
    case "CANCELLED": case "SKIPPED": return "bg-slate-500/15 text-slate-600";
    case "READY": case "QUEUED": return "bg-violet-500/15 text-violet-700";
    default: return "bg-slate-500/10 text-slate-500";
  }
}

function elapsed(scan: ScanDetails | null): string {
  if (!scan?.startedAt) return "—";
  const end = scan.completedAt ? new Date(scan.completedAt).getTime() : Date.now();
  const s = Math.max(0, Math.floor((end - new Date(scan.startedAt).getTime()) / 1000));
  return `${Math.floor(s / 60)}m ${s % 60}s`;
}

export default function Page() {
  const params = useParams<{ id: string }>();
  const id = params.id;
  const [scan, setScan] = useState<ScanDetails | null>(null);
  const [recon, setRecon] = useState<ReconSummary | null>(null);
  const [surface, setSurface] = useState<WebSurfaceSummary | null>(null);
  const [findingsSummary, setFindingsSummary] = useState<ScanFindingsSummary | null>(null);
  const [events, setEvents] = useState<ScanEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [cveType, setCveType] = useState<string>("vapt");
  const [cveBusy, setCveBusy] = useState(false);
  const [cveNotice, setCveNotice] = useState<string | null>(null);
  const [, setTick] = useState(0);
  const timer = useRef<ReturnType<typeof setInterval> | null>(null);
  const poll = useRef<ReturnType<typeof setInterval> | null>(null);

  const load = useCallback(async () => {
    try {
      const [details, ev] = await Promise.all([api.scanDetails(id), api.scanEvents(id)]);
      setScan(details as ScanDetails);
      setEvents((ev as { items: ScanEvent[] }).items ?? []);
      // Recon summary is best-effort: older scans may have no recon data.
      api.reconSummary(id).then((r) => setRecon(r as ReconSummary)).catch(() => undefined);
      // Web-surface summary is best-effort too (Prompt 6 §54).
      api.webSurface(id).then((r) => setSurface(r as WebSurfaceSummary)).catch(() => undefined);
      api.scanFindingsSummary(id).then((r) => setFindingsSummary(r as ScanFindingsSummary)).catch(() => undefined);
      setError(null);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not load scan");
    }
  }, [id]);

  // Elapsed clock ticks every second on its own, independent of network:
  // the old coupled 2s tick + data load froze whenever a poll was slow
  // or the tab was throttled, then jumped to the true value.
  useEffect(() => {
    timer.current = setInterval(() => { setTick((t) => t + 1); }, 1000);
    return () => { if (timer.current) clearInterval(timer.current); };
  }, []);

  // Data polls every 2s while the scan is live. Returning to the tab
  // resyncs immediately instead of showing stale time.
  useEffect(() => {
    void load();
    poll.current = setInterval(() => { void load(); }, 2000);
    const resync = () => { if (!document.hidden) { setTick((t) => t + 1); void load(); } };
    document.addEventListener("visibilitychange", resync);
    return () => { if (poll.current) clearInterval(poll.current); document.removeEventListener("visibilitychange", resync); };
  }, [load]);

  useEffect(() => {
    const profile = scan?.assessment?.profile;
    if (!profile) return;
    const map: Record<string, string> = {
      PASSIVE_RECON: "webpt", WEB_BASELINE: "webpt", WEB_COMPREHENSIVE: "webpt",
      API_ASSESSMENT: "apipt",
      NETWORK_ASSESSMENT: "networkpt", NETWORK_DISCOVERY: "networkpt", NETWORK_BASELINE: "networkpt", NETWORK_COMPREHENSIVE: "networkpt", NETWORK_INTERNAL: "networkpt",
      MOBILE: "mobilept", CLOUD: "cloudpt", CONTAINER: "containerpt",
      SOURCE_CODE: "codept", SOURCE_BASELINE: "codept", SOURCE_COMPREHENSIVE: "codept", SECRETS_ONLY: "codept",
    };
    if (map[profile]) setCveType(map[profile]);
  }, [scan?.assessment?.profile]);

  useEffect(() => {
    if (scan && TERMINAL.has(scan.status)) {
      if (timer.current) { clearInterval(timer.current); timer.current = null; }
      if (poll.current) { clearInterval(poll.current); poll.current = null; }
    }
  }, [scan]);

  const act = async (action: "pause" | "resume" | "cancel" | "stop") => {
    setBusy(action);
    try {
      if (action === "pause") await api.pauseScan(id);
      if (action === "resume") await api.resumeScan(id);
      if (action === "cancel") await api.cancelScan(id);
      if (action === "stop") await api.stopScan(id);
      await load();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : `Could not ${action} scan`);
    } finally {
      setBusy(null);
    }
  };

  const simulation = (scan?.stages ?? []).some((s) => (s.metadata?.selectedAdapters ?? []).some((a) => a.simulation));

  return (
    <>
      <PageHeader
        eyebrow="Live Scan"
        title={scan?.assessment?.name ?? "Scan"}
        body={scan ? `${scan.assessment?.target?.value ?? ""} · ${scan.assessment?.profile ?? ""}` : "Loading scan…"}
      />
      {error && <Card><p className="text-sm text-red-700">{error}</p></Card>}
      {!scan && !error && <EmptyState title="Loading scan" body="Fetching live scan state…" />}
      {scan && (
        <div className="space-y-6">
          {simulation && (
            <Card>
              <p className="text-sm text-amber-700">
                Simulation / Development Mode — this pipeline is executed by the Mock adapter to validate
                orchestration. No real security tool has run and no target was contacted.
              </p>
            </Card>
          )}

          <Card>
            <div className="flex flex-wrap items-center gap-4">
              <Badge>{scan.status}</Badge>
              <div className="min-w-48 flex-1">
                <div className="h-2 rounded bg-slate-200">
                  <div className="h-2 rounded bg-sky-500 transition-all" style={{ width: `${scan.progress}%` }} />
                </div>
                <p className="mt-1 text-xs text-slate-600">{scan.progress}% · current stage: {scan.currentStage ?? "—"} · elapsed {elapsed(scan)}</p>
              </div>
              <div className="flex gap-2">
                {scan.status === "RUNNING" && (
                  <button disabled={busy !== null} onClick={() => void act("pause")} className="rounded bg-slate-900 px-3 py-1.5 text-sm text-white disabled:opacity-50">Pause</button>
                )}
                {scan.status === "PAUSED" && (
                  <button disabled={busy !== null} onClick={() => void act("resume")} className="rounded bg-sky-600 px-3 py-1.5 text-sm text-white disabled:opacity-50">Resume</button>
                )}
                {!TERMINAL.has(scan.status) && (
                  <>
                    <button disabled={busy !== null} onClick={() => void act("cancel")} className="rounded bg-slate-900 px-3 py-1.5 text-sm text-white disabled:opacity-50">Cancel</button>
                    <button disabled={busy !== null} onClick={() => void act("stop")} className="rounded bg-red-600 px-3 py-1.5 text-sm text-white disabled:opacity-50">Emergency stop</button>
                  </>
                )}
              </div>
            </div>
          </Card>

          <div className="grid grid-cols-2 gap-3 md:grid-cols-6">
            {SEVERITIES.map((sev) => (
              <Card key={sev}>
                <p className="text-xs uppercase tracking-wide text-slate-500">{sev}</p>
                <p className="mt-1 text-2xl text-slate-900">{scan.findingCounts?.[sev] ?? 0}</p>
              </Card>
            ))}
            <Card>
              <p className="text-xs uppercase tracking-wide text-slate-500">Assets</p>
              <p className="mt-1 text-2xl text-slate-900">{scan.assetCount ?? 0}</p>
            </Card>
          </div>

          {TERMINAL.has(scan.status) && (
            <Card>
              <h3 className="text-sm font-semibold text-slate-900">Scan finished</h3>
              <p className="mt-1 text-sm text-slate-600">
                {scan.status === "PARTIAL" ? "Some stages did not finish — see Pipeline below for the failed steps. " : ""}
                {simulation
                  ? "This was a simulation: no real security tool ran and no target was contacted, so zero findings is the expected result — the pipeline itself is what was tested."
                  : `${Object.values(scan.findingCounts ?? {}).reduce((a, b) => a + b, 0)} findings recorded.`}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                Duration {elapsed(scan)} · stages completed {(scan.stages ?? []).filter((s) => s.status === "COMPLETED").length} of {(scan.stages ?? []).length}
              </p>
            </Card>
          )}

          {TERMINAL.has(scan.status) && (
            <Card>
              <h3 className="text-sm font-semibold text-slate-900">CVE check for this scan</h3>
              <p className="mt-1 text-sm text-slate-600">
                Checks the software detected on this target against the chosen scan type's full CVE list.
                VAPT checks everything (425,000+ CVEs). If the scan stored no software, the check reads the
                target's public page itself to identify what it runs.
              </p>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <select className="rounded bg-slate-800 px-2 py-1 text-sm text-slate-100" value={cveType} onChange={(e) => setCveType(e.target.value)}>
                  <option value="vapt">VAPT — full scan (everything)</option>
                  <option value="webpt">Web PT</option>
                  <option value="apipt">API PT</option>
                  <option value="networkpt">Network PT</option>
                  <option value="mobilept">Mobile PT</option>
                  <option value="cloudpt">Cloud PT</option>
                  <option value="containerpt">Container / K8s PT</option>
                  <option value="codept">Code PT / SAST</option>
                </select>
                <button
                  className="rounded bg-sky-600 px-3 py-1 text-sm text-white disabled:opacity-50"
                  disabled={cveBusy}
                  onClick={async () => {
                    setCveBusy(true);
                    try {
                      const res = await apiFetch<{ technologies: number; fingerprint: string; confirmed: number; potential: number; scanType: string }>(`/vulnerability-intelligence/scans/${id}/correlate?scanType=${cveType}`, { method: "POST", body: "{}" });
                      setCveNotice(res.technologies === 0
                        ? "No software could be detected on this target, so there was nothing to check."
                        : `Checked ${res.technologies} detected ${res.technologies === 1 ? "technology" : "technologies"} (${res.fingerprint === "live" ? "fingerprinted just now" : "recorded by the scan"}) against ${res.scanType.toUpperCase()}: ${res.confirmed} confirmed · ${res.potential} potential. Matches are listed in the SBOM Explorer.`);
                    } catch {
                      setCveNotice("CVE check failed — check your role permissions.");
                    } finally {
                      setCveBusy(false);
                    }
                  }}
                >{cveBusy ? "Checking…" : "Run CVE check"}</button>
                <Link className="text-sm text-sky-700 hover:underline" href="/software/sbom">SBOM Explorer</Link>
              </div>
              {cveNotice ? <p className="mt-2 text-sm text-slate-600">{cveNotice}</p> : null}
            </Card>
          )}

          {(() => {
            const passive = (scan.stages ?? []).find((s) => s.type === "PASSIVE_SECURITY_ANALYSIS");
            if (!passive) return null;
            const connectors = (scan.executions ?? []).filter((ex) => ["owasp-zap", "burp-suite-professional", "caido"].includes(ex.tool?.slug ?? ""));
            return (
              <Card>
                <h3 className="text-sm font-semibold text-slate-900">Passive proxy analysis (Prompt 8)</h3>
                <p className="mt-1 text-sm text-slate-600">
                  Stage status: <span className="text-slate-900">{passive.status}</span>
                  {passive.status === "COMPLETED" && connectors.length === 0
                    ? " — no scanner instance was configured, so this stage was honestly skipped (nothing simulated)."
                    : ""}
                </p>
                <div className="mt-2 space-y-1">
                  {connectors.map((ex) => (
                    <p key={ex.id} className="text-xs text-slate-600">
                      {ex.tool?.name ?? ex.tool?.slug} — {ex.status}
                      {ex.metrics ? ` · issues imported ${ex.metrics.passiveIssues ?? 0} · transactions ${ex.metrics.transactionsAnalyzed ?? 0} · endpoints ${ex.metrics.endpointsImported ?? 0}${ex.metrics.sessionExpired ? " · authenticated session EXPIRED (scan continues with anonymous coverage)" : ""}` : ""}
                      {ex.error ? ` · ${ex.error}` : ""}
                    </p>
                  ))}
                </div>
                <p className="mt-2 text-sm text-slate-600">
                  Active Scan — <span className="text-slate-900">Not Requested</span>. Active scanning is intrusive,
                  disabled by default, and runs only under a separate expiring approval (Settings → Scanner Instances).
                </p>
                <p className="mt-2 text-sm">
                  <Link href={`/scans/${scan.id}/http-history`} className="text-sky-700 hover:underline">HTTP history &amp; proxy evidence →</Link>
                </p>
              </Card>
            );
          })()}

          <Card>
            <h3 className="text-sm font-semibold text-slate-900">Pipeline (DAG)</h3>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              {(scan.stages ?? []).map((stage, i) => (
                <span key={stage.type} className="flex items-center gap-2">
                  {i > 0 && <span className="text-slate-600">→</span>}
                  <span className={`rounded px-2 py-1 text-xs ${stageTone(stage.status)}`} title={`depends on: ${(stage.dependencies ?? []).join(", ") || "none"}`}>
                    {stage.type} · {stage.status}
                  </span>
                </span>
              ))}
            </div>
            <div className="mt-4 space-y-1">
              {(scan.executions ?? []).map((ex) => (
                <p key={ex.id} className="text-xs text-slate-600 break-words">
                  {ex.tool ? `${ex.tool.name} (${ex.tool.slug})` : `tool execution ${ex.id.slice(0, 8)}…`} — {ex.status}
                  {ex.metrics ? ` · assets ${ex.metrics.assets ?? 0} · services ${ex.metrics.services ?? 0} · endpoints ${ex.metrics.endpoints ?? 0}${ex.metrics.parameters ? ` · parameters ${ex.metrics.parameters}` : ""}` : ""}
                  {ex.error ? ` · ${ex.error}` : ""}
                  {ex.startedAt ? ` · started ${new Date(ex.startedAt).toLocaleTimeString()}` : ""}
                </p>
              ))}
              {(scan.workers ?? []).map((w) => (
                <p key={w.workerId} className="text-xs text-slate-500 break-words">
                  worker {w.workerId} — {w.status} · heartbeat {new Date(w.lastHeartbeat).toLocaleTimeString()}
                </p>
              ))}
            </div>
          </Card>

          {recon && recon.totalAssets + recon.totalEndpoints > 0 && (
            <Card>
              <h3 className="text-sm font-semibold text-slate-900">Recon Summary</h3>
              <p className="mt-1 text-xs text-slate-500">Inventory discovered by this scan — not vulnerability counts.</p>
              <div className="mt-3 grid grid-cols-2 gap-3 md:grid-cols-4">
                {[
                  ["Assets", recon.totalAssets],
                  ["In scope", recon.inScopeAssets],
                  ["Out of scope", recon.outOfScopeAssets],
                  ["Subdomains", recon.subdomains],
                  ["Resolved hosts", recon.resolvedHosts],
                  ["HTTP services", recon.httpServices],
                  ["Technologies", recon.technologies],
                  ["Endpoints", recon.totalEndpoints],
                  ["Historical URLs", recon.historicalUrls],
                  ["Crawl URLs", recon.crawlUrls],
                ].map(([label, value]) => (
                  <div key={label as string}>
                    <p className="text-xs uppercase tracking-wide text-slate-500">{label}</p>
                    <p className="mt-1 text-xl text-slate-900">{value}</p>
                  </div>
                ))}
              </div>
              {recon.bySource && Object.keys(recon.bySource).length > 0 && (
                <p className="mt-3 text-xs text-slate-600">
                  Discovered by: {Object.entries(recon.bySource).map(([tool, n]) => `${tool} (${n})`).join(", ")}
                </p>
              )}
              {recon.toolsRun && recon.toolsRun.length > 0 && (
                <p className="mt-1 text-xs text-slate-500">
                  Tools run: {recon.toolsRun.map((t) => `${t.slug ?? t.name} — ${t.status}`).join(" · ")}
                </p>
              )}
            </Card>
          )}

          {surface && surface.totalEndpoints > 0 && (
            <Card>
              <h3 className="text-sm font-semibold text-slate-900">Web Surface</h3>
              <p className="mt-1 text-xs text-slate-500">Content, route and parameter discovery for this scan (Prompt 6) — inventory metrics, not vulnerability counts.</p>
              <div className="mt-3 grid grid-cols-2 gap-3 md:grid-cols-4">
                {[
                  ["Endpoints", surface.totalEndpoints],
                  ["In scope", surface.inScopeEndpoints],
                  ["Out of scope (recorded)", surface.outOfScopeEndpoints],
                  ["API endpoints", surface.apiEndpoints],
                  ["Sensitive routes", surface.sensitiveRoutes],
                  ["JavaScript resources", surface.javascriptResources],
                  ["Parameters", surface.parametersDiscovered],
                  ["Unique parameter names", surface.uniqueParameterNames],
                  ["Endpoints with parameters", surface.endpointsWithParameters],
                  ["Forms", surface.formsDiscovered],
                ].map(([label, value]) => (
                  <div key={label as string}>
                    <p className="text-xs uppercase tracking-wide text-slate-500">{label}</p>
                    <p className="mt-1 text-xl text-slate-900">{value}</p>
                  </div>
                ))}
              </div>
              {surface.endpointsBySource && Object.keys(surface.endpointsBySource).length > 0 && (
                <p className="mt-3 text-xs text-slate-600">
                  By source: {Object.entries(surface.endpointsBySource).map(([tool, n]) => `${tool} (${n})`).join(", ")}
                </p>
              )}
              {surface.endpointsByType && Object.keys(surface.endpointsByType).length > 0 && (
                <p className="mt-1 text-xs text-slate-600">
                  By type: {Object.entries(surface.endpointsByType).map(([t, n]) => `${t} (${n})`).join(", ")}
                </p>
              )}
              {surface.contentDiscoveryToolsRun && surface.contentDiscoveryToolsRun.length > 0 && (
                <p className="mt-1 text-xs text-slate-500">
                  Discovery tools: {[...new Set(surface.contentDiscoveryToolsRun)].join(", ")}
                </p>
              )}
            </Card>
          )}

          {findingsSummary && findingsSummary.uniqueFindings > 0 && (
            <Card>
              <h3 className="text-sm font-semibold text-slate-900">Findings</h3>
              <p className="mt-1 text-xs text-slate-500">Safe vulnerability detection + TLS assessment for this scan (Prompt 7) — canonical findings after correlation; duplicates merged, never deleted.</p>
              <div className="mt-3 grid grid-cols-2 gap-3 md:grid-cols-4">
                {[
                  ["Unique findings", findingsSummary.uniqueFindings],
                  ["Duplicates merged", findingsSummary.duplicatesMerged],
                  ["Critical", findingsSummary.bySeverity.CRITICAL ?? 0],
                  ["High", findingsSummary.bySeverity.HIGH ?? 0],
                  ["Medium", findingsSummary.bySeverity.MEDIUM ?? 0],
                  ["Low", findingsSummary.bySeverity.LOW ?? 0],
                  ["Likely (corroborated)", findingsSummary.likely],
                  ["Unverified", findingsSummary.unverified],
                  ["False positives", findingsSummary.falsePositives],
                  ["Accepted risks", findingsSummary.acceptedRisks],
                ].map(([label, value]) => (
                  <div key={label as string}>
                    <p className="text-xs uppercase tracking-wide text-slate-500">{label}</p>
                    <p className="mt-1 text-xl text-slate-900">{value}</p>
                  </div>
                ))}
              </div>
              {findingsSummary.byTool && Object.keys(findingsSummary.byTool).length > 0 && (
                <p className="mt-3 text-xs text-slate-600">
                  Tool contribution: {Object.entries(findingsSummary.byTool).map(([tool, s]) => `${tool} (${s.contributed} canonical of ${s.total} reports)`).join(", ")}
                </p>
              )}
              <p className="mt-2 text-xs"><Link href={`/findings?scanId=${id}`} className="text-sky-700 hover:underline">Open this scan&rsquo;s findings →</Link></p>
            </Card>
          )}

          <Card>
            <h3 className="text-sm font-semibold text-slate-900">Timeline</h3>
            {events.length === 0 && <p className="mt-2 text-sm text-slate-500">No events yet.</p>}
            <ul className="mt-3 space-y-2">
              {events.map((event) => (
                <li key={event.id} className="flex gap-3 text-sm">
                  <span className="shrink-0 text-xs text-slate-500">{new Date(event.createdAt).toLocaleTimeString()}</span>
                  <span className="text-slate-700">{event.type}</span>
                  {event.payload && Object.keys(event.payload).length > 0 && (
                    <span className="text-xs text-slate-500 min-w-0 flex-1 break-all">{JSON.stringify(event.payload)}</span>
                  )}
                </li>
              ))}
            </ul>
          </Card>
        </div>
      )}
    </>
  );
}
