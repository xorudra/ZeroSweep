"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { PageHeader } from "@/components/Shell";
import { Badge, Card, EmptyState } from "@zerosweep/ui";
import { apiFetch, ApiError } from "@/lib/api-client";

interface SbomRow { id: string; format: string; specVersion: string; artifactRef: string | null; componentCount: number; createdAt: string; confirmedMatches: number; potentialMatches: number }
interface ComponentRow { id: string; name: string; version?: string; ecosystem: string; purl: string; scope: string; bindingLabel: string; manual?: boolean; confirmedVulnerabilities: number; potentialVulnerabilities: number; unknownVulnerabilities: number }
interface Explorer { sboms: SbomRow[]; components: ComponentRow[]; totals: { confirmed: number; potential: number; unknown: number } }

/**
 * SBOM explorer (Prompt 30 §95): workspace SBOMs and their components
 * with correlation state. Confirmed and potential matches are always
 * counted separately — heuristic matches never inflate "confirmed".
 */
export default function Page() {
  const [data, setData] = useState<Explorer | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [scanType, setScanType] = useState("vapt");
  const [newName, setNewName] = useState("");
  const [newVersion, setNewVersion] = useState("");
  const [adding, setAdding] = useState(false);
  const addSoftware = async () => {
    if (!newName.trim()) return;
    setAdding(true);
    const res = await apiFetch<{ name: string; version?: string }>("/vulnerability-intelligence/components", { method: "POST", body: JSON.stringify({ name: newName.trim(), version: newVersion.trim() || undefined }) }).catch(() => null);
    setAdding(false);
    if (res) {
      setNotice(`Added ${res.name}${res.version ? `@${res.version}` : ""} to your software list — run a correlation to check it against the CVE library.`);
      setNewName(""); setNewVersion("");
      load();
    } else {
      setNotice("Could not add that software — check your role permissions.");
    }
  };
  const removeSoftware = async (componentId: string) => {
    await apiFetch(`/vulnerability-intelligence/components/${componentId}`, { method: "DELETE" }).catch(() => null);
    load();
  };
  const load = () => apiFetch<Explorer>("/vulnerability-intelligence/sbom").then(setData).catch((e: unknown) => setError(e instanceof ApiError ? e.message : "Could not load the SBOM explorer."));
  useEffect(() => { load(); }, []);
  const correlate = async () => {
    const res = await apiFetch<{ components: number; matchesCreated: number; confirmed: number; potential: number; scanType: string }>(`/vulnerability-intelligence/sbom/correlate?scanType=${scanType}`, { method: "POST", body: "{}" }).catch(() => null);
    setNotice(res ? `Correlation complete (${res.scanType.toUpperCase()} — full corpus for this scan type): ${res.components} components evaluated · ${res.confirmed} confirmed · ${res.potential} potential.` : "Correlation failed — check your role permissions.");
    load();
  };
  if (error) return <EmptyState title="SBOM explorer unavailable" body={error} />;
  if (!data) return <p className="text-sm text-slate-400">Loading…</p>;
  return (
    <>
      <PageHeader eyebrow="Software Supply Chain" title="SBOM Explorer" body="Software bills of materials from source snapshots and container images, correlated against governed vulnerability intelligence." />
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone="CRITICAL">Confirmed matches: {data.totals.confirmed}</Badge>
        <Badge>Potential matches: {data.totals.potential}</Badge>
        <Badge>Unknown: {data.totals.unknown}</Badge>
        <label className="flex items-center gap-1 text-sm text-slate-300">
          Scan category
          <select className="rounded bg-slate-800 px-2 py-1 text-sm text-slate-100" value={scanType} onChange={(e) => setScanType(e.target.value)}>
            <option value="vapt">VAPT — full scan (everything)</option>
            <option value="webpt">Web PT</option>
            <option value="apipt">API PT</option>
            <option value="networkpt">Network PT</option>
            <option value="mobilept">Mobile PT</option>
            <option value="cloudpt">Cloud PT</option>
            <option value="containerpt">Container / K8s PT</option>
            <option value="codept">Code PT / SAST</option>
          </select>
        </label>
        <button className="rounded bg-sky-600 px-3 py-1 text-sm text-white" onClick={correlate}>Run correlation</button>
        {notice ? <span className="text-sm text-slate-300">{notice}</span> : null}
      </div>
      <Card>
        <h3 className="text-sm font-semibold text-slate-200">SBOMs</h3>
        {data.sboms.length === 0 ? <p className="mt-1 text-sm text-slate-500">No SBOMs recorded for this workspace yet — SBOMs arrive from source-code and container scans.</p> : (
          <ul className="mt-2 space-y-1 text-sm text-slate-300">
            {data.sboms.map((s) => <li key={s.id}>{s.format} {s.specVersion} · {s.artifactRef ?? s.id} · {s.componentCount} components · {s.confirmedMatches} confirmed / {s.potentialMatches} potential · {s.createdAt.slice(0, 10)}</li>)}
          </ul>
        )}
      </Card>
      <Card>
        <h3 className="text-sm font-semibold text-slate-200">Add software</h3>
        <p className="mt-1 text-sm text-slate-500">Add the software you run by hand, then run a correlation above to check it against the full CVE library. Software detected by target scans appears here on its own.</p>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <input className="rounded bg-slate-800 px-2 py-1 text-sm text-slate-100 placeholder:text-slate-500" placeholder="Name, e.g. Tomcat" value={newName} onChange={(e) => setNewName(e.target.value)} />
          <input className="w-36 rounded bg-slate-800 px-2 py-1 text-sm text-slate-100 placeholder:text-slate-500" placeholder="Version, e.g. 9.0.85" value={newVersion} onChange={(e) => setNewVersion(e.target.value)} />
          <button className="rounded bg-sky-600 px-3 py-1 text-sm text-white disabled:opacity-50" disabled={adding || !newName.trim()} onClick={addSoftware}>{adding ? "Adding…" : "Add"}</button>
        </div>
      </Card>
      <Card>
        <h3 className="text-sm font-semibold text-slate-200">Components</h3>
        {data.components.length === 0 ? <p className="mt-1 text-sm text-slate-500">No components in this workspace's inventory yet — add software above, or run a CVE check on a finished scan.</p> : (
          <ul className="mt-2 space-y-1 text-sm text-slate-300">
            {data.components.map((c) => (
              <li key={c.id}>
                <Link className="text-sky-300 hover:underline" href={`/software/components/${c.id}`}>{c.name}{c.version ? `@${c.version}` : ""}</Link>
                {" · "}{c.ecosystem} · {c.scope} · from {c.bindingLabel}
                {c.confirmedVulnerabilities > 0 ? <> · <Badge tone="CRITICAL">{c.confirmedVulnerabilities} confirmed</Badge></> : null}
                {c.potentialVulnerabilities > 0 ? <> · <Badge>{c.potentialVulnerabilities} potential</Badge></> : null}
                {c.manual ? <> · <button className="text-slate-400 underline hover:text-slate-200" onClick={() => removeSoftware(c.id)}>Remove</button></> : null}
              </li>
            ))}
          </ul>
        )}
      </Card>
    </>
  );
}
