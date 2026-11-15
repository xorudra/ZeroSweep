"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { PageHeader } from "@/components/Shell";
import { Badge, Card, EmptyState } from "@zerosweep/ui";
import { apiFetch, ApiError } from "@/lib/api-client";

interface ScanType { slug: string; name: string; blurb: string; cveCount: number }
interface Uncategorised { slug: string; name: string; blurb: string; cveCount: number }
interface Category { slug: string; name: string; blurb: string; cweIds: string[]; cveCount: number; scanTypes: string[] }
interface Special { slug: string; name: string; blurb: string; cveCount: number }
interface Overview { generatedAt: string; totalCves: number; scanTypes: ScanType[]; uncategorised: Uncategorised; categories: Category[]; special: Special[] }
interface CveRow { cveId: string; status: string; description: string; publishedAt?: string; cvss: number | null; epss: number | null; kevListed: boolean }
interface CveList { items: CveRow[]; total: number }

/**
 * CVE categories (owner orders 2026-11-15): the whole corpus grouped
 * by ZeroSweep scan type (Web PT, API PT, Network PT, Mobile PT,
 * Cloud PT, Container/K8s PT, Code PT/SAST) and by weakness category.
 * VAPT is the full scan — every category together. Counts are real
 * corpus-wide counts from the API; a CVE can sit in several scan
 * types at once, so the counts overlap. Picking a scope browses it
 * across the full corpus (the API filters and paginates in the
 * database, not from a sample).
 */
export default function Page() {
  const [data, setData] = useState<Overview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [scope, setScope] = useState<{ kind: "scanType" | "category"; slug: string; name: string } | null>(null);
  const [list, setList] = useState<CveList | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  const resultRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    apiFetch<Overview>("/vulnerability-intelligence/categories").then(setData).catch((e: unknown) => setError(e instanceof ApiError ? e.message : "Could not load CVE categories."));
  }, []);

  useEffect(() => {
    if (!scope) { setList(null); return; }
    setList(null); setListError(null);
    const param = scope.kind === "scanType" ? `scanType=${scope.slug}` : `category=${scope.slug}`;
    apiFetch<CveList>(`/vulnerability-intelligence/cves?${param}&pageSize=25`)
      .then(setList)
      .catch((e: unknown) => setListError(e instanceof ApiError ? e.message : "Could not load this category."));
  }, [scope]);

  // Bring the result card into view when a scope is picked — it used
  // to render at the bottom of a long page, so a tap looked dead on a
  // phone (owner-approved fix 2026-11-16).
  useEffect(() => {
    if (scope) resultRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  }, [scope]);

  if (error) return <EmptyState title="CVE categories unavailable" body={error} />;
  if (!data) return <p className="text-sm text-slate-400">Loading…</p>;

  const pick = (kind: "scanType" | "category", slug: string, name: string) => setScope({ kind, slug, name });
  const btnCls = (active: boolean) => `rounded px-3 py-1 text-sm ${active ? "bg-sky-600 text-white" : "bg-slate-800 text-slate-200 hover:bg-slate-700"}`;
  const typeName = (slug: string) => data.scanTypes.find((t) => t.slug === slug)?.name ?? slug.toUpperCase();

  return (
    <>
      <PageHeader eyebrow="Vulnerability Intelligence" title="CVE Categories" body={`${data.totalCves.toLocaleString()} CVEs in the corpus, grouped by scan type and weakness category. Counts are corpus-wide and refresh with the daily intelligence update.`} />
      <Card>
        <h3 className="text-sm font-semibold text-slate-200">Scan categories</h3>
        <div className="mt-3 grid gap-3 md:grid-cols-3">
          <div className="rounded border border-slate-700 p-3">
            <div className="flex items-center justify-between">
              <span className="text-sm font-semibold text-slate-100">VAPT — Full Scan</span>
              <Badge>{data.totalCves.toLocaleString()} CVEs</Badge>
            </div>
            <p className="mt-1 text-sm text-slate-400">The full vulnerability assessment: every category together, the whole corpus.</p>
            <button className={`mt-2 ${btnCls(scope?.slug === "vapt")}`} onClick={() => pick("scanType", "vapt", "VAPT — Full Scan")}>Browse VAPT</button>
          </div>
          {data.scanTypes.map((t) => (
            <div key={t.slug} className="rounded border border-slate-700 p-3">
              <div className="flex items-center justify-between">
                <span className="text-sm font-semibold text-slate-100">{t.name}</span>
                <Badge>{t.cveCount.toLocaleString()} CVEs</Badge>
              </div>
              <p className="mt-1 text-sm text-slate-400">{t.blurb}</p>
              <button className={`mt-2 ${btnCls(scope?.slug === t.slug)}`} onClick={() => pick("scanType", t.slug, t.name)}>Browse {t.name}</button>
            </div>
          ))}
          <div className="rounded border border-slate-700 p-3">
            <div className="flex items-center justify-between">
              <span className="text-sm font-semibold text-slate-100">{data.uncategorised.name}</span>
              <Badge>{data.uncategorised.cveCount.toLocaleString()} CVEs</Badge>
            </div>
            <p className="mt-1 text-sm text-slate-400">{data.uncategorised.blurb}</p>
            <button className={`mt-2 ${btnCls(scope?.slug === data.uncategorised.slug)}`} onClick={() => pick("category", data.uncategorised.slug, data.uncategorised.name)}>Browse Uncategorised</button>
          </div>
        </div>
        <div className="mt-3 flex flex-wrap gap-2">
          {data.special.map((s) => (
            <button key={s.slug} className={btnCls(scope?.slug === s.slug)} onClick={() => pick("category", s.slug, s.name)}>
              {s.name} · {s.cveCount.toLocaleString()}
            </button>
          ))}
        </div>
      </Card>
      {scope ? (
        <div ref={resultRef}>
          <Card>
            <h3 className="text-sm font-semibold text-slate-200">{scope.name} — most recently updated</h3>
            {listError ? <p className="mt-1 text-sm text-red-300">{listError}</p> : null}
            {!list && !listError ? <p className="mt-1 text-sm text-slate-400">Loading…</p> : null}
            {list ? (
              <>
                <p className="mt-1 text-sm text-slate-400">
                  {list.total.toLocaleString()} CVEs in this scope across the full corpus. Showing the {list.items.length} most recently updated.
                </p>
                <ul className="mt-2 space-y-2 text-sm text-slate-300">
                  {list.items.map((i) => (
                    <li key={i.cveId}>
                      <Link className="text-sky-300 hover:underline" href={`/vulnerabilities/cve/${i.cveId}`}>{i.cveId}</Link>
                      {i.cvss !== null ? <>{" "}<Badge tone={i.cvss >= 9 ? "CRITICAL" : i.cvss >= 7 ? "HIGH" : undefined}>CVSS {i.cvss}</Badge></> : null}
                      {i.kevListed ? <>{" "}<Badge tone="CRITICAL">KEV</Badge></> : null}
                      {i.epss !== null ? ` · EPSS ${i.epss.toFixed(3)}` : ""}
                      {i.publishedAt ? ` · published ${i.publishedAt.slice(0, 10)}` : ""}
                      <br /><span className="text-slate-500">{i.description.slice(0, 180)}</span>
                    </li>
                  ))}
                </ul>
              </>
            ) : null}
          </Card>
        </div>
      ) : null}
      <Card>
        <h3 className="text-sm font-semibold text-slate-200">Weakness categories</h3>
        <div className="mt-3 grid gap-2 md:grid-cols-2">
          {data.categories.map((c) => (
            <div key={c.slug} className="flex items-start justify-between gap-3 rounded border border-slate-800 p-3">
              <div>
                <button className="text-left text-sm font-medium text-sky-300 hover:underline" onClick={() => pick("category", c.slug, c.name)}>{c.name}</button>
                <p className="mt-0.5 text-sm text-slate-400">{c.blurb}</p>
                <p className="mt-0.5 text-xs text-slate-500">{c.cweIds.join(", ")} · in {c.scanTypes.map(typeName).join(", ")}</p>
              </div>
              <Badge>{c.cveCount.toLocaleString()}</Badge>
            </div>
          ))}
        </div>
      </Card>
    </>
  );
}
