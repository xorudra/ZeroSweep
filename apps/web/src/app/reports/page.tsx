"use client";

import { useCallback, useEffect, useState } from "react";
import { PageHeader } from "@/components/Shell";
import { apiFetch, getToken, ApiError } from "@/lib/api-client";
import { Badge, Card } from "@zerosweep/ui";

const API_BASE = process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:4000/api/v1";
const FORMATS = ["PDF", "HTML", "JSON", "CSV"] as const;

type ReportRow = { id: string; scanId: string; format: string; status: string; generatedAt?: string | null; createdAt?: string };
type ScanRow = { id: string; status: string; createdAt?: string };

export default function Page() {
  const [reports, setReports] = useState<ReportRow[]>([]);
  const [scans, setScans] = useState<ScanRow[]>([]);
  const [scanId, setScanId] = useState("");
  const [format, setFormat] = useState<string>("PDF");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [r, s] = await Promise.all([
        apiFetch<{ items: ReportRow[] }>("/reports?pageSize=50"),
        apiFetch<{ items: ScanRow[] }>("/scans?pageSize=50"),
      ]);
      setReports(r.items ?? []);
      const completed = (s.items ?? []).filter((x) => x.status === "COMPLETED" || x.status === "PARTIAL");
      setScans(completed);
      setScanId((prev) => prev || completed[0]?.id || "");
    } catch (e) {
      setMessage(e instanceof ApiError ? e.message : "Could not load reports.");
    }
  }, []);

  useEffect(() => { void load(); }, [load]);

  async function generate() {
    if (!scanId) return;
    setBusy(true); setMessage(null);
    try {
      const created = await apiFetch<ReportRow>("/reports", { method: "POST", body: JSON.stringify({ scanId, format }) });
      setMessage(created.status === "COMPLETED" ? "Report generated." : `Report ended with status ${created.status}.`);
      await load();
    } catch (e) {
      setMessage(e instanceof ApiError ? e.message : "Report generation failed.");
    } finally { setBusy(false); }
  }

  async function download(r: ReportRow) {
    setMessage(null);
    try {
      const res = await fetch(`${API_BASE}/reports/${r.id}/download`, {
        credentials: "include",
        headers: { ...(getToken() ? { authorization: `Bearer ${getToken()}` } : {}) },
      });
      if (!res.ok) throw new Error(`Download failed (${res.status})`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `zerosweep-report-${r.id}.${r.format.toLowerCase()}`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setMessage(e instanceof Error ? e.message : "Download failed.");
    }
  }

  return (
    <>
      <PageHeader eyebrow="Reports" title="Reports" body="Professional assessment reports — cover, executive summary, methodology, scope and authorization, findings, evidence and retest results." />
      <div className="space-y-4">
        <Card>
          <div className="flex flex-wrap items-end gap-3">
            <label className="text-xs text-slate-500">
              Completed scan
              <select value={scanId} onChange={(e) => setScanId(e.target.value)} className="mt-1 block rounded border border-slate-200 bg-white px-2 py-1.5 text-sm text-slate-900">
                {scans.length === 0 && <option value="">No completed scans yet</option>}
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>{s.id.slice(0, 8)}… · {s.status}{s.createdAt ? ` · ${new Date(s.createdAt).toLocaleDateString()}` : ""}</option>
                ))}
              </select>
            </label>
            <label className="text-xs text-slate-500">
              Format
              <select value={format} onChange={(e) => setFormat(e.target.value)} className="mt-1 block rounded border border-slate-200 bg-white px-2 py-1.5 text-sm text-slate-900">
                {FORMATS.map((f) => <option key={f} value={f}>{f}</option>)}
              </select>
            </label>
            <button disabled={busy || !scanId} onClick={() => void generate()} className="rounded bg-slate-900 px-3 py-1.5 text-sm text-white disabled:opacity-50">{busy ? "Generating…" : "Generate report"}</button>
          </div>
          {message && <p className="mt-3 text-sm text-slate-600">{message}</p>}
        </Card>
        <Card>
          {reports.length === 0 ? (
            <p className="text-sm text-slate-500">No reports yet. Generate a report from a completed scan. Formats: PDF, HTML, JSON, CSV.</p>
          ) : (
            <div className="space-y-3">
              {reports.map((r) => (
                <div key={r.id} className="flex flex-wrap items-center gap-3 border-b border-slate-100 pb-3 last:border-0 last:pb-0">
                  <span className="text-sm text-slate-900">{r.format}</span>
                  <Badge>{r.status}</Badge>
                  <span className="text-xs text-slate-500">{r.generatedAt ? new Date(r.generatedAt).toLocaleString() : "—"}</span>
                  <span className="text-xs text-slate-400">scan {r.scanId.slice(0, 8)}…</span>
                  {r.status === "COMPLETED" && (
                    <button onClick={() => void download(r)} className="ml-auto rounded bg-slate-900 px-3 py-1 text-xs text-white">Download</button>
                  )}
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </>
  );
}
