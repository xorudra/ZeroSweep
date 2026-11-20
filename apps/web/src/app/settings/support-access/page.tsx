"use client";

import { useCallback, useEffect, useState } from "react";
import { PageHeader } from "@/components/Shell";
import { apiFetch, ApiError } from "@/lib/api-client";
import { Card, EmptyState } from "@zerosweep/ui";

/**
 * Support access approvals (§100–§103): the tenant side of support
 * access. An operator (platform support) asks for time-boxed access to
 * this organization; nothing is granted until an OWNER or ADMIN here
 * approves it. The admin plane deliberately has no Approve button —
 * approval is this screen. A request that is never approved simply
 * expires at its window; there is nothing to clean up.
 */
interface Person { id: string; name: string; email: string }
interface Session {
  id: string;
  status: string;
  reason: string;
  scope: { areas?: string[] } | null;
  operator: Person | null;
  operatorId: string;
  approvedBy: Person | null;
  createdAt: string;
  startedAt: string | null;
  expiresAt: string;
  endedAt: string | null;
}

const fmt = (iso: string) => new Date(iso).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

export default function Page() {
  const [items, setItems] = useState<Session[] | null>(null);
  const [myEmail, setMyEmail] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState("");

  const load = useCallback(async () => {
    try {
      const res = await apiFetch<{ items: Session[] }>("/platform/support-access/incoming");
      setItems(res.items);
      setError("");
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) {
        setError("Only an OWNER or ADMIN of this organization can see and approve support requests.");
      } else {
        setError(e instanceof ApiError ? e.message : "Could not reach the API.");
      }
    }
  }, []);

  useEffect(() => { void load(); }, [load]);
  useEffect(() => {
    apiFetch<{ email?: string }>("/auth/me").then((m) => setMyEmail(m.email ?? "")).catch(() => undefined);
  }, []);

  async function approve(id: string) {
    setBusy(id); setError(""); setNotice("");
    try {
      await apiFetch(`/platform/support-access/${id}/approve`, { method: "POST" });
      setNotice("Approved. The operator's window is now open and closes at the time shown.");
      await load();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Approval failed.");
    } finally {
      setBusy("");
    }
  }

  const now = Date.now();
  const waiting = (items ?? []).filter((s) => s.status === "PENDING_APPROVAL" && new Date(s.expiresAt).getTime() > now);
  const active = (items ?? []).filter((s) => s.status === "ACTIVE" && new Date(s.expiresAt).getTime() > now);
  const past = (items ?? []).filter((s) => !waiting.includes(s) && !active.includes(s));

  const areas = (s: Session) => (Array.isArray(s.scope?.areas) && s.scope.areas.length ? s.scope.areas : ["No areas recorded"]);
  const who = (p: Person | null, fallbackId: string) => (p ? `${p.name} · ${p.email}` : fallbackId);

  return (
    <div>
      <PageHeader
        eyebrow="Platform · Settings"
        title="Support access"
        body="When ZeroSweep support needs a look inside your organization, they ask here first. Nothing is granted until an owner or admin of your organization approves it, and every window closes on its own at the time shown."
      />
      {error ? <p className="mb-4 rounded-lg border border-[#f0c6c6] bg-[#fdf0f0] px-4 py-3 text-sm text-[#8c2323]">{error}</p> : null}
      {notice ? <p className="mb-4 rounded-lg border border-[#cfe3d4] bg-[#f0f7f1] px-4 py-3 text-sm text-[#1e6b34]">{notice}</p> : null}

      <h2 className="mb-3 mt-2 text-base font-medium text-[#131416]">Waiting for your approval</h2>
      {items === null ? (
        <p className="text-sm text-[#5d5f60]">Loading…</p>
      ) : waiting.length === 0 ? (
        <EmptyState title="No one is waiting" body="When support asks for access to your organization, the request appears here with who is asking, why, and what it covers." />
      ) : (
        <div className="space-y-4">
          {waiting.map((s) => (
            <Card key={s.id}>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <p className="text-sm font-semibold text-[#131416]">{who(s.operator, s.operatorId)}</p>
                  <p className="mt-0.5 text-[13px] text-[#5d5f60]">Asked {fmt(s.createdAt)} · window closes {fmt(s.expiresAt)}</p>
                </div>
                <button
                  onClick={() => void approve(s.id)}
                  disabled={busy === s.id}
                  className="inline-flex h-9 items-center rounded-full bg-[#1b6c80] px-4 text-sm font-semibold text-white transition-colors hover:bg-[#155263] disabled:opacity-50"
                >
                  {busy === s.id ? "Approving…" : "Approve access"}
                </button>
              </div>
              <p className="mt-3 whitespace-pre-wrap text-sm leading-relaxed text-[#131416]">{s.reason}</p>
              <div className="mt-3 flex flex-wrap gap-1.5">
                {areas(s).map((a) => (
                  <span key={a} className="rounded-full bg-[#eef3f6] px-2.5 py-1 text-[12px] font-medium text-[#131416]">{a}</span>
                ))}
              </div>
              {myEmail && s.operator?.email === myEmail ? (
                <p className="mt-3 text-[13px] font-medium text-[#8a6d1a]">Same account: you are both the operator who asked and the approver. The approval still counts and is audited.</p>
              ) : null}
              <p className="mt-3 text-[13px] text-[#5d5f60]">Not approving is safe: the request grants nothing and expires on its own at the time shown.</p>
            </Card>
          ))}
        </div>
      )}

      <h2 className="mb-3 mt-8 text-base font-medium text-[#131416]">Active now</h2>
      {items !== null && active.length === 0 ? (
        <p className="text-sm text-[#5d5f60]">No support window is open.</p>
      ) : (
        <div className="space-y-4">
          {active.map((s) => (
            <Card key={s.id}>
              <p className="text-sm font-semibold text-[#131416]">{who(s.operator, s.operatorId)}</p>
              <p className="mt-0.5 text-[13px] text-[#5d5f60]">
                Approved by {s.approvedBy ? who(s.approvedBy, "") : "an owner or admin"}{s.startedAt ? ` · opened ${fmt(s.startedAt)}` : ""} · closes {fmt(s.expiresAt)}
              </p>
              <p className="mt-2 text-sm text-[#131416]">{s.reason}</p>
            </Card>
          ))}
        </div>
      )}

      <h2 className="mb-3 mt-8 text-base font-medium text-[#131416]">Past requests</h2>
      {items !== null && past.length === 0 ? (
        <p className="text-sm text-[#5d5f60]">Nothing earlier.</p>
      ) : (
        <div className="space-y-2">
          {past.map((s) => (
            <div key={s.id} className="flex flex-wrap items-baseline justify-between gap-2 rounded-lg border border-[#e8eaec] bg-white px-4 py-3">
              <p className="text-sm text-[#131416]">
                <span className="font-medium">{who(s.operator, s.operatorId)}</span>
                <span className="text-[#5d5f60]"> · {s.status === "PENDING_APPROVAL" ? "Expired before approval" : s.status.toLowerCase()} · asked {fmt(s.createdAt)}</span>
              </p>
              <p className="text-[13px] text-[#5d5f60]">{s.reason.slice(0, 80)}{s.reason.length > 80 ? "…" : ""}</p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
