"use client";

import { Fragment, useState, type ChangeEvent } from "react";
import { ConfirmPanel } from "./confirm-panel";
import { formatBytes, formatDate, formatDuration, formatRelative, humanize, shortId } from "./format";
import { Button, Callout, Card, CardHead, Field, Kpi, KpiGrid, Mono, PageTitle, Pill, RowBox, Src, TableWrap, Td, TextInput, Th, When } from "./primitives";
import { EmptyBlock, Section, Skeleton } from "./states";
import { runStatusTone } from "./tones";
import type { BackupRow, RestoreChecks, RestoreRow } from "./types";
import { postJson, useAction, useAdminData } from "./use-admin-data";

/**
 * Backups and restore tests.
 *
 * What this screen says, and why it is true (platform-ops/backup.service.ts):
 *  - a backup is encrypted or it does not exist: with no passphrase file or
 *    private directory configured the backup is refused, never written in
 *    plaintext;
 *  - the request stays open until the dump finishes (and a restore until
 *    pg_restore does), so large databases take a while;
 *  - a restore only ever goes into a NEW recovery database (name ends in
 *    _restore, _recovery or _dr), after the checksum has been verified, and
 *    that database is left in place for the operator to inspect and drop;
 *  - the retain-until date is stamped on the record; nothing in the
 *    platform deletes the file when it passes.
 */

const RESTORE_CONFIRMATION = "RESTORE_INTO_ISOLATED_ENVIRONMENT";
const TARGET_FORMAT = /^[a-z][a-z0-9_]*$/;
const TARGET_SUFFIX = /(_restore|_recovery|_dr)$/;

/** Date-and-time-stamped, so a second test does not collide with the database the first one left behind. */
function defaultTarget(now: Date = new Date()): string {
  const p = (n: number) => String(n).padStart(2, "0");
  return `zerosweep_${now.getFullYear()}${p(now.getMonth() + 1)}${p(now.getDate())}_${p(now.getHours())}${p(now.getMinutes())}_restore`;
}

/** Mirrors the server's rule so a bad name is caught before a long request; the server still decides. */
function targetError(target: string): string | null {
  if (!target) return "Enter a name for the recovery database.";
  if (!TARGET_FORMAT.test(target)) return "Use lowercase letters, digits and underscores, starting with a letter.";
  if (target.length > 63) return "PostgreSQL database names are limited to 63 characters.";
  if (!TARGET_SUFFIX.test(target)) return "The name must end in _restore, _recovery or _dr, so it cannot be mistaken for production.";
  return null;
}

/** What each validation check really tests (RestoreValidationChecks in the SQL the API runs). */
const CHECKS: Array<{ key: keyof RestoreChecks; label: string; detail: string }> = [
  { key: "databaseConsistent", label: "Database consistent", detail: "No finding points at a missing workspace." },
  { key: "objectReferencesValid", label: "Object references valid", detail: "Every packet-capture artifact has a storage key." },
  { key: "reportAccessValid", label: "Report access valid", detail: "Every report points at an existing scan." },
  { key: "findingHistoryPresent", label: "Finding history present", detail: "The finding-history table is readable." },
  { key: "tenantIsolationIntact", label: "Tenant isolation intact", detail: "Every workspace belongs to an organization." },
];

type Panel = { id: string; mode: "history" | "restore" } | null;

export function BackupsScreen() {
  const list = useAdminData<{ items: BackupRow[] }>("/platform/backups");
  // Two operations, two outcomes: a backup's result belongs to the "Start a backup" card, a restore's to the history card.
  const backup = useAction();
  const restore = useAction();
  const busyAny = backup.busy || restore.busy;
  const [panel, setPanel] = useState<Panel>(null);
  const items = list.state.status === "ready" ? list.state.data.items : null;

  const latest = items?.[0] ?? null;
  const latestCompleted = items?.find((b) => b.status === "COMPLETED") ?? null;

  async function startBackup() {
    // The API answers 201 even when the dump fails (the record carries FAILED and why), so a non-COMPLETED
    // record is turned into an error here instead of being reported as a success.
    await backup.run(async () => {
      const rec = await postJson<BackupRow>("/platform/backups", { kind: "POSTGRES" });
      if (rec.status !== "COMPLETED") {
        throw new Error(`The backup finished as ${humanize(rec.status)}${rec.errorSummary ? `: ${rec.errorSummary}` : "."}`);
      }
    }, "Backup completed and recorded.");
    // The record exists whether it succeeded, failed, or the request timed out part-way — always re-read.
    list.reload();
  }

  return (
    <div>
      <PageTitle
        title="Backups"
        lead="Platform database backups and restore tests. Creating a backup does not prove it works: it is only trusted once a restore test into an isolated recovery database has passed."
        actions={<Button onClick={list.reload} disabled={list.state.status === "loading"}>Refresh</Button>}
      />
      <div className="grid gap-4">
        <KpiGrid count={3}>
          <Kpi
            label="Latest backup"
            value={items ? (latest ? formatRelative(latest.startedAt) : "None") : "—"}
            foot={latest ? <Pill tone={runStatusTone(latest.status)}>{humanize(latest.status)}</Pill> : items ? <span>No backup has been recorded</span> : null}
          />
          <Kpi
            label="Latest completed backup"
            value={items ? (latestCompleted ? formatRelative(latestCompleted.startedAt) : "None") : "—"}
            foot={
              latestCompleted
                ? <span>{formatBytes(latestCompleted.sizeBytes)} · {latestCompleted.encrypted ? "encrypted" : "not encrypted"}</span>
                : items ? <span className="font-medium text-zs-warn">Nothing restorable yet</span> : null
            }
          />
          <Kpi
            label="Backups on record"
            value={items ? String(items.length) : "—"}
            foot={items && items.length >= 50 ? <span>Showing the 50 most recent</span> : null}
          />
        </KpiGrid>

        <Card labelledBy="h-start">
          <CardHead
            id="h-start"
            title="Start a backup"
            sub="Runs pg_dump, encrypts the dump with AES-256, records its SHA-256 checksum and stamps a retain-until date."
            right={<Src>POST /platform/backups</Src>}
          />
          <ul className="mt-4 grid gap-2 text-xs leading-relaxed text-zs-dim">
            <li>Backups are encrypted or they do not happen. Without <Mono>PLATFORM_BACKUP_PASSPHRASE_FILE</Mono> and a private <Mono>PLATFORM_BACKUP_DIR</Mono> the backup is refused — nothing is written in plaintext.</li>
            <li>The request stays open until the dump finishes, so keep this page open; a large database can take several minutes.</li>
            <li>Only PostgreSQL backups run from here. Object-storage and provider-native backups run through their own tooling.</li>
          </ul>
          {backup.busy ? (
            <Callout tone="info" className="mt-4">Backup in progress. This request stays open until the dump is written and checksummed.</Callout>
          ) : null}
          {backup.notice ? <Callout tone="ok" className="mt-4">{backup.notice} Audited as BACKUP_COMPLETED.</Callout> : null}
          {backup.error ? <Callout tone="err" className="mt-4">{backup.error}</Callout> : null}
          <div className="mt-4">
            <Button variant="primary" busy={backup.busy} disabled={busyAny} onClick={startBackup}>
              Start PostgreSQL backup
            </Button>
          </div>
        </Card>

        <Card padded={false} labelledBy="h-backups">
          <CardHead
            className="p-5 pb-4"
            id="h-backups"
            title="Backup history"
            sub="Every run is recorded, including failed ones."
            right={<Src>GET /platform/backups</Src>}
          />
          {restore.notice ? <div className="px-5 pb-4"><Callout tone="ok">{restore.notice}</Callout></div> : null}
          <Section state={list.state} bare inset onRetry={list.reload} loading={<Skeleton className="h-[220px]" />}>
            {({ items: rows }) =>
              rows.length === 0 ? (
                <div className="px-5 pb-5">
                  <EmptyBlock title="No backups recorded" action={<Button onClick={() => document.getElementById("h-start")?.focus()}>Start a backup</Button>}>Failed runs are recorded here too, so a silent failure cannot hide.</EmptyBlock>
                </div>
              ) : (
                <>
                  <TableWrap label="Backups" minWidth={860}>
                    <thead>
                      <tr>
                        <Th>Status</Th><Th>Started</Th><Th>Size</Th><Th>Encryption</Th><Th>Retain until</Th>
                        <Th><span className="sr-only">Actions</span></Th>
                      </tr>
                    </thead>
                    <tbody>
                      {rows.map((b) => (
                        <BackupRows
                          key={b.id}
                          b={b}
                          panel={panel}
                          setPanel={(p) => { restore.clear(); setPanel(p); }}
                          restore={restore}
                          locked={busyAny}
                        />
                      ))}
                    </tbody>
                  </TableWrap>
                  <p className="px-5 py-4 text-xs leading-relaxed text-zs-dim">
                    The retain-until date is recorded on each backup (30 days by default). The platform does not delete a backup file when that date passes —
                    your storage lifecycle rules or an operator do.
                  </p>
                </>
              )
            }
          </Section>
        </Card>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------

function BackupRows({
  b, panel, setPanel, restore, locked,
}: { b: BackupRow; panel: Panel; setPanel: (p: Panel) => void; restore: ReturnType<typeof useAction>; locked: boolean }) {
  const mine = panel?.id === b.id ? panel.mode : null;
  const completed = b.status === "COMPLETED";
  const pastRetention = completed && b.retentionExpiresAt !== null && Date.parse(b.retentionExpiresAt) < Date.now();
  return (
    <Fragment>
      <tr className={mine ? "bg-zs-hover" : undefined}>
        <Td className="align-top">
          <Pill tone={runStatusTone(b.status)}>{humanize(b.status)}</Pill>
          <span className="mt-1 block text-xs text-zs-dim">{humanize(b.kind)} · <Mono title={b.id}>{shortId(b.id)}</Mono></span>
        </Td>
        <Td className="align-top">
          <When value={b.startedAt} />
          {b.durationMs !== null ? <span className="mt-1 block whitespace-nowrap text-xs text-zs-dim">Took {formatDuration(b.durationMs)}</span> : null}
        </Td>
        <Td className="align-top tabular-nums whitespace-nowrap">{b.sizeBytes ? formatBytes(b.sizeBytes) : "—"}</Td>
        <Td className="align-top">
          {completed ? <Pill tone={b.encrypted ? "ok" : "err"}>{b.encrypted ? "Encrypted" : "Not encrypted"}</Pill> : "—"}
          {b.checksumSha256 ? (
            <span className="mt-1 block whitespace-nowrap text-xs text-zs-dim">SHA-256 <Mono title={b.checksumSha256}>{b.checksumSha256.slice(0, 8)}…</Mono></span>
          ) : null}
        </Td>
        <Td className="align-top">
          {b.retentionExpiresAt ? formatDate(b.retentionExpiresAt) : "—"}
          {pastRetention ? <span className="mt-1 block"><Pill tone="warn">Past retain-until</Pill></span> : null}
        </Td>
        <Td className="whitespace-nowrap text-right align-top">
          <span className="inline-flex justify-end gap-1">
            <Button
              variant="ghost"
              className={mine === "history" ? "bg-zs-hover px-3 text-zs-text" : "px-3"}
              aria-expanded={mine === "history"}
              onClick={() => setPanel(mine === "history" ? null : { id: b.id, mode: "history" })}
            >
              History<span className="sr-only"> of restore tests for backup {shortId(b.id)}</span>
            </Button>
            <Button
              variant="ghost"
              className={mine === "restore" ? "bg-zs-hover px-3 text-zs-text" : "px-3"}
              aria-expanded={mine === "restore"}
              disabled={!completed || locked}
              title={completed ? undefined : "Only a completed backup can be restored."}
              onClick={() => setPanel(mine === "restore" ? null : { id: b.id, mode: "restore" })}
            >
              Restore test…<span className="sr-only"> for backup {shortId(b.id)}</span>
            </Button>
          </span>
        </Td>
      </tr>
      {b.errorSummary ? (
        <tr>
          <Td colSpan={6} className="bg-zs-inset/40">
            <RowBox>
              <span className="text-xs font-medium text-zs-err-t">Failure: </span>
              <span className="break-words text-xs text-zs-muted">{b.errorSummary}</span>
            </RowBox>
          </Td>
        </tr>
      ) : null}
      {mine === "history" ? (
        <tr><Td colSpan={6}><RowBox><RestoreHistory backupId={b.id} onStartTest={() => setPanel({ id: b.id, mode: "restore" })} /></RowBox></Td></tr>
      ) : null}
      {mine === "restore" ? (
        <tr>
          <Td colSpan={6}>
            <RowBox>
              <div className="zs-enter">
                <RestorePanel
                  backup={b}
                  action={restore}
                  onCancel={() => setPanel(null)}
                  onFinished={() => setPanel({ id: b.id, mode: "history" })}
                />
              </div>
            </RowBox>
          </Td>
        </tr>
      ) : null}
    </Fragment>
  );
}

// ---- restore test -------------------------------------------------------------

function RestorePanel({
  backup, action, onCancel, onFinished,
}: { backup: BackupRow; action: ReturnType<typeof useAction>; onCancel: () => void; onFinished: () => void }) {
  const [target, setTarget] = useState(defaultTarget);
  const [edited, setEdited] = useState(false);
  const error = targetError(target.trim());

  async function run(trimmed: string) {
    // As with backups, the API records a restore that failed and answers normally; surface that as an error.
    const ok = await action.run(async () => {
      const rec = await postJson<RestoreRow>(`/platform/backups/${encodeURIComponent(backup.id)}/restore`, {
        targetDatabase: trimmed,
        confirm: RESTORE_CONFIRMATION,
        isRestoreTest: true,
      });
      if (rec.status !== "COMPLETED") {
        throw new Error(`The restore finished as ${humanize(rec.status)}${rec.errorSummary ? `: ${rec.errorSummary}` : "."} The recovery database, if it was created, is still there to inspect.`);
      }
    }, `Restore test into ${trimmed} completed and every validation check passed. Audited as RESTORE_COMPLETED.`);
    if (ok) onFinished();
  }

  return (
    <ConfirmPanel
      key={backup.id}
      title={`Restore test: backup ${shortId(backup.id)} into a recovery database`}
      variant="primary"
      confirmLabel="Run restore test"
      requireText={RESTORE_CONFIRMATION}
      disabled={error !== null}
      busy={action.busy}
      error={action.error}
      onConfirm={() => { if (!error) void run(target.trim()); }}
      onCancel={() => { action.clear(); onCancel(); }}
    >
      <p>
        The backup's SHA-256 checksum is verified first. The restore then creates a <b className="text-zs-text">new</b> database with the name below and loads the dump into it, so
        production is never written to. The recovery database is left in place for you to inspect; drop it yourself when you are done. A name that already exists makes the restore fail.
      </p>
      <p className="mt-2">The request stays open until the restore and its validation checks finish — keep this page open.</p>
      <div className="mt-3">
        <Field label="Recovery database name" hint="Must end in _restore, _recovery or _dr." error={edited ? error : null}>
          <TextInput
            value={target}
            onChange={(e: ChangeEvent<HTMLInputElement>) => { setTarget(e.target.value); setEdited(true); }}
            autoComplete="off"
            spellCheck={false}
            className="font-mono"
          />
        </Field>
      </div>
    </ConfirmPanel>
  );
}

// ---- restore history ------------------------------------------------------------

function RestoreHistory({ backupId, onStartTest }: { backupId: string; onStartTest: () => void }) {
  const restores = useAdminData<{ items: RestoreRow[] }>(`/platform/backups/${encodeURIComponent(backupId)}/restores`);
  return (
    <div className="zs-enter py-1">
      <p className="mb-3 flex flex-wrap items-center justify-between gap-x-4 gap-y-1 text-xs font-medium text-zs-muted">
        <span>Restore tests for this backup</span>
        <Src>GET /platform/backups/:id/restores</Src>
      </p>
      <Section state={restores.state} bare onRetry={restores.reload} loading={<Skeleton className="h-20" />}>
        {({ items }) =>
          items.length === 0 ? (
            <EmptyBlock title="Never restore-tested" action={<Button onClick={onStartTest}>Restore test…</Button>}>A backup is only known to work once a restore test has passed.</EmptyBlock>
          ) : (
            <ul className="grid gap-3">
              {items.map((r) => <RestoreItem key={r.id} r={r} />)}
              <li className="text-xs text-zs-dim">The 20 most recent restores are listed.</li>
            </ul>
          )
        }
      </Section>
    </div>
  );
}

function RestoreItem({ r }: { r: RestoreRow }) {
  const took = r.completedAt ? Date.parse(r.completedAt) - Date.parse(r.startedAt) : null;
  return (
    <li className="rounded-lg border border-zs-line bg-zs-inset p-4">
      <p className="flex flex-wrap items-center gap-x-3 gap-y-2 text-[13px] text-zs-text">
        <Pill tone={runStatusTone(r.status)}>{humanize(r.status)}</Pill>
        <span>into <Mono className="text-zs-text">{r.targetDatabase}</Mono></span>
        {r.isRestoreTest ? <Pill>Restore test</Pill> : null}
        <span className="text-xs tabular-nums text-zs-dim"><When value={r.startedAt} />{took !== null && took >= 0 ? ` · took ${formatDuration(took)}` : ""}</span>
      </p>
      {r.errorSummary ? <p className="mt-2 break-words text-xs text-zs-err-t">{r.errorSummary}</p> : null}
      {r.validation ? (
        <ul className="mt-3 grid grid-cols-[repeat(auto-fit,minmax(min(260px,100%),1fr))] gap-x-6 gap-y-2">
          {CHECKS.map((c) => {
            const v = r.validation?.[c.key];
            return (
              <li key={c.key} className="flex items-start gap-2 text-xs">
                <Pill tone={v === true ? "ok" : v === false ? "err" : "neutral"}>{v === true ? "Passed" : v === false ? "Failed" : "Not run"}</Pill>
                <span className="min-w-0">
                  <span className="block font-medium text-zs-text">{c.label}</span>
                  <span className="block text-zs-dim">{c.detail}</span>
                </span>
              </li>
            );
          })}
        </ul>
      ) : (
        <p className="mt-2 text-xs text-zs-dim">No validation checks were recorded — the restore stopped before they ran.</p>
      )}
    </li>
  );
}
