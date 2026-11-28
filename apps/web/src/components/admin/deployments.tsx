"use client";

import { useState, type ChangeEvent, type FormEvent } from "react";
import { humanize, shortCommit } from "./format";
import { Button, Callout, Card, CardHead, Field, Mono, Pill, Src, TableWrap, Td, TextArea, TextInput, Th, When } from "./primitives";
import { EmptyBlock, Section, Skeleton } from "./states";
import { runStatusTone } from "./tones";
import type { DeploymentRecord } from "./types";
import { postJson, useAction, type LoadState } from "./use-admin-data";

export function DeploymentsCard({
  state, onRetry, environment, onRecorded,
}: { state: LoadState<{ items: DeploymentRecord[] }>; onRetry: () => void; environment?: string; onRecorded: () => void }) {
  const [formOpen, setFormOpen] = useState(false);
  const action = useAction();
  return (
    <Card padded={false} labelledBy="h-deploy">
      <CardHead
        className="p-5 pb-4"
        id="h-deploy"
        title="Deployments"
        sub="Operator-recorded evidence of what was released and when. Nothing here is detected automatically."
        right={
          <>
            <Src>GET /platform/deployments</Src>
            <Button aria-expanded={formOpen} aria-controls={formOpen ? "deploy-form" : undefined} onClick={() => { action.clear(); setFormOpen((v) => !v); }}>
              {formOpen ? "Close form" : "Record deployment…"}
            </Button>
          </>
        }
      />
      {action.notice ? <div className="px-5 pb-4"><Callout tone="ok">{action.notice} Recorded in the audit log.</Callout></div> : null}
      {formOpen ? (
        <div id="deploy-form" className="zs-enter px-5 pb-5">
          <RecordDeploymentForm
            environment={environment}
            action={action}
            onCancel={() => { action.clear(); setFormOpen(false); }}
            onDone={() => { setFormOpen(false); onRecorded(); }}
          />
        </div>
      ) : null}
      <Section
        state={state}
        bare
        inset
        onRetry={onRetry}
        loading={<Skeleton className="h-[160px]" />}
      >
        {({ items }) =>
          items.length === 0 ? (
            <div className="px-5 pb-5">
              <EmptyBlock title="No deployments recorded" action={<Button onClick={() => { action.clear(); setFormOpen(true); }}>Record deployment…</Button>}>Record one after each production release so this page can show what is running and since when.</EmptyBlock>
            </div>
          ) : (
            <TableWrap label="Recorded deployments" minWidth={760}>
              <thead>
                <tr><Th>Version</Th><Th>Commit</Th><Th>Environment</Th><Th>Status</Th><Th>Migration</Th><Th>Recorded</Th></tr>
              </thead>
              <tbody>
                {items.map((d) => (
                  <tr key={d.id}>
                    <Td>
                      <Mono className="text-zs-text">{d.version}</Mono>
                      {d.notes ? <span className="mt-1 block max-w-xs text-xs text-zs-dim">{d.notes}</span> : null}
                    </Td>
                    <Td><Mono title={d.commit}>{shortCommit(d.commit)}</Mono></Td>
                    <Td>{d.environment}</Td>
                    <Td><Pill tone={runStatusTone(d.status)}>{humanize(d.status)}</Pill></Td>
                    <Td>{d.migrationVersion ? <Mono>{d.migrationVersion}</Mono> : "—"}</Td>
                    <Td><When value={d.startedAt} /></Td>
                  </tr>
                ))}
              </tbody>
            </TableWrap>
          )
        }
      </Section>
    </Card>
  );
}

const COMMIT_SHA = /^[0-9a-f]{7,64}$/i;

function RecordDeploymentForm({
  environment, action, onCancel, onDone,
}: { environment?: string; action: ReturnType<typeof useAction>; onCancel: () => void; onDone: () => void }) {
  const [f, setF] = useState({ version: "", commit: "", environment: "", build: "", migrationVersion: "", notes: "", rollback: false });
  const [submitted, setSubmitted] = useState(false);
  const text = (k: "version" | "commit" | "environment" | "build" | "migrationVersion") =>
    (e: ChangeEvent<HTMLInputElement>) => setF((p) => ({ ...p, [k]: e.target.value }));

  const versionError = f.version.trim() ? null : "Enter the release version.";
  const commitError = COMMIT_SHA.test(f.commit.trim()) ? null : "Enter the git commit SHA: 7 to 64 hexadecimal characters.";

  async function submit(e: FormEvent) {
    e.preventDefault();
    setSubmitted(true);
    if (versionError || commitError) return;
    // Send only what was filled in: an empty string would be taken as a value (an empty environment fails validation).
    const body: Record<string, unknown> = { version: f.version.trim(), commit: f.commit.trim() };
    for (const k of ["environment", "build", "migrationVersion", "notes"] as const) {
      if (f[k].trim()) body[k] = f[k].trim();
    }
    if (f.rollback) body.rollback = true;
    const ok = await action.run(() => postJson("/platform/deployments", body), f.rollback ? "Rollback recorded." : "Deployment recorded.");
    if (ok) onDone();
  }

  return (
    <form onSubmit={submit} aria-label="Record a deployment" noValidate className="grid gap-4 rounded-lg border border-zs-line bg-zs-inset p-4">
      <div className="grid grid-cols-[repeat(auto-fit,minmax(min(240px,100%),1fr))] gap-4">
        <Field label="Version" error={submitted ? versionError : null}>
          <TextInput value={f.version} onChange={text("version")} autoComplete="off" required aria-invalid={submitted && versionError ? true : undefined} placeholder="1.4.0" />
        </Field>
        <Field label="Commit SHA" error={submitted ? commitError : null}>
          <TextInput value={f.commit} onChange={text("commit")} autoComplete="off" spellCheck={false} required className="font-mono" aria-invalid={submitted && commitError ? true : undefined} placeholder="7c1e9a4" />
        </Field>
        <Field label="Environment" hint={environment ? `Left blank, this is recorded as “${environment}”.` : "Left blank, the server's own environment is used."}>
          <TextInput value={f.environment} onChange={text("environment")} autoComplete="off" />
        </Field>
        <Field label="Build" hint="Optional">
          <TextInput value={f.build} onChange={text("build")} autoComplete="off" />
        </Field>
        <Field label="Migration version" hint="Optional">
          <TextInput value={f.migrationVersion} onChange={text("migrationVersion")} autoComplete="off" spellCheck={false} className="font-mono" />
        </Field>
      </div>
      <Field label="Notes" hint="Optional">
        <TextArea value={f.notes} onChange={(e) => setF((p) => ({ ...p, notes: e.target.value }))} rows={2} maxLength={500} />
      </Field>
      <label className="flex min-h-10 items-center gap-3 text-[13px] text-zs-muted [@media(pointer:coarse)]:min-h-11">
        <input
          type="checkbox"
          checked={f.rollback}
          onChange={(e) => setF((p) => ({ ...p, rollback: e.target.checked }))}
          className="size-4 accent-[rgb(var(--zs-accent))]"
        />
        This is a rollback
      </label>
      {action.error ? <Callout tone="err">{action.error}</Callout> : null}
      <div className="flex flex-wrap items-center gap-2">
        <Button type="submit" variant="primary" busy={action.busy}>{f.rollback ? "Record rollback" : "Record deployment"}</Button>
        <Button variant="ghost" onClick={onCancel} disabled={action.busy}>Cancel</Button>
      </div>
    </form>
  );
}
