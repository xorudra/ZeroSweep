"use client";

import { useState, type ReactNode } from "react";
import { ConfirmPanel } from "./confirm-panel";
import { CAPABILITY_NOTE, ENFORCEMENT_NOTE, MAINTENANCE_EFFECT, SWITCH_INFO, auditAction } from "./control-info";
import { formatRelative } from "./format";
import { Button, Callout, Card, CardHead, Pill, Src, type Tone } from "./primitives";
import { KILL_SWITCHES, type ControlState, type KillSwitchName } from "./types";
import { postJson, useAction } from "./use-admin-data";

/**
 * Maintenance mode and the four kill switches. Turning a control ON needs a
 * typed confirmation (and, for kill switches, a reason); turning it OFF is
 * one click. Both send `confirm: true` — the API refuses a change without
 * it — and both are audited. What each control really stops is stated per
 * row from control-info.ts, so the screen never overstates enforcement.
 */

type Pending = { kind: "maintenance" } | { kind: "switch"; name: KillSwitchName };

const ENFORCED: { tone: Tone; text: string } = { tone: "ok", text: "Enforced" };
const NOT_ENFORCED: { tone: Tone; text: string } = { tone: "warn", text: "Not enforced yet" };
const SCAN_ONLY: { tone: Tone; text: string } = { tone: "warn", text: "Scan starts only" };

export function OperatorControls({ control, onChanged }: { control: ControlState; onChanged: () => void }) {
  const [pending, setPending] = useState<Pending | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const action = useAction();

  async function apply(key: string, call: () => Promise<unknown>, success: string) {
    setBusyKey(key);
    const ok = await action.run(call, success);
    setBusyKey(null);
    if (ok) { setPending(null); onChanged(); }
  }
  const setMaintenance = (enabled: boolean, message?: string) =>
    apply(
      "MAINTENANCE",
      () => postJson("/platform/control/maintenance", { enabled, ...(enabled && message ? { message } : {}), confirm: true }),
      enabled ? "Maintenance mode is on." : "Maintenance mode is off.",
    );
  const setKillSwitch = (name: KillSwitchName, enabled: boolean, reason?: string) =>
    apply(
      name,
      () => postJson("/platform/control/kill-switch", { switch: name, enabled, ...(enabled && reason ? { reason } : {}), confirm: true }),
      `The ${SWITCH_INFO[name].label.toLowerCase()} switch is ${enabled ? "on" : "off"}.`,
    );

  const open = (p: Pending) => { action.clear(); setPending(p); };
  const close = () => { action.clear(); setPending(null); };
  const locked = action.busy;

  const maintOpen = pending?.kind === "maintenance" && !control.maintenanceMode;

  return (
    <Card highlight labelledBy="h-controls">
      <CardHead
        id="h-controls"
        title="Operator controls"
        sub="Reads, health and this admin plane are never switched off. Every change is audited and needs a platform administrator."
        right={<Src>POST /platform/control/maintenance · /kill-switch</Src>}
      />
      <Callout tone="warn" title="What these controls actually stop" className="mt-4">{ENFORCEMENT_NOTE}</Callout>
      {action.notice ? <Callout tone="ok" className="mt-3">{action.notice} Recorded in the audit log.</Callout> : null}
      {action.error && pending === null ? <Callout tone="err" className="mt-3">{action.error}</Callout> : null}

      <ul className="mt-2">
        <ControlRow
          title="Maintenance mode"
          code="MAINTENANCE"
          effect={MAINTENANCE_EFFECT}
          enforcement={SCAN_ONLY}
          on={control.maintenanceMode}
          meta={control.maintenanceMode ? (control.maintenanceMessage ? `Message: “${control.maintenanceMessage}”` : "No message set.") : null}
          caution={control.maintenanceMode ? "On. Only new scan starts are refused; everything else carries on." : null}
          busy={busyKey === "MAINTENANCE"}
          locked={locked}
          panelOpen={maintOpen}
          onEnable={() => open({ kind: "maintenance" })}
          onDisable={() => setMaintenance(false)}
        >
          {maintOpen ? (
            <ConfirmPanel
              key="maintenance"
              title="Turn on maintenance mode?"
              confirmLabel="Turn on maintenance mode"
              requireText="MAINTENANCE"
              reason={{ label: "Message (optional)", minLength: 0, optional: true, hint: "Shown in the refusal when a scan start is blocked, and recorded in the audit log." }}
              busy={busyKey === "MAINTENANCE"}
              error={action.error}
              onConfirm={({ reason }) => setMaintenance(true, reason || undefined)}
              onCancel={close}
            >
              <p>New scan starts are refused until you turn this off. AI requests, integration sync and report jobs do not check maintenance mode yet, so they keep running.</p>
              <AuditLine target="MAINTENANCE" />
            </ConfirmPanel>
          ) : null}
        </ControlRow>

        {KILL_SWITCHES.map((name) => {
          const info = SWITCH_INFO[name];
          const state = control.killSwitches[name];
          const on = state?.enabled === true;
          const panelOpen = pending?.kind === "switch" && pending.name === name && !on;
          return (
            <ControlRow
              key={name}
              title={info.label}
              code={name}
              effect={info.effect}
              enforcement={info.enforced ? ENFORCED : NOT_ENFORCED}
              on={on}
              meta={on ? `${state?.reason ? `Reason: ${state.reason}` : "No reason recorded"}${state?.setAt ? ` · set ${formatRelative(state.setAt)}` : ""}` : null}
              caution={on && !info.enforced ? `On, but nothing checks this switch yet — ${info.work} keep running.` : null}
              busy={busyKey === name}
              locked={locked}
              panelOpen={panelOpen}
              onEnable={() => open({ kind: "switch", name })}
              onDisable={() => setKillSwitch(name, false)}
            >
              {panelOpen ? (
                <ConfirmPanel
                  key={name}
                  title={`Turn on the “${info.label}” switch?`}
                  confirmLabel="Turn on switch"
                  requireText={name}
                  reason={{ label: "Reason", minLength: 5 }}
                  busy={busyKey === name}
                  error={action.error}
                  onConfirm={({ reason }) => setKillSwitch(name, true, reason)}
                  onCancel={close}
                >
                  <p>
                    {info.enforced
                      ? "New scan starts are refused, and logged as policy denials, until you turn this off. Scans that are already running are not stopped."
                      : `Nothing in the API checks this switch yet, so ${info.work} will keep running. Turning it on only records the decision.`}
                  </p>
                  <p className="mt-2">{CAPABILITY_NOTE}</p>
                  <AuditLine target={name} />
                </ConfirmPanel>
              ) : null}
            </ControlRow>
          );
        })}
      </ul>
      <p className="mt-3 text-xs leading-relaxed text-zs-dim">
        Turning a control on asks you to type its name; turning it off is one click. Both are audited.
      </p>
    </Card>
  );
}

function AuditLine({ target }: { target: KillSwitchName | "MAINTENANCE" }) {
  const a = auditAction(target, true);
  return (
    <p className="mt-2 text-xs text-zs-dim">
      Audited as <Src>{a.code}</Src>{a.switchInMetadata ? " with the switch name in the metadata" : ""}.
    </p>
  );
}

function ControlRow({
  title, code, effect, enforcement, on, meta, caution, busy, locked, panelOpen, onEnable, onDisable, children,
}: {
  title: string; code: string; effect: string; enforcement: { tone: Tone; text: string };
  on: boolean; meta: string | null; caution: string | null; busy: boolean; locked: boolean; panelOpen: boolean;
  onEnable: () => void; onDisable: () => void; children?: ReactNode;
}) {
  return (
    <li className="border-b border-zs-line2 py-4 last:border-b-0 last:pb-0">
      <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-3">
        <div className="min-w-0 flex-1 basis-[260px]">
          <p className="flex flex-wrap items-center gap-2 text-[13px] font-medium text-zs-text">
            {title}<Src>{code}</Src><Pill tone={enforcement.tone}>{enforcement.text}</Pill>
          </p>
          <p className="mt-1 max-w-2xl text-xs leading-relaxed text-zs-dim">{effect}</p>
          {meta ? <p className="mt-2 text-xs text-zs-muted">{meta}</p> : null}
          {caution ? <p className="mt-1 text-xs font-medium text-zs-warn">{caution}</p> : null}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Pill tone={on ? "warn" : "neutral"}>{on ? "ON" : "OFF"}</Pill>
          {on ? (
            <Button busy={busy} disabled={locked} onClick={onDisable}>Turn off<span className="sr-only"> {title}</span></Button>
          ) : (
            <Button disabled={locked} aria-expanded={panelOpen} onClick={onEnable}>Turn on…<span className="sr-only"> {title}</span></Button>
          )}
        </div>
      </div>
      {children ? <div className="zs-enter mt-3">{children}</div> : null}
    </li>
  );
}
