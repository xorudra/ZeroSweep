"use client";

import { useState, type FormEvent, type ReactNode } from "react";
import { cn } from "@/lib/utils";
import { Button, Callout, Field, TextArea, TextInput } from "./primitives";

/**
 * Inline confirmation for consequential actions. Not a modal: it opens
 * where the action was triggered, says exactly what will happen, and keeps
 * the confirm button disabled until the operator has done what the action
 * requires — a typed phrase (restores) and/or a reason (kill switches).
 *
 * Render it inside a wrapper that carries `zs-enter` (admin.css), so it fades in when it opens. The class is on the
 * wrapper, not on the form, because a caller may re-key the panel while it is open and that must not replay the fade.
 */
export function ConfirmPanel({
  title, children, confirmLabel, variant = "danger", requireText, reason, busy = false, disabled = false, error, onConfirm, onCancel,
}: {
  title: string;
  children?: ReactNode;
  confirmLabel: string;
  variant?: "danger" | "primary";
  /** The exact phrase the operator must type before the action is enabled. */
  requireText?: string;
  /** A free-text reason, required unless `optional`. */
  reason?: { label: string; minLength: number; optional?: boolean; hint?: string };
  busy?: boolean;
  /** An extra precondition the caller owns (a field it validates itself) is not met yet. */
  disabled?: boolean;
  error?: string | null;
  onConfirm: (input: { reason: string }) => void;
  onCancel: () => void;
}) {
  const [typed, setTyped] = useState("");
  const [why, setWhy] = useState("");
  const reasonOk = !reason || reason.optional === true || why.trim().length >= reason.minLength;
  const textOk = !requireText || typed === requireText;

  function submit(e: FormEvent) {
    e.preventDefault();
    if (reasonOk && textOk && !disabled && !busy) onConfirm({ reason: why.trim() });
  }

  return (
    <form
      onSubmit={submit}
      aria-label={title}
      className={cn("grid gap-3 rounded-lg border bg-zs-inset p-4", variant === "danger" ? "border-zs-err/40" : "border-zs-ctl")}
    >
      <p className="text-[13px] font-medium text-zs-text">{title}</p>
      {children ? <div className="text-[13px] leading-relaxed text-zs-muted">{children}</div> : null}
      {reason ? (
        <Field label={reason.label} hint={reason.hint ?? (reason.optional ? "Optional — recorded in the audit log." : `At least ${reason.minLength} characters — recorded in the audit log.`)}>
          <TextArea value={why} onChange={(e) => setWhy(e.target.value)} maxLength={500} rows={2} />
        </Field>
      ) : null}
      {requireText ? (
        <Field label={`Type ${requireText} to confirm`}>
          <TextInput value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} className="font-mono" />
        </Field>
      ) : null}
      {error ? <Callout tone="err">{error}</Callout> : null}
      <div className="flex flex-wrap items-center gap-2">
        <Button type="submit" variant={variant === "danger" ? "danger" : "primary"} busy={busy} disabled={!reasonOk || !textOk || disabled}>
          {confirmLabel}
        </Button>
        <Button variant="ghost" onClick={onCancel} disabled={busy}>Cancel</Button>
      </div>
    </form>
  );
}
