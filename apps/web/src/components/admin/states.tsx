import type { ReactNode } from "react";
import { cn } from "@/lib/utils";
import { Button, Callout, Card } from "./primitives";
import type { LoadState } from "./use-admin-data";

/**
 * The four honest states every admin section can be in. Nothing here
 * shows a number: loading shows placeholders, a failure says so and
 * offers a retry, and "forbidden" explains what actually grants access.
 */

export function Skeleton({ className = "h-24" }: { className?: string }) {
  return <div aria-hidden="true" className={cn("zs-sk", className)} />;
}

export function LoadingBlock({ label = "Loading", rows = 3 }: { label?: string; rows?: number }) {
  return (
    <div role="status" aria-live="polite" className="grid gap-3">
      <span className="sr-only">{label}…</span>
      {Array.from({ length: rows }, (_, i) => <Skeleton key={i} className="h-10" />)}
    </div>
  );
}

export function ErrorBlock({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <Callout tone="err" title="This section could not be loaded">
      <p>{message}</p>
      {onRetry ? <Button variant="secondary" className="mt-3" onClick={onRetry}>Retry</Button> : null}
    </Callout>
  );
}

/**
 * 403 from a /platform/* endpoint. The copy is deliberate: platform access
 * is the deployment-level `isPlatformAdmin` flag — an organization OWNER or
 * ADMIN role grants none of it, so telling people to "get a role" would
 * send them to the wrong place.
 */
export function ForbiddenBlock() {
  return (
    <Callout tone="warn" title="The platform admin plane is closed to this account">
      <p>
        These screens need a <b className="font-medium text-zs-text">platform administrator</b> account — a deployment-level
        flag set by whoever operates this installation (<span className="font-mono text-[12px]">PRODUCT_PLATFORM_ADMIN_EMAILS</span>). Organization
        roles, OWNER included, do not grant it. Nothing was loaded and nothing was changed.
      </p>
    </Callout>
  );
}

/** An empty state names one next step: `action` is that step, a button the operator can press right here. */
export function EmptyBlock({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="rounded-lg border border-dashed border-zs-line px-4 py-8 text-center">
      <p className="text-[13px] font-medium text-zs-muted">{title}</p>
      {children ? <p className="mx-auto mt-1 max-w-md text-xs leading-relaxed text-zs-dim">{children}</p> : null}
      {action ? <div className="mt-4 flex justify-center">{action}</div> : null}
    </div>
  );
}

/**
 * Renders a section from its load state: placeholders while loading, the
 * matching honest block on failure, `children(data)` when ready.
 */
export function Section<T>({
  state, onRetry, loading, children, bare = false, inset = false,
}: {
  state: LoadState<T>; onRetry?: () => void; loading?: ReactNode; children: (data: T) => ReactNode;
  /** Render the non-ready body without its own Card (the caller already supplies one). */
  bare?: boolean;
  /** With `bare`: pad the non-ready body to the card's gutter (ready content decides its own padding). */
  inset?: boolean;
}) {
  if (state.status === "ready") return <>{children(state.data)}</>;
  const body =
    state.status === "loading" ? (loading ?? <LoadingBlock />)
    : state.status === "forbidden" ? <ForbiddenBlock />
    : <ErrorBlock message={state.message} onRetry={onRetry} />;
  if (!bare) return <Card>{body}</Card>;
  return inset ? <div className="px-5 pb-5">{body}</div> : <>{body}</>;
}
