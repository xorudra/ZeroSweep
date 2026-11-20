"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, apiFetch } from "@/lib/api-client";

/**
 * Data loading for admin screens. Every screen section owns its own load
 * state, so one failing endpoint degrades that section instead of blanking
 * the page, and an answer is never invented while a request is in flight.
 *
 *  - "forbidden": the API said 403 — this account is not a platform
 *    administrator (organization roles, OWNER included, grant no platform
 *    access). Not retried: asking again cannot change the answer.
 *  - "error": a transport/server failure. Retried a couple of times with a
 *    short back-off (free-tier hosts need a moment to wake up), then shown
 *    with a Retry control.
 */
export type LoadState<T> =
  | { status: "loading" }
  | { status: "ready"; data: T }
  | { status: "forbidden"; message: string }
  | { status: "error"; message: string };

const RETRY_DELAYS_MS = [0, 1500, 3500];

/** Client errors are answers; only network failures and 5xx are worth retrying. */
function isRetryable(error: unknown): boolean {
  return !(error instanceof ApiError) || error.status >= 500;
}

export function useAdminData<T>(path: string | null): { state: LoadState<T>; reload: () => void } {
  const [state, setState] = useState<LoadState<T>>({ status: "loading" });
  const [nonce, setNonce] = useState(0);
  const reload = useCallback(() => setNonce((n) => n + 1), []);
  const lastPath = useRef<string | null>(null);

  useEffect(() => {
    if (path === null) return;
    let live = true;
    // Keep showing the last good data while a RELOAD runs; a first load or
    // a different path (another organization, say) starts from "loading" so
    // one path's data is never shown under another's heading.
    const pathChanged = lastPath.current !== path;
    lastPath.current = path;
    setState((s) => (s.status === "ready" && !pathChanged ? s : { status: "loading" }));
    (async () => {
      let lastError: unknown;
      for (const delay of RETRY_DELAYS_MS) {
        if (delay) await new Promise((r) => setTimeout(r, delay));
        if (!live) return;
        try {
          const data = await apiFetch<T>(path);
          if (live) setState({ status: "ready", data });
          return;
        } catch (e) {
          lastError = e;
          if (!isRetryable(e)) break;
        }
      }
      if (!live) return;
      if (lastError instanceof ApiError && lastError.status === 403) {
        setState({ status: "forbidden", message: lastError.message });
      } else {
        setState({ status: "error", message: lastError instanceof Error ? lastError.message : "Request failed." });
      }
    })();
    return () => { live = false; };
  }, [path, nonce]);

  return { state, reload };
}

/**
 * One state-changing call at a time, with an honest outcome. `run` resolves
 * true when the call succeeded, so callers can close a form or reload.
 */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const alive = useRef(true);
  // Re-arm on every mount: React 18 StrictMode (on in next.config.js) mounts,
  // unmounts and re-mounts effects in development, and a flag only ever set to
  // false would leave every action looking busy forever.
  useEffect(() => {
    alive.current = true;
    return () => { alive.current = false; };
  }, []);

  const run = useCallback(async (call: () => Promise<unknown>, success: string): Promise<boolean> => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await call();
      if (alive.current) setNotice(success);
      return true;
    } catch (e) {
      if (alive.current) setError(e instanceof Error ? e.message : "The request failed.");
      return false;
    } finally {
      if (alive.current) setBusy(false);
    }
  }, []);

  const clear = useCallback(() => { setError(null); setNotice(null); }, []);
  return { busy, error, notice, run, clear };
}

/** JSON POST helper shared by the screens. */
export function postJson<T = unknown>(path: string, body: unknown = {}): Promise<T> {
  return apiFetch<T>(path, { method: "POST", body: JSON.stringify(body) });
}

export function patchJson<T = unknown>(path: string, body: unknown = {}): Promise<T> {
  return apiFetch<T>(path, { method: "PATCH", body: JSON.stringify(body) });
}
