"use client";

import { useState } from "react";
import Link from "next/link";
import "./freecheck.css";

/**
 * Free-check home — the public face of ZeroSweep for signed-out visitors
 * (owner order 2026-11-21: "replace ZeroSweep page with this", with a
 * backup of the replaced page taken first). This is the SiteGuard free
 * check — since the 2026-11-21 merge it is ZeroSweep's own Free Scan:
 * the engine serves /api/scan, /scan and /poc on this same domain. The
 * result card starts BLANK (owner order 2026-11-21: "this should be
 * blank, only get filled with details of scan") and fills with the REAL
 * scan result — no sample data anywhere. The full report + PoC stay
 * behind the classic /scan POST; the deep scan stays inside ZeroSweep
 * (sign up -> /invite). The previous v7 landing (LandingPage.tsx) is
 * kept in the repo and in the 2026-11-21 backup snapshot; restoring it
 * is a one-line change in app/page.tsx.
 */
// Merged (owner order 2026-11-21): SiteGuard is now ZeroSweep's Free
// Scan — its engine serves these paths on THIS domain, so every call
// below is same-origin. There is no SiteGuard domain anymore.

const GRADE_COLORS: Record<string, string> = {
  A: "#22a06b", B: "#65a30d", C: "#ca8a04", D: "#ea580c", F: "#dc2626",
};
const SEV_CLASS: Record<string, string> = {
  high: "crit", medium: "warn", low: "soft", info: "soft",
};

type Finding = { title: string; key: string; severity: string; label: string };
type ScanResult = {
  url: string; score: number; grade: string; complete: boolean;
  skipped: number; na: number; total: number; passed: number; failed: number;
  findings: Finding[];
};

export function FreeCheckPage() {
  const [url, setUrl] = useState("");
  const [phase, setPhase] = useState<"idle" | "scanning" | "done" | "error">("idle");
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState("");

  const runScan = async (target: string) => {
    const u = target.trim();
    if (!u) {
      setError("Please enter a website address.");
      setPhase("error");
      return;
    }
    setPhase("scanning");
    setError("");
    try {
      const body = new URLSearchParams();
      body.set("url", u);
      const r = await fetch("/api/scan", { method: "POST", body });
      const j = await r.json();
      if (!r.ok) throw new Error(j.error || "Scan failed.");
      setResult(j as ScanResult);
      setPhase("done");
    } catch (e) {
      setError(e instanceof Error ? e.message
        : "Could not scan that site — check the address and try again.");
      setPhase("error");
    }
  };

  return (
    <div className="fc">
      <header className="topbar">
        <Link className="logo" href="/">
          <img src="/zerosweep-logo.png" alt="" width={30} height={30} />
          ZeroSweep
        </Link>
        <span className="spacer" />
        <Link className="signin" href="/login">Sign in</Link>
        <Link className="btn-dark" href="/invite">Sign up</Link>
      </header>

      <div className="wrap">
        <div className="intro">
          <div className="kicker">FREE SCAN · BY ZEROSWEEP</div>
          <h1>
            Check any website.
            <br />
            <em>Completely free.</em>
          </h1>
          <p className="sub">
            40+ surface checks on any public website. No account, no ownership
            proof — results in about a minute, right here.
          </p>
          <form
            className="scanbar"
            action="/scan"
            method="post"
            onSubmit={(e) => { e.preventDefault(); runScan(url); }}
          >
            <input
              name="url"
              placeholder="yourwebsite.com"
              autoComplete="off"
              autoCapitalize="off"
              spellCheck={false}
              aria-label="Website address"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />
            <button type="submit" disabled={phase === "scanning"}>
              {phase === "scanning" ? "Scanning…" : "Scan free"}
            </button>
          </form>
          <div className="chips">
            <span>Try one:</span>
            <button type="button" onClick={() => { setUrl("example.com"); runScan("example.com"); }}>example.com</button>
            <button type="button" onClick={() => { setUrl("github.com"); runScan("github.com"); }}>github.com</button>
            <button type="button" onClick={() => { setUrl("wikipedia.org"); runScan("wikipedia.org"); }}>wikipedia.org</button>
          </div>
          {phase === "scanning" && (
            <div className="spin">
              <div className="bar"><i /></div>
              <p>$ siteguard scan --target … probing 40+ checks, about 30 seconds</p>
            </div>
          )}
          <div className="micro">
            <span className="seg">PASSIVE ONLY</span><span className="sep">·</span><span className="seg">SSRF-GUARDED</span><span className="sep">·</span><span className="seg">10 SCANS/HR PER IP</span>
            <br />
            <span className="seg">SCORE 0–100</span><span className="sep">·</span><span className="seg">GRADE A–F</span>
          </div>
          <div className="stats">
            <div className="stat"><div className="n">40+</div><div className="l">CHECKS</div></div>
            <div className="stat"><div className="n">~1 min</div><div className="l">PER SCAN</div></div>
            <div className="stat"><div className="n">8</div><div className="l">SCAN TYPES</div></div>
          </div>
        </div>

        <div className="card" aria-live="polite">
          <div className="sample-head">
            <span className="t">SCAN RESULT</span>
            {phase === "done" && result && <span className="u">{result.url}</span>}
            {phase === "done" && <span className="chip-dark">SURFACE ONLY</span>}
          </div>

          {phase === "idle" && (
            <>
              <div className="score-row">
                <div className="score-block">
                  <div className="score-line">
                    <span className="score-num">0</span>
                    <span className="grade">Grade –</span>
                  </div>
                  <div className="score-cap">/ 100 security score</div>
                  <div className="score-cap">Run a scan above and the real result fills this card.</div>
                </div>
              </div>
              <div className="rc-stats">
                <div><div className="n">0</div><div className="l">PASSED</div></div>
                <div><div className="n">0</div><div className="l">NEED ATTENTION</div></div>
                <div><div className="n">0</div><div className="l">SKIPPED</div></div>
                <div><div className="n">40+</div><div className="l">CHECKS TOTAL</div></div>
              </div>
              {[0, 1, 2].map((i) => (
                <div key={i} className={i === 0 ? "finding first" : "finding"}>
                  <div className="f-name">
                    —
                    <small>—</small>
                  </div>
                  <span className="chip soft">—</span>
                </div>
              ))}
            </>
          )}
          {phase === "scanning" && (
            <div className="rc-empty">Scanning {url} — probing 40+ checks…</div>
          )}
          {phase === "error" && <div className="rc-error" role="alert">{error}</div>}

          {phase === "done" && result && (
            <>
              <div className="score-row">
                <div className="score-block">
                  <div className="score-line">
                    <span className="score-num" style={{ color: GRADE_COLORS[result.grade] || "#0b0b0c" }}>{result.score}</span>
                    <span className="grade">Grade {result.grade}</span>
                  </div>
                  <div className="score-cap">/ 100 security score</div>
                  {!result.complete && (
                    <div className="score-cap">partial scan, {result.skipped} checks skipped</div>
                  )}
                  {result.complete && result.na > 0 && (
                    <div className="score-cap">full scan · {result.na} checks don&rsquo;t apply to this site</div>
                  )}
                </div>
              </div>
              <div className="rc-stats">
                <div><div className="n">{result.passed}</div><div className="l">PASSED</div></div>
                <div><div className="n">{result.failed}</div><div className="l">NEED ATTENTION</div></div>
                <div><div className="n">{result.skipped}</div><div className="l">SKIPPED</div></div>
                <div><div className="n">{result.total}</div><div className="l">CHECKS TOTAL</div></div>
              </div>
              {result.findings.length === 0 && (
                <div className="finding first">
                  <div className="f-name">No problems found in the surface checks.</div>
                </div>
              )}
              {result.findings.map((f, i) => (
                <div key={f.key} className={i === 0 ? "finding first" : "finding"}>
                  <div className="f-name">
                    {f.title}
                    <small>{f.key}</small>
                  </div>
                  <span className={`chip ${SEV_CLASS[f.severity] || "soft"}`}>{f.label}</span>
                </div>
              ))}
            </>
          )}
        </div>
      </div>

      <div className="deep">
        <div className="kicker">Deep scan · Invite only</div>
        <h2>This was only the surface.</h2>
        {phase === "done" && result ? (
          <p>
            You just saw what a free look from the outside finds on{" "}
            <b>{result.url}</b> — {result.findings.length} issue
            {result.findings.length === 1 ? "" : "s"}, nothing touched, nothing
            tested. The deep scan is allowed to knock: <b>logins, APIs,
            uploads, injection points, forgotten subdomains.</b> It runs
            the full deep suite, and every finding comes with proof it is real.
          </p>
        ) : (
          <p>
            The free scan looks from the outside — nothing touched, nothing
            tested. The deep scan is allowed to knock: <b>logins, APIs,
            uploads, injection points, forgotten subdomains.</b> It runs
            the full deep suite, and every finding comes with proof it is real.
          </p>
        )}
        <div className="ticks">
          <div className="tick"><span className="box">✓</span><span><b>Proof, not warnings</b> — each deep finding ships a working proof of concept</span></div>
          <div className="tick"><span className="box">✓</span><span><b>The blind spots get covered</b> — the test categories this free scan is not allowed to run</span></div>
          <div className="tick"><span className="box">✓</span><span><b>Reviewed by hand</b> — deep scans run only on a site you verify as yours</span></div>
        </div>
        <Link className="btn-dark" href="/invite">Get the deep scan</Link>
        <div className="small">Invite-only · Paid · Your free result stays yours either way</div>
      </div>

      <footer className="foot">
        Free Scan by ZeroSweep · Deep scans run only on verified, approved targets
      </footer>
    </div>
  );
}
