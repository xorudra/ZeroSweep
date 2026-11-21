"use client";

import { useRef, useState } from "react";
import Link from "next/link";
import "./freecheck.css";

/**
 * Free-check home — the public face of ZeroSweep for signed-out visitors
 * (owner order 2026-11-21: "replace ZeroSweep page with this", with a
 * backup of the replaced page taken first). This is the SiteGuard free
 * check wearing ZeroSweep's look: the scan form posts to SiteGuard's
 * /scan endpoint, which runs the 39 passive checks and returns the
 * report on SiteGuard's domain. The deep scan stays inside ZeroSweep
 * (sign up -> /invite). The previous v7 landing (LandingPage.tsx) is
 * kept in the repo and in the 2026-11-21 backup snapshot; restoring it
 * is a one-line change in app/page.tsx.
 *
 * The sample card is illustrative UI, labelled SAMPLE RESULT — it is
 * not live data, same honesty rule as the old landing's cards.
 */
const SITEGUARD_SCAN = "https://siteguardapp.duckdns.org/scan";

const SAMPLE_FINDINGS = [
  { name: "Database readable by the public", id: "db.public-access · Database", chip: "Fix now", kind: "crit" },
  { name: "Privacy policy page missing", id: "legal.privacy-missing · Legal", chip: "Should fix", kind: "warn" },
  { name: "Missing CSP header", id: "headers.csp · Headers", chip: "Medium", kind: "soft" },
  { name: "TLS 1.0 still enabled", id: "tls.versions · TLS", chip: "Low", kind: "soft" },
  { name: "Admin key leaked in page source", id: "keys.leaked · Keys", chip: "Fix now", kind: "crit" },
  { name: "Cookies missing Secure flag", id: "cookies.secure · Cookies", chip: "Medium", kind: "soft" },
] as const;

export function FreeCheckPage() {
  const [url, setUrl] = useState("");
  const [scanning, setScanning] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);

  const tryOne = (u: string) => {
    setUrl(u);
    formRef.current?.requestSubmit();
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
          <div className="kicker">FREE CHECK · POWERED BY SITEGUARD</div>
          <h1>
            Check any website.
            <br />
            <em>Completely free.</em>
          </h1>
          <p className="sub">
            39 surface checks on any public website. No account, no ownership
            proof — results in about a minute, with a proof-of-concept report.
          </p>
          <form
            className="scanbar"
            action={SITEGUARD_SCAN}
            method="post"
            ref={formRef}
            onSubmit={() => setScanning(true)}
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
            <button type="submit" disabled={scanning}>
              {scanning ? "Scanning…" : "Scan free"}
            </button>
          </form>
          <div className="chips">
            <span>Try one:</span>
            <button type="button" onClick={() => tryOne("example.com")}>example.com</button>
            <button type="button" onClick={() => tryOne("github.com")}>github.com</button>
            <button type="button" onClick={() => tryOne("wikipedia.org")}>wikipedia.org</button>
          </div>
          {scanning && (
            <div className="spin">
              <div className="bar"><i /></div>
              <p>$ siteguard scan --target … probing 39 checks, about 30 seconds</p>
            </div>
          )}
          <div className="micro">
            PASSIVE ONLY &nbsp;·&nbsp; SSRF-GUARDED &nbsp;·&nbsp; 10 SCANS/HR PER IP
            <br />
            SCORE 0–100 &nbsp;·&nbsp; GRADE A–F
          </div>
          <div className="stats">
            <div className="stat"><div className="n">39</div><div className="l">CHECKS</div></div>
            <div className="stat"><div className="n">~1 min</div><div className="l">PER SCAN</div></div>
            <div className="stat"><div className="n">100+</div><div className="l">DEEP TOOLS</div></div>
            <div className="stat"><div className="n">POC</div><div className="l">REPORT INCLUDED</div></div>
          </div>
        </div>

        <div className="card">
          <div className="sample-head">
            <span className="t">SAMPLE RESULT</span>
            <span className="u">example.com</span>
            <span className="chip-dark">SURFACE ONLY</span>
          </div>
          <div className="score-row">
            <div className="score-block">
              <div className="score-line">
                <span className="score-num">50</span>
                <span className="grade">Grade F</span>
              </div>
              <div className="score-cap">/ 100 security score</div>
            </div>
            <svg className="spark" width="180" height="44" viewBox="0 0 180 44" fill="none" aria-hidden="true">
              <polyline points="0,36 24,31 48,34 72,26 96,29 120,20 144,24 168,14 179,16" stroke="#0b0b0c" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </div>
          {SAMPLE_FINDINGS.map((f, i) => (
            <div key={f.id} className={i === 0 ? "finding first" : "finding"}>
              <div className="f-name">
                {f.name}
                <small>{f.id}</small>
              </div>
              <span className={`chip ${f.kind}`}>{f.chip}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="deep">
        <div>
          <h2>Want the deep scan?</h2>
          <p>
            Steps 1 to 5 inside ZeroSweep: add your target, verify it is yours,
            approve the plan, run 100+ tools, get findings with proof of
            concept. That is the paid scan.
          </p>
        </div>
        <Link className="btn-dark" href="/invite">Sign up for ZeroSweep</Link>
      </div>

      <footer className="foot">
        Free check by SiteGuard · Deep scans run only on verified, approved targets
      </footer>
    </div>
  );
}
