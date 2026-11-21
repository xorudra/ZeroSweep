import Link from "next/link";
import "./landing.css";

/**
 * Public landing — v7 preview (owner-approved 2026-11-06, "Deploy v7").
 * Renders only for signed-out visitors at /; signed-in visitors see the
 * Overview instead (see app/page.tsx). The dashboard cards show
 * illustrative sample UI exactly as in the approved preview — they are
 * not live data.
 *
 * Links: Sign in -> /login, Start free -> /invite (invite-only entry).
 * "Run the free check" -> /login for now: no public check page exists
 * yet, checks run inside after sign-in. Pricing / Docs / Changelog
 * keep the preview's placeholder links — those pages do not exist yet.
 * Footer Legal links are real: /legal/privacy, /legal/terms,
 * /legal/acceptable-use, /legal/security, /legal/subprocessors.
 */
export function LandingPage() {
  return (
    <div className="zs-landing">
      <div className="nav">
        <div className="logo">
          <img className="logo-img" src="/zerosweep-logo.png" alt="ZeroSweep logo" width={30} height={30} />
          ZeroSweep
        </div>
        <div className="nav-menu">
          <a href="#features">Features</a>
          <a href="#scans">Scans</a>
          <a href="#">Pricing</a>
          <a href="#">Docs</a>
          <a href="#">Changelog</a>
        </div>
        <div className="nav-links">
          <Link className="signin" href="/login">Sign in</Link>
          <Link className="cta-small" href="/invite">Start free</Link>
        </div>
      </div>

      <div className="hero">
        <h1>
          Find the <em>holes</em>
          <br />
          before attackers do.
        </h1>
        <p className="sub">GUI-first vulnerability testing across web, API, network, cloud, container and code. Scans run only on targets you own and approve — no exceptions, no noise.</p>
        <div className="ctas">
          <Link className="cta-fill" href="/login">Run the free check</Link>
          <a className="cta-ghost" href="#how">See how it works</a>
        </div>
        <p className="free-note"><b>FREE</b> TLS &amp; headers check — no ownership proof needed.</p>
      </div>

      <div className="cards" id="scans">
        <div className="card">
          <div className="label"><i />Findings</div>
          <div className="finding"><div className="f-name">SQL injection — login form<small>Verified · Web scan</small></div><span className="chip crit">Critical</span></div>
          <div className="finding"><div className="f-name">Exposed .env — staging<small>Verified · Config scan</small></div><span className="chip high">High</span></div>
          <div className="finding"><div className="f-name">Missing CSP header<small>Candidate · Headers</small></div><span className="chip med">Medium</span></div>
          <div className="finding"><div className="f-name">TLS 1.0 still enabled<small>Verified · Network</small></div><span className="chip med">Low</span></div>
        </div>

        <div className="card glow">
          <div className="label"><i />Security posture</div>
          <div className="score"><b>87</b><span>/ 100 target health</span><span className="chip crit">Verified only</span></div>
          <svg viewBox="0 0 320 90" width="100%" height="90" style={{ marginTop: 8 }} aria-hidden>
            <polyline points="0,78 35,70 70,74 105,60 140,64 175,48 210,52 245,34 280,40 320,18" fill="none" stroke="#0B0B0C" strokeWidth="2.5" strokeLinejoin="round" strokeLinecap="round" />
            <line x1="0" y1="78" x2="320" y2="78" stroke="rgba(11,11,12,.15)" strokeWidth="1" />
          </svg>
        </div>

        <div className="card">
          <div className="label"><i />Live scans</div>
          <div className="scan"><div className="s-top"><div className="f-name">Web comprehensive<small>zerosweep.io · full suite</small></div><span className="chip crit">Running</span></div><div className="progress"><i style={{ width: "72%" }} /></div></div>
          <div className="scan"><div className="s-top"><div className="f-name">Network sweep<small>10.0.0.0/24 · Ports + services</small></div><span className="chip crit">Running</span></div><div className="progress"><i style={{ width: "45%" }} /></div></div>
          <div className="scan"><div className="s-top"><div className="f-name">Cloud config<small>AWS prod · Misconfig check</small></div><span className="chip high">Done</span></div><div className="progress"><i style={{ width: "100%" }} /></div></div>
          <div className="scan"><div className="s-top"><div className="f-name">Code review<small>api-service · SAST</small></div><span className="chip med">Queued</span></div><div className="progress"><i style={{ width: "0%" }} /></div></div>
        </div>
      </div>

      <div className="stats">
        <div className="stat"><b>8</b><span>Scan types</span></div>
        <div className="stat"><b>40/40</b><span>Phases shipped</span></div>
        <div className="stat"><b>Invite-only</b><span>Access</span></div>
        <div className="stat"><b>Verified only</b><span>Targets scanned</span></div>
      </div>

      <div className="section" id="features">
        <h2>Built for real assessments</h2>
        <div className="feat-grid">
          <div className="feat"><span className="mark" /><b>Verified targets only</b><p>Every scan starts with proof you own the target and a recorded approval. Unverified targets are refused.</p></div>
          <div className="feat"><span className="mark" /><b>Every scan type, one report</b><p>Web, network, cloud, containers and code — normalized into a single findings view you can act on.</p></div>
          <div className="feat"><span className="mark" /><b>Findings, not noise</b><p>Candidates are candidates until verified. No placeholder vulnerabilities, no inflated counts.</p></div>
        </div>
      </div>

      <div className="dark" id="how">
        <h2>How it works</h2>
        <div className="steps-grid">
          <div className="step"><div className="n">1</div><div><b>Verify your target</b><p>Prove ownership with a DNS record or a file on the server.</p></div></div>
          <div className="step"><div className="n">2</div><div><b>Approve the scope</b><p>Define exactly what is in scope. The approval is recorded.</p></div></div>
          <div className="step"><div className="n">3</div><div><b>Get the findings</b><p>Real engines, real results — ranked by what matters most.</p></div></div>
        </div>
      </div>

      <footer className="footer">
        <div className="fgrid">
          <div className="fbrand">
            <div className="fbrand-row">
              <div className="logo">
                <img className="logo-img" src="/zerosweep-logo.png" alt="ZeroSweep logo" width={30} height={30} />
                ZeroSweep
              </div>
              <div className="fsocial">
                <a href="https://github.com/xorudra/ZeroSweep" target="_blank" rel="noreferrer" aria-label="ZeroSweep on GitHub"><svg viewBox="0 0 24 24" width={17} height={17} fill="currentColor" aria-hidden="true"><path d="M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12" /></svg></a>
                <a href="https://www.linkedin.com/in/rudra-pratap-singh-9699a938a/" target="_blank" rel="noreferrer" aria-label="Rudra on LinkedIn"><svg viewBox="0 0 24 24" width={16} height={16} fill="currentColor" aria-hidden="true"><path d="M20.447 20.452h-3.554v-5.569c0-1.328-.027-3.037-1.852-3.037-1.853 0-2.136 1.445-2.136 2.939v5.667H9.351V9h3.414v1.561h.046c.477-.9 1.637-1.85 3.37-1.85 3.601 0 4.267 2.37 4.267 5.455v6.286zM5.337 7.433c-1.144 0-2.063-.926-2.063-2.065 0-1.138.92-2.063 2.063-2.063 1.14 0 2.064.925 2.064 2.063 0 1.139-.925 2.065-2.064 2.065zm1.782 13.019H3.555V9h3.564v11.452zM22.225 0H1.771C.792 0 0 .774 0 1.729v20.542C0 23.227.792 24 1.771 24h20.451C23.2 24 24 23.227 24 22.271V1.729C24 .774 23.2 0 22.222 0h.003z" /></svg></a>
              </div>
            </div>
            <p>Automated vulnerability assessment, built for owners who want proof — not promises.</p>
            <span className="invite">INVITE-ONLY</span>
          </div>
          <div className="fcol">
            <b>Product</b>
            <a href="#features">Features</a>
            <a href="#how">How it works</a>
            <a href="#scans">Live scans</a>
            <Link href="/login">Sign in</Link>
            <Link href="/invite">Request invite</Link>
          </div>
          <div className="fcol">
            <b>Legal</b>
            <Link href="/legal/privacy">Privacy Policy</Link>
            <Link href="/legal/terms">Terms of Service</Link>
            <Link href="/legal/acceptable-use">Acceptable Use</Link>
            <Link href="/legal/security">Security</Link>
            <Link href="/legal/subprocessors">Subprocessors</Link>
          </div>
        </div>
        <div className="fbase">
          <span>© 2026 ZeroSweep. All rights reserved.</span>
          <span>Authorized VAPT platform. Scans run only on verified, approved targets.</span>
        </div>
      </footer>
    </div>
  );
}
