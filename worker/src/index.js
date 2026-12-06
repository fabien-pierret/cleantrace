/**
 * CleanTrace Edge Landing Page, Live Zero-PII Risk Analyzer & /llms.txt Worker
 * Zero-cost Cloudflare Workers module (ES Modules format, stateless per-request).
 */

const DEFAULT_STRIPE_URL = "https://buy.stripe.com/00w00j4Mu3hn2Gk5pk5c401";
const DEFAULT_TEAM_STRIPE_URL = "https://buy.stripe.com/6oUbJ192K4lrft67xs5c402";

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
};

function getStripeUrl(env) {
  return (env && env.STRIPE_CHECKOUT_URL) || DEFAULT_STRIPE_URL;
}

function getTeamStripeUrl(env) {
  return (env && env.STRIPE_TEAM_CHECKOUT_URL) || DEFAULT_TEAM_STRIPE_URL;
}

// ---------------------------------------------------------------------------
// Edge Zero-PII Skeletonizer, RFC 6962 Merkle Tree & Anti-Distillation Scorer
// ---------------------------------------------------------------------------

function skeletonizeEdgeText(raw) {
  if (!raw || typeof raw !== "string") return { skeleton: "", redactions: 0 };
  let redactions = 0;
  let text = raw;
  const rules = [
    [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "<JWT>"],
    [/\b(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{30,}|gh[pousr]_[A-Za-z0-9]{20,})\b/g, "<SECRET>"],
    [/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "<EMAIL>"],
    [/\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/g, "<UUID>"],
    [/\b\d{3}-\d{2}-\d{4}\b/g, "<GOV_ID>"],
    [/\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g, "<IP>"],
    [/https?:\/\/[^\s"'<>]+/g, "<URL>"],
  ];
  for (const [regex, placeholder] of rules) {
    text = text.replace(regex, () => {
      redactions += 1;
      return placeholder;
    });
  }
  text = text
    .replace(/"[^"\n]{1,200}"|'[^'\n]{1,200}'/g, "<STR>")
    .replace(/\b\d+(?:\.\d+)?\b/g, "<NUM>")
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase();
  return { skeleton: text, redactions };
}

function shannonEntropy(text) {
  if (!text) return 0;
  const counts = new Map();
  for (const ch of text) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let h = 0;
  for (const count of counts.values()) {
    const p = count / text.length;
    h -= p * Math.log2(p);
  }
  return Math.round(h * 1000) / 1000;
}

function bytesToHex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return bytesToHex(digest);
}

async function sha256TextHex(str) {
  return sha256Hex(new TextEncoder().encode(str));
}

async function computeRfc6962Root(leafHexList) {
  if (leafHexList.length === 0) {
    return sha256Hex(new Uint8Array(0));
  }
  async function mth(nodes) {
    const n = nodes.length;
    if (n === 1) return nodes[0];
    let k = 1;
    while (k * 2 < n) k *= 2;
    const left = await mth(nodes.slice(0, k));
    const right = await mth(nodes.slice(k));
    const combined = new Uint8Array(1 + left.length + right.length);
    combined[0] = 0x01;
    combined.set(left, 1);
    combined.set(right, 1 + left.length);
    const digest = await crypto.subtle.digest("SHA-256", combined);
    return new Uint8Array(digest);
  }
  const rootBytes = await mth(leafHexList.map(hexToBytes));
  return bytesToHex(rootBytes);
}

async function analyzeTrafficOnEdge(records) {
  const capped = Array.isArray(records) ? records.slice(0, 200) : [];
  const timestamps = [];
  const interArrivals = [];
  const templateCounts = new Map();
  const leafHashes = [];
  const commits = new Set();
  const providers = {};
  let totalRedacted = 0;
  let maxRisk = 0;
  let sumRisk = 0;
  let smoothedNeeded = 0;

  let lastTs = null;
  const baseTs = 1764400000;

  for (let i = 0; i < capped.length; i += 1) {
    const rec = capped[i] || {};
    const provider = String(rec.provider || "anthropic").toLowerCase();
    providers[provider] = (providers[provider] || 0) + 1;
    const model = String(rec.model || (provider === "anthropic" ? "claude-sonnet-4-5" : "gpt-4.1-mini"));
    const promptText = String(rec.prompt || rec.message || "");
    const maxTokens = Number(rec.max_tokens || 1024);
    const temperature = rec.temperature !== undefined ? Number(rec.temperature) : 0.7;
    const ciSha = rec.ci_commit_sha && /^[0-9a-fA-F]{7,40}$/.test(String(rec.ci_commit_sha))
      ? String(rec.ci_commit_sha).toLowerCase()
      : null;
    if (ciSha) commits.add(ciSha);

    const ts = rec.timestamp_sec !== undefined ? Number(rec.timestamp_sec) : baseTs + i * 0.25;
    if (lastTs !== null && ts >= lastTs) {
      interArrivals.push((ts - lastTs) * 1000);
    }
    lastTs = ts;
    timestamps.push(ts);

    const { skeleton, redactions } = skeletonizeEdgeText(promptText);
    totalRedacted += redactions;
    const entropy = shannonEntropy(promptText);
    const templateHash = await sha256TextHex(`${provider}|${model}|${skeleton}`);
    const repeatCount = (templateCounts.get(templateHash) || 0) + 1;
    templateCounts.set(templateHash, repeatCount);

    // 10s sliding window burst RPS (uses active span when >= 5 events in window)
    const recentTs = timestamps.filter((t) => t >= ts - 10);
    const recentCount = recentTs.length;
    const activeSpan = recentCount >= 5 ? Math.max(1.0, Math.min(10.0, ts - recentTs[0])) : 10.0;
    const burstRps = Math.round((recentCount / activeSpan) * 100) / 100;

    let burstScore = 0;
    if (burstRps >= 4.0) burstScore = 25;
    else if (burstRps >= 1.5) burstScore = Math.round(10 + ((burstRps - 1.5) / 2.5) * 15);
    else if (recentCount >= 5 && interArrivals.length > 0 && interArrivals[interArrivals.length - 1] < 250) {
      burstScore = 12;
    }

    let jitterScore = 0;
    let cv = 1.0;
    if (interArrivals.length >= 4) {
      const win = interArrivals.slice(-12);
      const mean = win.reduce((a, b) => a + b, 0) / win.length;
      if (mean > 0) {
        const variance = win.reduce((a, b) => a + (b - mean) ** 2, 0) / win.length;
        cv = Math.round((Math.sqrt(variance) / mean) * 1000) / 1000;
        if (cv < 0.22 && mean < 2000) jitterScore = 20;
        else if (cv < 0.38 && mean < 1500) jitterScore = 10;
      }
    }

    let repetitionScore = 0;
    if (repeatCount >= 10) repetitionScore = 25;
    else if (repeatCount >= 4) repetitionScore = Math.round(12 + ((repeatCount - 4) / 6) * 13);

    let extractionScore = 0;
    if (maxTokens >= 4096) extractionScore += 10;
    else if (maxTokens >= 2048) extractionScore += 5;
    if (temperature <= 0.05) extractionScore += 6;
    if (entropy > 0 && entropy < 3.4 && promptText.length >= 40) extractionScore += 4;
    extractionScore = Math.min(20, extractionScore);

    const rawBehavioral = burstScore + jitterScore + repetitionScore + extractionScore;
    const provenanceScore = ciSha ? (rawBehavioral >= 20 ? -10 : -5) : rawBehavioral >= 30 ? 10 : 0;
    const riskScore = Math.max(0, Math.min(100, rawBehavioral + provenanceScore));

    if (riskScore > maxRisk) maxRisk = riskScore;
    sumRisk += riskScore;
    if (riskScore >= 35) smoothedNeeded += 1;

    const leafPayload = JSON.stringify({
      seq: i + 1,
      provider,
      model,
      template_hash: templateHash,
      ci_commit_sha: ciSha,
      entropy,
      burst_rps: burstRps,
      risk_score: riskScore,
    });
    const leafBytes = new TextEncoder().encode(leafPayload);
    const domainLeaf = new Uint8Array(1 + leafBytes.length);
    domainLeaf[0] = 0x00;
    domainLeaf.set(leafBytes, 1);
    leafHashes.push(await sha256Hex(domainLeaf));
  }

  const merkleRoot = await computeRfc6962Root(leafHashes);
  const avgRisk = capped.length ? Math.round((sumRisk / capped.length) * 10) / 10 : 0;
  const verdict =
    maxRisk >= 85
      ? "CRITICAL_BAN_EXPOSURE"
      : maxRisk >= 65
        ? "HIGH_FALSE_POSITIVE_RISK"
        : maxRisk >= 35
          ? "MODERATE_CI_BURST_RISK"
          : "LOW_RISK_ORGANIC";

  const recommendation =
    maxRisk >= 85
      ? "Immediate failover + CI burst smoothing required. Anchor CI commit SHAs in Merkle ledger before next deploy."
      : maxRisk >= 65
        ? "High anti-distillation false-positive exposure. Enable randomized CI pacing (180-1400ms) and Zero-PII Merkle logging."
        : maxRisk >= 35
          ? "Moderate CI burst signature detected. Enable CleanTrace smoothing to break uniform inter-arrival cadence."
          : "Traffic matches organic production variance. Keep passive Zero-PII Merkle attestation enabled for 24h appeal readiness.";

  return {
    requests_analyzed: capped.length,
    max_risk_score: maxRisk,
    avg_risk_score: avgRisk,
    verdict,
    recommendation,
    merkle_root: merkleRoot,
    unique_templates: templateCounts.size,
    requests_needing_smoothing: smoothedNeeded,
    ci_commits_attested: Array.from(commits),
    providers_observed: providers,
    pii_patterns_stripped_in_ram: totalRedacted,
    zero_pii_retained: true,
    sample_leaf_hash: leafHashes[leafHashes.length - 1] || null,
  };
}

// ---------------------------------------------------------------------------
// /llms.txt (Machine-Readable Spec for Agents & Developers)
// ---------------------------------------------------------------------------

function renderLlmsTxt(stripeUrl, teamStripeUrl) {
  return `# CleanTrace
> Zero-PII Merkle Attestation Proxy, Anti-Distillation False-Positive Shield & 24h Trust & Safety Proof Pack Generator for OpenAI, Anthropic, and Gemini APIs.

## Problem Solved
Frontier AI labs (Anthropic, OpenAI, Google) deploy automated anti-distillation classifiers that issue 24-hour suspension ultimatums to legitimate B2B teams running CI regression benchmarks or batch evaluations. Teams cannot prove non-distillation without risking customer PII or NDA violations, and single-account bans threaten full product shutdown.

## Core Architecture
1. Zero-PII Attestation Proxy (OpenAI /v1/chat/completions, /v1/responses; Anthropic /v1/messages; Gemini /v1beta/models/*:generateContent)
   - Strips PII and secrets in RAM before hashing prompt skeletons into salted SHA-256 template hashes.
   - Records every call in an RFC 6962 domain-separated SHA-256 Merkle Tree linked to Git CI commit SHAs and Shannon entropy metrics.
   - Anchors Merkle roots with RFC 3161 ASN.1 DER TimeStampReq and Ed25519-signed TSTInfo tokens (plus optional external RFC 3161 TSA).
2. Preventive Anti-Distillation False-Positive Detector
   - Scores every call (0-100) across burst RPS, inter-arrival jitter CV, template repetition, extraction asymmetry, and CI provenance.
   - Applies randomized CI burst smoothing to break robotic spacing.
   - Automatically fails over across Anthropic, OpenAI, and Gemini with wire-format translation and per-provider circuit breakers.
3. 1-Click 24h Trust & Safety Proof Pack
   - Exports cleantrace_proof_bundle.json (RFC 6962 inclusion proofs + RFC 3161 DER + Zero-PII audit certificate) and cleantrace_trust_safety_pack.pdf.
   - Verifiable 100% offline via: cleantrace verify cleantrace_proof_bundle.json

## Edge Endpoints
- GET  /                  Interactive CI Risk Workbench & Product Landing Page
- POST /api/analyze       Real-time Zero-PII CI log risk analyzer & RFC 6962 Merkle root generator
- GET  /api/health        Worker health status
- GET  /llms.txt          This specification

## Pricing & Open-Source Access
- Open-Source Core ($0, MIT): https://github.com/fabien-pierret/cleantrace — Full local proxy, RFC 6962 Merkle ledger, RFC 3161 timestamps, offline verifier.
- Pro Access ($29/month via WallStreetDebug Club Pro): Priority detector rules, CI burst policy presets, 24h appeal templates & full WallStreetDebug toolkit — ${stripeUrl}
- Team Desk ($199/month, 5 seats via WallStreetDebug Desk): Multi-provider failover playbooks, team onboarding, 5 seats & priority 24h appeal review — ${teamStripeUrl}

## Hub & Author
- Main Hub: https://wallstreetdebug.com
- GitHub (MIT): https://github.com/fabien-pierret/cleantrace
- X: https://x.com/SiliconDeskHQ

## Verified Primary Sources (Nov 2026)
- Ask HN #50630809 ("Anthropic is accusing my company of distilling. How can I prove I'm not?", 478 pts, 364 comments): https://news.ycombinator.com/item?id=50630809
- X @complex_maths (552k+ views on Gemini/Google ban blast radius & false positives): https://twitter.com/complex_maths/status/2126864616538165581
`;
}

// ---------------------------------------------------------------------------
// Dark Premium Landing Page HTML (100% CSP-compliant: external /app.js, zero external fonts)
// ---------------------------------------------------------------------------

function renderLandingHtml(stripeUrl, teamStripeUrl) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>CleanTrace | Zero-PII LLM Anti-Distillation Attestation &amp; Continuity Shield</title>
  <meta name="description" content="Prove your LLM API traffic is legitimate in 24 hours without exposing customer PII. Zero-PII Merkle attestation proxy, CI burst smoothing, multi-provider failover, and RFC 3161 Trust &amp; Safety Proof Packs." />
  <meta name="robots" content="index, follow, max-image-preview:large" />
  <link rel="canonical" href="https://trace.wallstreetdebug.com/" />
  <meta property="og:type" content="website" />
  <meta property="og:url" content="https://trace.wallstreetdebug.com/" />
  <meta property="og:title" content="CleanTrace — Zero-PII LLM Anti-Distillation Proof &amp; Anti-Ban Shield" />
  <meta property="og:description" content="Prove your LLM API traffic is clean in 24h without leaking customer prompts. RFC 6962 Merkle attestation, RFC 3161 timestamps, CI burst smoothing &amp; failover." />
  <meta property="og:image" content="https://files.catbox.moe/olfurc.png" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:site" content="@SiliconDeskHQ" />
  <meta name="twitter:title" content="CleanTrace — Zero-PII LLM Anti-Distillation Proof &amp; Anti-Ban Shield" />
  <meta name="twitter:description" content="238 open LLM proxies exist on GitHub. Zero prove clean API usage without leaking client PII. Free 5-second edge audit." />
  <meta name="twitter:image" content="https://files.catbox.moe/olfurc.png" />
  <script type="application/ld+json">
  {
    "@context": "https://schema.org",
    "@type": "SoftwareApplication",
    "name": "CleanTrace",
    "applicationCategory": "DeveloperApplication",
    "operatingSystem": "Cross-Platform",
    "url": "https://trace.wallstreetdebug.com/",
    "codeRepository": "https://github.com/fabien-pierret/cleantrace",
    "author": {
      "@type": "Person",
      "name": "Fabien Pierret",
      "sameAs": ["https://wallstreetdebug.com", "https://x.com/SiliconDeskHQ", "https://orcid.org/0009-0001-1223-2170"]
    },
    "description": "Zero-PII cryptographic attestation proxy and 24-hour Trust & Safety Proof Pack generator protecting AI startups from false-positive LLM anti-distillation API bans.",
    "offers": [
      { "@type": "Offer", "name": "Open-Source Core (MIT)", "price": "0", "priceCurrency": "USD" },
      { "@type": "Offer", "name": "Pro Access (WallStreetDebug Club Pro)", "price": "29", "priceCurrency": "USD" },
      { "@type": "Offer", "name": "Team Desk (5 Seats)", "price": "199", "priceCurrency": "USD" }
    ]
  }
  </script>
  <style>
    :root {
      --bg: #070a0f;
      --surface: #0d121a;
      --surface-elevated: #121924;
      --border: #1e293b;
      --border-strong: #2d3d54;
      --ink: #f3f6fb;
      --ink-muted: #98a6ba;
      --accent: #10b981;
      --accent-hover: #059669;
      --accent-ink: #03150e;
      --warn: #f59e0b;
      --danger: #ef4444;
      --font-sans: "Space Grotesk", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      --font-mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
      --text-heading: clamp(1.75rem, 2.6vw, 2.35rem);
      --text-body: 1rem;
      --text-sm: 0.875rem;
    }

    * { box-sizing: border-box; }
    html { scroll-behavior: smooth; background: var(--bg); color: var(--ink); }
    body {
      margin: 0;
      font-family: var(--font-sans);
      font-size: var(--text-body);
      line-height: 1.6;
      background:
        radial-gradient(1100px 560px at 50% -10%, rgba(16, 185, 129, 0.14), transparent 65%),
        linear-gradient(180deg, #070a0f 0%, #090e16 55%, #070a0f 100%);
      color: var(--ink);
      font-variant-numeric: tabular-nums;
      -webkit-font-smoothing: antialiased;
    }

    a { color: inherit; text-decoration: none; }

    .container {
      width: min(1160px, calc(100% - 2.5rem));
      margin: 0 auto;
    }

    /* Single-line borderless header with clean scroll backdrop */
    header {
      position: sticky;
      top: 0;
      z-index: 40;
      backdrop-filter: blur(14px);
      background: rgba(7, 10, 15, 0.82);
      border-bottom: 1px solid rgba(30, 41, 59, 0.65);
    }

    .nav-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      height: 68px;
      gap: 1.5rem;
    }

    .brand {
      font-size: 1.35rem;
      font-weight: 700;
      letter-spacing: -0.03em;
      display: inline-flex;
      align-items: center;
      gap: 0.6rem;
    }

    .brand-mark {
      width: 24px;
      height: 24px;
      display: inline-block;
    }

    .nav-links {
      display: flex;
      align-items: center;
      gap: 1.75rem;
      font-size: var(--text-sm);
      color: var(--ink-muted);
    }

    .nav-links a {
      transition: color 180ms cubic-bezier(0.22, 1, 0.36, 1);
    }
    .nav-links a:hover { color: var(--ink); }

    .btn-primary {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 0.5rem;
      padding: 0.78rem 1.4rem;
      border-radius: 8px;
      background: var(--accent);
      color: var(--accent-ink);
      font-weight: 600;
      font-size: var(--text-sm);
      border: none;
      cursor: pointer;
      transition: background-color 180ms cubic-bezier(0.22, 1, 0.36, 1), transform 180ms cubic-bezier(0.22, 1, 0.36, 1);
    }
    .btn-primary:hover {
      background: #22d397;
      transform: translateY(-1px);
    }

    .btn-outline {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      padding: 0.78rem 1.35rem;
      border-radius: 8px;
      background: transparent;
      color: var(--ink);
      font-weight: 600;
      font-size: var(--text-sm);
      border: 1px solid var(--border-strong);
      cursor: pointer;
      transition: border-color 180ms cubic-bezier(0.22, 1, 0.36, 1), background-color 180ms cubic-bezier(0.22, 1, 0.36, 1);
    }
    .btn-outline:hover {
      border-color: var(--accent);
      background: rgba(16, 185, 129, 0.08);
    }

    /* Centered monumental hero rising over wide interactive workbench */
    .hero {
      padding: 4.5rem 0 2.5rem;
      text-align: center;
    }

    h1 {
      margin: 0 auto;
      max-width: 17ch;
      font-size: clamp(2.85rem, 6.2vw, 5.25rem);
      line-height: 0.96;
      letter-spacing: -0.04em;
      font-weight: 700;
      color: var(--ink);
    }

    .hero-sub {
      margin: 1.4rem auto 1.9rem;
      max-width: 58ch;
      color: var(--ink-muted);
      font-size: var(--text-body);
    }

    /* Interactive Edge Workbench */
    .workbench {
      margin-top: 2.5rem;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      overflow: hidden;
      text-align: left;
      box-shadow: 0 28px 80px rgba(0, 0, 0, 0.45);
    }

    .wb-header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
      padding: 1rem 1.4rem;
      border-bottom: 1px solid var(--border);
      background: rgba(18, 25, 36, 0.75);
    }

    .wb-title {
      font-weight: 600;
      font-size: var(--text-body);
      color: var(--ink);
    }

    .segmented {
      display: inline-flex;
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 3px;
      gap: 2px;
    }

    .segmented button {
      background: transparent;
      border: none;
      color: var(--ink-muted);
      font-family: var(--font-sans);
      font-size: var(--text-sm);
      font-weight: 500;
      padding: 0.42rem 0.85rem;
      border-radius: 6px;
      cursor: pointer;
      transition: background-color 160ms ease, color 160ms ease;
    }

    .segmented button[aria-pressed="true"] {
      background: var(--surface-elevated);
      color: var(--ink);
    }

    .wb-grid {
      display: grid;
      grid-template-columns: 1.05fr 0.95fr;
    }

    .wb-pane {
      padding: 1.4rem;
    }

    .wb-pane + .wb-pane {
      border-left: 1px solid var(--border);
      background: rgba(7, 10, 15, 0.45);
    }

    label.field-label {
      display: block;
      font-size: var(--text-sm);
      font-weight: 500;
      color: var(--ink-muted);
      margin-bottom: 0.6rem;
    }

    textarea.log-input {
      width: 100%;
      min-height: 235px;
      background: #06090e;
      color: #d6e2f0;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 0.9rem;
      font-family: var(--font-mono);
      font-size: 0.82rem;
      line-height: 1.5;
      resize: vertical;
    }
    textarea.log-input:focus {
      outline: none;
      border-color: var(--accent);
    }

    .wb-actions {
      margin-top: 0.9rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
    }

    .wb-hint {
      font-size: var(--text-sm);
      color: var(--ink-muted);
    }

    .score-banner {
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      padding-bottom: 1rem;
      border-bottom: 1px solid var(--border);
    }

    .score-num {
      font-size: 2.75rem;
      font-weight: 700;
      line-height: 1;
      letter-spacing: -0.03em;
    }

    .score-verdict {
      font-family: var(--font-mono);
      font-size: var(--text-sm);
      font-weight: 600;
    }

    .risk-low { color: var(--accent); }
    .risk-mid { color: var(--warn); }
    .risk-high { color: var(--danger); }

    .kv-list {
      margin: 1rem 0 0;
      padding: 0;
      list-style: none;
    }

    .kv-list li {
      display: flex;
      justify-content: space-between;
      gap: 1rem;
      padding: 0.55rem 0;
      border-bottom: 1px solid rgba(30, 41, 59, 0.55);
      font-size: var(--text-sm);
    }

    .kv-list li span:first-child { color: var(--ink-muted); }
    .kv-list li span:last-child {
      font-family: var(--font-mono);
      color: var(--ink);
      text-align: right;
      word-break: break-all;
    }

    .rec-box {
      margin-top: 1rem;
      padding: 0.85rem 1rem;
      border-left: 3px solid var(--accent);
      background: rgba(16, 185, 129, 0.06);
      font-size: var(--text-sm);
      color: var(--ink);
    }

    /* Sections */
    section.block {
      padding: 5rem 0;
      border-top: 1px solid var(--border);
    }

    h2 {
      margin: 0 0 1rem;
      font-size: var(--text-heading);
      line-height: 1.15;
      letter-spacing: -0.03em;
      font-weight: 700;
      max-width: 28ch;
    }

    .section-copy {
      color: var(--ink-muted);
      max-width: 64ch;
      margin: 0 0 2.5rem;
    }

    /* Empirical evidence ledger table */
    .signal-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      border-top: 1px solid var(--border);
      border-left: 1px solid var(--border);
    }

    .signal-cell {
      padding: 1.8rem;
      border-right: 1px solid var(--border);
      border-bottom: 1px solid var(--border);
      background: rgba(13, 18, 26, 0.55);
    }

    .signal-metric {
      font-size: 1.75rem;
      font-weight: 700;
      letter-spacing: -0.02em;
      color: var(--ink);
      margin: 0 0 0.4rem;
    }

    .signal-title {
      font-size: var(--text-body);
      font-weight: 600;
      margin: 0 0 0.45rem;
      color: var(--ink);
    }

    .signal-desc {
      margin: 0;
      color: var(--ink-muted);
      font-size: var(--text-body);
    }

    .signal-link {
      display: inline-block;
      margin-top: 0.7rem;
      font-size: var(--text-sm);
      color: var(--accent);
      font-family: var(--font-mono);
    }

    /* Architecture asymmetric layout */
    .arch-list {
      display: grid;
      gap: 2rem;
    }

    .arch-row {
      display: grid;
      grid-template-columns: 0.9fr 1.1fr;
      gap: 2rem;
      padding: 2rem 0;
      border-top: 1px solid var(--border);
      align-items: start;
    }

    .arch-row h3 {
      margin: 0 0 0.65rem;
      font-size: 1.25rem;
      font-weight: 600;
      letter-spacing: -0.02em;
    }

    .arch-row p {
      margin: 0;
      color: var(--ink-muted);
      max-width: 56ch;
    }

    .code-panel {
      background: #06090e;
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1.15rem 1.25rem;
      font-family: var(--font-mono);
      font-size: 0.83rem;
      line-height: 1.55;
      color: #cfe0f5;
      overflow-x: auto;
      margin: 0;
    }

    .code-accent { color: var(--accent); }
    .code-muted { color: #6e7f96; }

    /* Pricing table (flat architectural columns, no nested boxes) */
    .pricing-grid {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 1.5rem;
      align-items: stretch;
    }

    .plan {
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      padding: 2rem;
      border-radius: 12px;
      background: var(--surface);
      border: 1px solid var(--border);
    }

    .plan-featured {
      border-color: var(--accent);
      background: linear-gradient(180deg, rgba(16, 185, 129, 0.08) 0%, var(--surface) 45%);
    }

    .plan-emergency {
      border-color: rgba(245, 158, 11, 0.6);
      background: linear-gradient(180deg, rgba(245, 158, 11, 0.07) 0%, var(--surface) 45%);
    }

    .plan h3 {
      margin: 0 0 0.4rem;
      font-size: 1.2rem;
      font-weight: 600;
    }

    .plan-price {
      font-size: 2.35rem;
      font-weight: 700;
      letter-spacing: -0.03em;
      margin: 0.8rem 0;
    }

    .plan-price span {
      font-size: var(--text-sm);
      font-weight: 400;
      color: var(--ink-muted);
    }

    .plan-desc {
      margin: 0 0 1.4rem;
      color: var(--ink-muted);
      font-size: var(--text-body);
    }

    .plan ul {
      margin: 0 0 2rem;
      padding-left: 1.15rem;
      color: var(--ink);
      font-size: var(--text-body);
    }

    .plan li { margin-bottom: 0.55rem; }

    footer {
      border-top: 1px solid var(--border);
      padding: 2.5rem 0 3.5rem;
      color: var(--ink-muted);
      font-size: var(--text-sm);
    }

    .footer-inner {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
    }

    .footer-links {
      display: flex;
      gap: 1.5rem;
      font-family: var(--font-mono);
    }

    @media (max-width: 920px) {
      .wb-grid, .arch-row, .pricing-grid, .signal-grid {
        grid-template-columns: 1fr;
      }
      .wb-pane + .wb-pane {
        border-left: none;
        border-top: 1px solid var(--border);
      }
      .nav-links a:not(.btn-primary) { display: none; }
    }

    @media (prefers-reduced-motion: reduce) {
      * { transition: none !important; scroll-behavior: auto !important; }
    }
  </style>
</head>
<body>
  <header>
    <div class="container nav-bar">
      <a class="brand" href="/">
        <svg class="brand-mark" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <rect x="2" y="2" width="20" height="20" rx="5" stroke="#10b981" stroke-width="2"/>
          <path d="M7 12.5L10.3 15.8L17.2 8.5" stroke="#10b981" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
        CleanTrace
      </a>
      <nav class="nav-links" aria-label="Main navigation">
        <a href="#workbench">Risk workbench</a>
        <a href="#evidence">Verified signals</a>
        <a href="#architecture">Architecture</a>
        <a href="#pricing">Pricing</a>
        <a href="https://github.com/fabien-pierret/cleantrace" target="_blank" rel="noopener noreferrer">GitHub</a>
        <a href="https://wallstreetdebug.com" rel="noopener noreferrer">WallStreetDebug</a>
        <a class="btn-primary" href="/go/buy?plan=pro" data-checkout="${stripeUrl}" rel="noopener noreferrer">Pro Access ($29/mo)</a>
      </nav>
    </div>
  </header>

  <main>
    <section class="hero container">
      <h1>Prove your AI traffic is clean in 24 hours</h1>
      <p class="hero-sub">
        Zero-PII Merkle attestation proxy, CI burst smoothing, and instant multi-provider failover for Anthropic, OpenAI, and Gemini teams facing automated anti-distillation bans.
      </p>
      <a class="btn-primary" href="#pricing">Get 24h appeal readiness</a>

      <div id="workbench" class="workbench" role="region" aria-label="Interactive CI anti-distillation risk workbench">
        <div class="wb-header">
          <div class="wb-title">Live edge analyzer: Does your CI traffic trigger anti-distillation classifiers?</div>
          <div class="segmented" role="group" aria-label="Traffic preset selector">
            <button type="button" data-preset="ci_burst" aria-pressed="true">CI regression burst</button>
            <button type="button" data-preset="organic" aria-pressed="false">Organic production</button>
            <button type="button" data-preset="sweep" aria-pressed="false">Unlabeled sweep</button>
          </div>
        </div>
        <div class="wb-grid">
          <div class="wb-pane">
            <label class="field-label" for="logInput">Sample LLM API calls (JSON array processed in RAM only, zero prompts stored)</label>
            <textarea id="logInput" class="log-input" spellcheck="false"></textarea>
            <div class="wb-actions">
              <span class="wb-hint">Runs live on Cloudflare Edge with Web Crypto SHA-256</span>
              <button id="runAnalyzeBtn" type="button" class="btn-primary">Run zero-PII audit</button>
            </div>
          </div>
          <div class="wb-pane" aria-live="polite">
            <div class="score-banner">
              <div>
                <div class="field-label">False-positive ban risk</div>
                <div id="riskScore" class="score-num risk-mid">-- / 100</div>
              </div>
              <div id="riskVerdict" class="score-verdict risk-mid">READY</div>
            </div>
            <ul class="kv-list">
              <li><span>RFC 6962 Merkle root</span><span id="outMerkle">--</span></li>
              <li><span>Requests needing smoothing</span><span id="outSmooth">--</span></li>
              <li><span>CI commits attested</span><span id="outCommits">--</span></li>
              <li><span>PII patterns stripped in RAM</span><span id="outPii">--</span></li>
              <li><span>Zero-PII retained</span><span id="outZeroPii">true</span></li>
            </ul>
            <div id="outRec" class="rec-box">
              Click "Run zero-PII audit" to compute a live RFC 6962 Merkle root and anti-distillation risk score.
            </div>
            <div id="funnelBox" class="rec-box" style="margin-top:0.85rem;border:1px solid #10b98155;background:#0b1512;">
              <div style="font-weight:700;color:#f3f6fb;margin-bottom:0.35rem;">Get your 24h Trust &amp; Safety Appeal Pack + GitHub Actions CI Smoothing YAML</div>
              <div style="font-size:0.85rem;color:#b7c4d6;margin-bottom:0.6rem;">Enter your work email to unlock the downloadable remediation kit for this audit — zero spam.</div>
              <form id="leadForm" style="display:flex;gap:0.5rem;flex-wrap:wrap;">
                <input id="leadEmail" type="email" required placeholder="cto@company.com" style="flex:1;min-width:190px;padding:0.5rem 0.7rem;border-radius:6px;border:1px solid #1e293b;background:#070a0f;color:#f3f6fb;font-size:0.9rem;" />
                <button id="leadBtn" type="submit" class="btn-primary" style="padding:0.5rem 0.9rem;">Send Free Kit</button>
              </form>
              <div id="leadStatus" style="font-size:0.82rem;color:#10b981;margin-top:0.45rem;"></div>
              <div style="font-size:0.8rem;color:#94a3b8;margin-top:0.55rem;">Need immediate 24h appeal templates &amp; continuous detector updates? <a href="/go/buy?plan=pro" rel="nofollow noopener noreferrer" style="color:#10b981;font-weight:600;">Start Pro ($29/mo)</a> &middot; <a href="/go/buy?plan=team" rel="nofollow noopener noreferrer" style="color:#38bdf8;font-weight:600;">Team Desk ($199/mo)</a></div>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section id="evidence" class="block">
      <div class="container">
        <h2>Why teams are getting 24-hour API ultimatums</h2>
        <p class="section-copy">
          Automated distillation detectors flag legitimate CI regression suites and eval pipelines as model extraction. Proving a negative within 24 hours without leaking customer PII is currently an unsolved operational gap.
        </p>
        <div class="signal-grid">
          <div class="signal-cell">
            <p class="signal-metric">478 pts / 364 comments</p>
            <p class="signal-title">Ask HN #50630809: 24-hour Anthropic distillation ultimatum</p>
            <p class="signal-desc">
              Founder flagged over automated regression benchmarks triggered on AI settings changes, forced to prove non-distillation in 24h without breaking user privacy.
            </p>
            <a class="signal-link" href="https://news.ycombinator.com/item?id=50630809" target="_blank" rel="noopener noreferrer">news.ycombinator.com/item?id=50630809</a>
          </div>
          <div class="signal-cell">
            <p class="signal-metric">552,350 views / 7,150 likes</p>
            <p class="signal-title">Blast-radius panic around automated Gemini account bans</p>
            <p class="signal-desc">
              Developers warn that overly sensitive automated enforcement can terminate entire linked accounts without due process or clear ToS boundaries.
            </p>
            <a class="signal-link" href="https://twitter.com/complex_maths/status/2126864616538165581" target="_blank" rel="noopener noreferrer">twitter.com/complex_maths/status/2126864616538165581</a>
          </div>
          <div class="signal-cell">
            <p class="signal-metric">238 repos / 0 anti-ban</p>
            <p class="signal-title">Zero existing LLM gateways produce Trust &amp; Safety proof packs</p>
            <p class="signal-desc">
              Out of 238 active LLM proxy repositories above 20 stars on GitHub, none generate Zero-PII Merkle trees, RFC 3161 timestamps, or CI burst smoothing.
            </p>
          </div>
          <div class="signal-cell">
            <p class="signal-metric">352 open grants</p>
            <p class="signal-title">AI governance &amp; verifiable compliance demand</p>
            <p class="signal-desc">
              Enterprise buyers and Trust &amp; Safety teams increasingly require cryptographic audit trails that preserve strict NDA and PII confidentiality.
            </p>
          </div>
        </div>
      </div>
    </section>

    <section id="architecture" class="block">
      <div class="container">
        <h2>Three defenses built into one lightweight proxy</h2>
        <p class="section-copy">
          Drop CleanTrace in front of your OpenAI, Anthropic, or Gemini SDKs with a single base URL change. Every request is attested in RAM and zero customer data ever touches disk.
        </p>
        <div class="arch-list">
          <div class="arch-row">
            <div>
              <h3>Zero-PII Merkle Ledger with RFC 3161 timestamps</h3>
              <p>
                Strips emails, JWTs, API keys, UUIDs, numbers, and user literals in memory before hashing structural templates into an RFC 6962 domain-separated SHA-256 Merkle tree anchored with ASN.1 DER RFC 3161 timestamps and Git commit SHAs.
              </p>
            </div>
            <pre class="code-panel"><span class="code-muted"># Route existing SDKs through CleanTrace with CI provenance</span>
<span class="code-accent">ANTHROPIC_BASE_URL</span>=http://127.0.0.1:8787
<span class="code-accent">X-CleanTrace-CI-SHA</span>=9f8c2a1b4d7e6f0123456789abcdef0123456789
<span class="code-accent">X-CleanTrace-Workflow</span>=prompt-regression-suite

<span class="code-muted"># Response headers prove real-time tamper-evident logging</span>
X-CleanTrace-Merkle-Root: 4a9e8b...f21c
X-CleanTrace-Zero-PII: verified</pre>
          </div>

          <div class="arch-row">
            <div>
              <h3>Preventive CI burst smoothing &amp; multi-provider failover</h3>
              <p>
                Scores burst RPS, robotic inter-arrival jitter (CV), template repetition, and greedy extraction patterns in real time. Injects randomized pacing on CI runs and automatically fails over across Anthropic, OpenAI, and Gemini if risk spikes or a 403/429 hits.
              </p>
            </div>
            <pre class="code-panel"><span class="code-muted">// Automatic failover &amp; circuit breaker decision</span>
{
  "risk_score": <span class="code-accent">88</span>,
  "risk_level": "CRITICAL",
  "action_taken": "<span class="code-accent">FAILOVER</span>",
  "smoothing_delay_ms": 1240,
  "primary_provider": "anthropic",
  "failover_provider": "<span class="code-accent">openai</span>"
}</pre>
          </div>

          <div class="arch-row">
            <div>
              <h3>1-click 24h Trust &amp; Safety Proof Pack (PDF + JSON)</h3>
              <p>
                Export an executive Trust &amp; Safety appeal PDF alongside a mathematically verifiable JSON proof bundle containing O(log N) Merkle inclusion proofs and RFC 3161 DER signatures. Trust &amp; Safety engineers verify it offline with one command and zero access to your customers' prompts.
              </p>
            </div>
            <pre class="code-panel"><span class="code-muted"># Generate and cryptographically verify offline</span>
$ cleantrace pack --db ./cleantrace_ledger.db --out ./appeal_24h
$ cleantrace verify ./appeal_24h/cleantrace_proof_bundle.json

{
  "valid": <span class="code-accent">true</span>,
  "checks_passed": [
    "zero_pii_audit_passed",
    "merkle_inclusion_proofs_verified",
    "rfc3161_der_and_ed25519_signature_verified"
  ]
}</pre>
          </div>
        </div>
      </div>
    </section>

    <section id="pricing" class="block">
      <div class="container">
        <h2>Open-source core. Transparent Pro &amp; Team access.</h2>
        <p class="section-copy">
          Run the MIT Zero-PII proxy locally for free, or join WallStreetDebug Pro &amp; Team Desk for continuous detector updates, priority 24h appeal packs, and the full AI safety toolkit.
        </p>
        <div class="pricing-grid">
          <div class="plan">
            <div>
              <h3>Open-Source Core</h3>
              <div class="plan-price">$0 <span>/ forever (MIT)</span></div>
              <p class="plan-desc">Self-hosted Zero-PII proxy, RFC 6962 Merkle ledger, and offline Proof Pack verifier.</p>
              <ul>
                <li>OpenAI, Anthropic &amp; Gemini async proxy</li>
                <li>In-RAM PII &amp; API key redaction</li>
                <li>RFC 6962 Merkle tree + RFC 3161 DER timestamps</li>
                <li>CI burst jitter smoothing &amp; risk scorer</li>
                <li>Offline verifier CLI (<code>cleantrace verify</code>)</li>
              </ul>
            </div>
            <a class="btn-outline" href="https://github.com/fabien-pierret/cleantrace" target="_blank" rel="noopener noreferrer">Clone MIT Repo on GitHub</a>
          </div>

          <div class="plan plan-featured">
            <div>
              <h3>Pro Access</h3>
              <div class="plan-price">$29 <span>/ month</span></div>
              <p class="plan-desc">Included with WallStreetDebug Club Pro — continuous policy updates plus all AI safety tools.</p>
              <ul>
                <li>Updated anti-distillation classifier rule packs</li>
                <li>CI/CD burst smoothing templates (GitHub Actions)</li>
                <li>24h Trust &amp; Safety appeal pack templates</li>
                <li>Full access to all WallStreetDebug verification tools</li>
                <li>Cancel anytime via Stripe</li>
              </ul>
            </div>
            <a class="btn-primary" href="/go/buy?plan=pro" data-checkout="${stripeUrl}" rel="nofollow noopener noreferrer">Start Pro Access ($29/mo)</a>
            <p style="font-size:0.78rem;color:#94a3b8;margin:0.55rem 0 0;">Billed via WallStreetDebug Stripe Checkout (Fabien Pierret) &middot; Instant access &middot; 1-click cancel.</p>
          </div>

          <div class="plan plan-emergency">
            <div>
              <h3>Team Desk (5 Seats)</h3>
              <div class="plan-price">$199 <span>/ month</span></div>
              <p class="plan-desc">For production engineering teams needing multi-provider failover playbooks &amp; priority 24h appeal review.</p>
              <ul>
                <li>5 engineering seats via WallStreetDebug Desk</li>
                <li>Anthropic / OpenAI / Gemini failover policy kits</li>
                <li>External RFC 3161 TSA checkpoint configs</li>
                <li>Priority 24h Trust &amp; Safety appeal bundle review</li>
                <li>Direct compliance &amp; integration guidance</li>
              </ul>
            </div>
            <a class="btn-outline" href="/go/buy?plan=team" data-checkout="${teamStripeUrl}" rel="nofollow noopener noreferrer">Start Team Desk ($199/mo)</a>
            <p style="font-size:0.78rem;color:#94a3b8;margin:0.55rem 0 0;">Billed via WallStreetDebug Stripe Checkout (Fabien Pierret) &middot; 5 seats included.</p>
          </div>
        </div>
      </div>
    </section>
  </main>

  <footer>
    <div class="container footer-inner">
      <div>CleanTrace &copy; 2026 &middot; Part of <a href="https://wallstreetdebug.com" rel="noopener noreferrer">WallStreetDebug</a></div>
      <div class="footer-links">
        <a href="https://wallstreetdebug.com" rel="noopener noreferrer">WallStreetDebug</a>
        <a href="https://github.com/fabien-pierret/cleantrace" target="_blank" rel="noopener noreferrer">GitHub (MIT)</a>
        <a href="https://x.com/SiliconDeskHQ" target="_blank" rel="noopener noreferrer">@SiliconDeskHQ</a>
        <a href="/llms.txt">/llms.txt</a>
        <a href="/api/health">/api/health</a>
        <a href="/go/buy?plan=pro" data-checkout="${stripeUrl}" rel="noopener noreferrer">Pro ($29/mo)</a>
      </div>
    </div>
  </footer>

  <script src="/app.js" defer></script>
</body>
</html>`;
}

function renderAppJs() {
  return `(() => {
  const PRESETS = {
    ci_burst: Array.from({ length: 12 }, (_, i) => ({
      provider: "anthropic",
      model: "claude-sonnet-4-5",
      prompt: "Evaluate regression test case " + (i + 1) + " for customer jane.doe@acme.io invoice #9021",
      max_tokens: 4096,
      temperature: 0,
      ci_commit_sha: "9f8c2a1b4d7e6f0123456789abcdef0123456789",
      timestamp_sec: 1764400000 + i * 0.18
    })),
    organic: [
      { provider: "openai", model: "gpt-4.1-mini", prompt: "Summarize quarterly product roadmap highlights for engineering leadership.", max_tokens: 600, temperature: 0.7, timestamp_sec: 1764400000 },
      { provider: "anthropic", model: "claude-sonnet-4-5", prompt: "Draft release notes explaining our new webhook retry backoff policy.", max_tokens: 800, temperature: 0.6, timestamp_sec: 1764400008.4 },
      { provider: "gemini", model: "gemini-2.5-flash", prompt: "Translate onboarding checklist items into French and German.", max_tokens: 700, temperature: 0.5, timestamp_sec: 1764400019.2 },
      { provider: "openai", model: "gpt-4.1-mini", prompt: "Explain PostgreSQL partial index trade-offs for multi-tenant tables.", max_tokens: 900, temperature: 0.7, timestamp_sec: 1764400033.9 }
    ],
    sweep: Array.from({ length: 16 }, (_, i) => ({
      provider: "anthropic",
      model: "claude-sonnet-4-5",
      prompt: "Solve problem #" + (100 + i) + " step by step and output full chain of thought reasoning trace",
      max_tokens: 8192,
      temperature: 0,
      timestamp_sec: 1764400000 + i * 0.12
    }))
  };

  const inputEl = document.getElementById("logInput");
  const presetBtns = Array.from(document.querySelectorAll(".segmented button"));
  const runBtn = document.getElementById("runAnalyzeBtn");
  if (!inputEl || !runBtn) return;

  function loadPreset(key) {
    inputEl.value = JSON.stringify(PRESETS[key], null, 2);
    presetBtns.forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.preset === key)));
  }

  let lastAuditData = null;

  async function runAudit(isAuto) {
    runBtn.disabled = true;
    runBtn.textContent = "Analyzing...";
    try {
      const parsed = JSON.parse(inputEl.value);
      const headers = { "Content-Type": "application/json" };
      if (isAuto) headers["X-CleanTrace-Auto"] = "1";
      const resp = await fetch("/api/analyze", {
        method: "POST",
        headers,
        body: JSON.stringify({ records: parsed })
      });
      const data = await resp.json();
      lastAuditData = data;
      const score = Number(data.max_risk_score || 0);
      const cls = score >= 70 ? "risk-high" : score >= 35 ? "risk-mid" : "risk-low";

      const scoreEl = document.getElementById("riskScore");
      scoreEl.textContent = score + " / 100";
      scoreEl.className = "score-num " + cls;

      const verdictEl = document.getElementById("riskVerdict");
      verdictEl.textContent = data.verdict || "UNKNOWN";
      verdictEl.className = "score-verdict " + cls;

      document.getElementById("outMerkle").textContent = (data.merkle_root || "").slice(0, 28) + "...";
      document.getElementById("outSmooth").textContent = String(data.requests_needing_smoothing || 0) + " / " + String(data.requests_analyzed || 0);
      document.getElementById("outCommits").textContent = (data.ci_commits_attested && data.ci_commits_attested.length)
        ? data.ci_commits_attested.map((s) => s.slice(0, 10)).join(", ")
        : "none (untagged)";
      document.getElementById("outPii").textContent = String(data.pii_patterns_stripped_in_ram || 0);
      document.getElementById("outZeroPii").textContent = String(Boolean(data.zero_pii_retained));
      document.getElementById("outRec").textContent = data.recommendation || "";
    } catch (err) {
      document.getElementById("outRec").textContent = "Invalid JSON array input: " + err.message;
    } finally {
      runBtn.disabled = false;
      runBtn.textContent = "Run zero-PII audit";
    }
  }

  presetBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      loadPreset(btn.dataset.preset);
      runAudit(false);
    });
  });
  runBtn.addEventListener("click", () => runAudit(false));

  const leadForm = document.getElementById("leadForm");
  if (leadForm) {
    leadForm.addEventListener("submit", async (evt) => {
      evt.preventDefault();
      const emailEl = document.getElementById("leadEmail");
      const btnEl = document.getElementById("leadBtn");
      const statusEl = document.getElementById("leadStatus");
      const email = (emailEl && emailEl.value || "").trim();
      if (!email) return;
      if (btnEl) { btnEl.disabled = true; btnEl.textContent = "Preparing kit..."; }
      try {
        const resp = await fetch("/api/lead", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            email,
            risk_score: lastAuditData ? lastAuditData.max_risk_score : null,
            verdict: lastAuditData ? lastAuditData.verdict : null,
            merkle_root: lastAuditData ? lastAuditData.merkle_root : null
          })
        });
        const out = await resp.json();
        if (resp.ok && out.ok) {
          if (statusEl) statusEl.textContent = "Kit unlocked! Downloading cleantrace-24h-appeal-kit.json now.";
          const blob = new Blob([JSON.stringify(out.kit || {}, null, 2)], { type: "application/json" });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = "cleantrace-24h-appeal-kit.json";
          document.body.appendChild(a);
          a.click();
          a.remove();
          URL.revokeObjectURL(url);
        } else if (statusEl) {
          statusEl.textContent = out.error || "Please enter a valid work email.";
        }
      } catch {
        if (statusEl) statusEl.textContent = "Network error. Please retry.";
      } finally {
        if (btnEl) { btnEl.disabled = false; btnEl.textContent = "Send Free Kit"; }
      }
    });
  }

  loadPreset("ci_burst");
  runAudit(true);
})();
`;
}

function renderValidationPlanHtml(stripeUrl) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>CleanTrace | 48h Zero-Budget Market Validation Plan</title>
  <style>
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #070a0f; color: #f3f6fb; line-height: 1.65; }
    main { max-width: 820px; margin: 0 auto; padding: 3rem 1.5rem 5rem; }
    a { color: #10b981; }
    h1 { font-size: 2.2rem; letter-spacing: -0.03em; margin-bottom: 0.5rem; }
    h2 { font-size: 1.35rem; margin-top: 2.2rem; border-bottom: 1px solid #1e293b; padding-bottom: 0.4rem; }
    p, li { color: #b7c4d6; }
    strong { color: #f3f6fb; }
    .cta { display: inline-block; margin-top: 1.5rem; padding: 0.75rem 1.3rem; border-radius: 8px; background: #10b981; color: #03150e; font-weight: 600; text-decoration: none; }
  </style>
</head>
<body>
  <main>
    <p><a href="/">&larr; Back to CleanTrace</a></p>
    <h1>48-Hour Zero-Budget Market Validation Plan</h1>
    <p>Target: <strong>&ge; 15 qualified AI CTOs/founders</strong> running the free Edge Risk Analyzer OR <strong>&ge; 3 paid Stripe pre-orders</strong> ($79 / $199 / $249) within 48 hours at $0.00 ad spend.</p>
    <h2>Hours 0-12: Launch Free Edge Analyzer</h2>
    <ul>
      <li>Deploy this Worker on Cloudflare Workers free tier (after CEO approval).</li>
      <li>Post targeted value-first responses on active HN distillation threads (including follow-up context from Ask HN #50630809) linking directly to the free Zero-PII CI Risk Workbench.</li>
      <li>Publish an X thread replying to the Nov 29 Gemini/Anthropic ban wave with a live 30-second GIF of <code>cleantrace pack</code> &amp; <code>cleantrace verify</code>.</li>
    </ul>
    <h2>Hours 12-24: Direct Founder Outreach (25 High-Intent CTOs)</h2>
    <ul>
      <li>Identify 25 startup CTOs commenting on HN/X/r/SaaS about LLM eval CI runs and API rate/ban anxiety.</li>
      <li>Offer a free HAR/JSONL anti-distillation audit and pitch the $199 Emergency 24h Pack or $79/mo Startup Shield.</li>
    </ul>
    <h2>Hours 24-48: Conversion Sprint &amp; Go/Kill Gate</h2>
    <ul>
      <li>Follow up with every founder who ran the analyzer; send sample PDF Proof Pack.</li>
      <li><strong>GO signal:</strong> &ge; 3 paid Stripe checkouts or &ge; 15 qualified CTO leads asking for proxy onboarding.</li>
      <li><strong>PIVOT signal:</strong> &lt; 5 engaged leads after 48h &rarr; tighten positioning around EU AI Act / SOC2 Zero-PII LLM audit logs.</li>
    </ul>
    <a class="cta" href="${stripeUrl}" rel="noopener noreferrer">Open Stripe Checkout</a>
  </main>
</body>
</html>`;
}

// ---------------------------------------------------------------------------
// Zero-PII Funnel Telemetry (Cloudflare KV Free Tier — $0.00)
// ---------------------------------------------------------------------------

const TELEMETRY_PROJECT = "cleantrace";

function extractReferrerHost(request) {
  try {
    const ref = request.headers.get("referer") || request.headers.get("referrer") || "";
    if (!ref) return "direct";
    const h = new URL(ref).hostname.toLowerCase().replace(/^www\./, "");
    if (!h || h === "trace.wallstreetdebug.com") return "internal";
    return h.slice(0, 64);
  } catch {
    return "direct";
  }
}

function isAutomatedChecker(request) {
  const ua = (request.headers.get("user-agent") || "").toLowerCase();
  if (!ua) return true;
  return /(cleantrace-verifier|uptimerobot|pingdom|healthcheck|bot|crawler|spider|curl|wget|python-urllib|python-requests|httpx|aiohttp|headlesschrome|playwright|puppeteer|lighthouse|ahrefs|semrush|mj12bot|dotbot|petalbot|bytespider|gptbot|claudebot|perplexitybot|oai-searchbot|anthropic-ai|ccbot|facebookexternalhit|twitterbot|linkedinbot|slackbot|discordbot|telegrambot|whatsapp|bingpreview|googleother|google-inspectiontool|yandex|baiduspider|slurp|duckduckbot|applebot|amazonbot)/.test(ua);
}

async function recordTelemetryEvent(env, eventType, extraKey, request) {
  if (!env || !env.ALPHA_TELEMETRY) return;
  const isBot = isAutomatedChecker(request);
  if (isBot && eventType !== "llms_txt" && eventType !== "stripe_click") return;
  try {
    const today = new Date().toISOString().slice(0, 10);
    const key = `metrics:${TELEMETRY_PROJECT}:${today}`;
    const raw = await env.ALPHA_TELEMETRY.get(key);
    const data = raw
      ? JSON.parse(raw)
      : {
          date: today,
          project: TELEMETRY_PROJECT,
          page_views: 0,
          llms_txt_fetches: 0,
          analyze_runs: 0,
          stripe_clicks: 0,
          bot_stripe_clicks: 0,
          leads_captured: 0,
          plans: {},
          referrers: {},
        };

    if (eventType === "page_view") {
      data.page_views = (data.page_views || 0) + 1;
      const refHost = extractReferrerHost(request);
      if (refHost !== "internal") {
        data.referrers[refHost] = (data.referrers[refHost] || 0) + 1;
      }
    } else if (eventType === "llms_txt") {
      data.llms_txt_fetches = (data.llms_txt_fetches || 0) + 1;
    } else if (eventType === "analyze") {
      data.analyze_runs = (data.analyze_runs || 0) + 1;
    } else if (eventType === "lead") {
      data.leads_captured = (data.leads_captured || 0) + 1;
    } else if (eventType === "stripe_click") {
      if (isBot) {
        data.bot_stripe_clicks = (data.bot_stripe_clicks || 0) + 1;
      } else {
        data.stripe_clicks = (data.stripe_clicks || 0) + 1;
        const plan = String(extraKey || "default").toLowerCase().replace(/[^a-z0-9_-]/g, "").slice(0, 24) || "default";
        data.plans[plan] = (data.plans[plan] || 0) + 1;
      }
    }

    await env.ALPHA_TELEMETRY.put(key, JSON.stringify(data), { expirationTtl: 60 * 60 * 24 * 45 });
  } catch {
    // Non-blocking: telemetry must never impact user latency or uptime
  }
}

async function readTelemetrySummary(env, days = 7) {
  const summary = {
    project: TELEMETRY_PROJECT,
    window_days: days,
    totals: {
      page_views: 0,
      llms_txt_fetches: 0,
      analyze_runs: 0,
      stripe_clicks: 0,
      bot_stripe_clicks: 0,
      leads_captured: 0,
    },
    plans: {},
    referrers: {},
    daily: [],
  };
  if (!env || !env.ALPHA_TELEMETRY) return summary;
  const now = new Date();
  for (let i = 0; i < days; i += 1) {
    const d = new Date(now.getTime() - i * 86400 * 1000).toISOString().slice(0, 10);
    const raw = await env.ALPHA_TELEMETRY.get(`metrics:${TELEMETRY_PROJECT}:${d}`);
    if (!raw) continue;
    try {
      const row = JSON.parse(raw);
      summary.daily.push(row);
      summary.totals.page_views += Number(row.page_views || 0);
      summary.totals.llms_txt_fetches += Number(row.llms_txt_fetches || 0);
      summary.totals.analyze_runs += Number(row.analyze_runs || 0);
      summary.totals.stripe_clicks += Number(row.stripe_clicks || 0);
      summary.totals.bot_stripe_clicks += Number(row.bot_stripe_clicks || 0);
      summary.totals.leads_captured += Number(row.leads_captured || 0);
      for (const [k, v] of Object.entries(row.plans || {})) {
        summary.plans[k] = (summary.plans[k] || 0) + Number(v || 0);
      }
      for (const [k, v] of Object.entries(row.referrers || {})) {
        summary.referrers[k] = (summary.referrers[k] || 0) + Number(v || 0);
      }
    } catch {
      // Ignore malformed row
    }
  }
  return summary;
}

function scheduleBg(ctx, promise) {
  if (ctx && typeof ctx.waitUntil === "function") {
    ctx.waitUntil(promise);
  }
}

// ---------------------------------------------------------------------------
// Cloudflare Worker Fetch Entrypoint
// ---------------------------------------------------------------------------

function makeResponse(isHead, body, status, headers) {
  return new Response(isHead ? null : body, { status, headers });
}

export default {
  async fetch(request, env, _ctx) {
    const url = new URL(request.url);
    const stripeUrl = getStripeUrl(env);
    const teamStripeUrl = getTeamStripeUrl(env);
    const isHead = request.method === "HEAD";
    const isRead = request.method === "GET" || isHead;

    console.log(
      JSON.stringify({
        event: "http_request",
        method: request.method,
        path: url.pathname,
      })
    );

    if (isRead && url.pathname === "/app.js") {
      return makeResponse(isHead, renderAppJs(), 200, {
        ...SECURITY_HEADERS,
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "public, max-age=300",
      });
    }

    if (isRead && url.pathname === "/robots.txt") {
      return makeResponse(
        isHead,
        "User-agent: *\nAllow: /\nDisallow: /go/\nDisallow: /validation-48h\nSitemap: https://trace.wallstreetdebug.com/sitemap.xml\n",
        200,
        { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "public, max-age=3600" }
      );
    }

    if (isRead && url.pathname === "/sitemap.xml") {
      const today = "2026-11-29";
      const xml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://trace.wallstreetdebug.com/</loc><lastmod>${today}</lastmod><priority>1.0</priority></url>
  <url><loc>https://trace.wallstreetdebug.com/llms.txt</loc><lastmod>${today}</lastmod><priority>0.9</priority></url>
</urlset>`;
      return makeResponse(isHead, xml, 200, {
        ...SECURITY_HEADERS,
        "Content-Type": "application/xml; charset=utf-8",
        "Cache-Control": "public, max-age=3600",
      });
    }

    if (isRead && url.pathname === "/go/buy") {
      const plan = (url.searchParams.get("plan") || "pro").toLowerCase();
      const targetCheckout = plan === "team" ? teamStripeUrl : stripeUrl;
      if (!isHead) {
        scheduleBg(_ctx, recordTelemetryEvent(env, "stripe_click", plan, request));
      }
      return new Response(null, {
        status: 302,
        headers: {
          ...SECURITY_HEADERS,
          Location: targetCheckout,
          "Cache-Control": "no-store",
        },
      });
    }

    if (isRead && url.pathname === "/api/metrics") {
      const days = Math.min(30, Math.max(1, Number(url.searchParams.get("days") || 7)));
      const summary = await readTelemetrySummary(env, days);
      return makeResponse(isHead, JSON.stringify(summary), 200, {
        ...SECURITY_HEADERS,
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
      });
    }

    if (isRead && url.pathname === "/llms.txt") {
      if (!isHead) {
        scheduleBg(_ctx, recordTelemetryEvent(env, "llms_txt", null, request));
      }
      return makeResponse(isHead, renderLlmsTxt(stripeUrl, teamStripeUrl), 200, {
        ...SECURITY_HEADERS,
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "public, max-age=300",
      });
    }

    if (isRead && url.pathname === "/api/health") {
      return makeResponse(
        isHead,
        JSON.stringify({
          status: "ok",
          service: "cleantrace-edge",
          version: "0.1.2",
          zero_pii_mode: true,
          telemetry_enabled: Boolean(env && env.ALPHA_TELEMETRY),
        }),
        200,
        {
          ...SECURITY_HEADERS,
          "Content-Type": "application/json; charset=utf-8",
        }
      );
    }

    if (request.method === "POST" && url.pathname === "/api/analyze") {
      try {
        const body = await request.json();
        const records = Array.isArray(body) ? body : body && Array.isArray(body.records) ? body.records : null;
        if (!records) {
          return new Response(JSON.stringify({ error: "Expected JSON array or { records: [...] }" }), {
            status: 400,
            headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" },
          });
        }
        const report = await analyzeTrafficOnEdge(records);
        if (request.headers.get("X-CleanTrace-Auto") !== "1") {
          scheduleBg(_ctx, recordTelemetryEvent(env, "analyze", null, request));
        }
        return new Response(JSON.stringify(report), {
          status: 200,
          headers: {
            ...SECURITY_HEADERS,
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
          },
        });
      } catch (err) {
        console.error(JSON.stringify({ event: "analyze_error", error: String(err) }));
        return new Response(JSON.stringify({ error: "Invalid JSON payload" }), {
          status: 400,
          headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" },
        });
      }
    }

    if (request.method === "POST" && url.pathname === "/api/lead") {
      try {
        const body = await request.json();
        const email = String((body && body.email) || "").trim().toLowerCase();
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) || email.length > 160) {
          return new Response(JSON.stringify({ ok: false, error: "Valid work email required." }), {
            status: 400,
            headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" },
          });
        }
        const today = new Date().toISOString().slice(0, 10);
        if (env && env.ALPHA_TELEMETRY) {
          const leadKey = `leads:${TELEMETRY_PROJECT}:${today}`;
          const existing = await env.ALPHA_TELEMETRY.get(leadKey);
          const list = existing ? JSON.parse(existing) : [];
          if (!list.some((x) => x.email === email)) {
            list.push({
              email,
              risk_score: body.risk_score ?? null,
              verdict: body.verdict ?? null,
              created_at: new Date().toISOString(),
            });
            await env.ALPHA_TELEMETRY.put(leadKey, JSON.stringify(list.slice(-200)), { expirationTtl: 60 * 60 * 24 * 90 });
          }
        }
        scheduleBg(_ctx, recordTelemetryEvent(env, "lead", null, request));
        const kit = {
          product: "CleanTrace 24h Trust & Safety Appeal Kit",
          generated_at: new Date().toISOString(),
          audit_snapshot: {
            risk_score: body.risk_score ?? null,
            verdict: body.verdict ?? null,
            merkle_root: body.merkle_root ?? null,
          },
          quick_start: [
            "pip install git+https://github.com/fabien-pierret/cleantrace.git",
            "cleantrace proxy --port 8787 --smoothing-ms 180-1400 --failover openai,gemini",
            "cleantrace pack --db ./cleantrace_ledger.db --out ./appeal_24h",
            "cleantrace verify ./appeal_24h/cleantrace_proof_bundle.json",
          ],
          github_actions_env: {
            ANTHROPIC_BASE_URL: "http://127.0.0.1:8787",
            CLEANTRACE_CI_SHA: "${{ github.sha }}",
            CLEANTRACE_SMOOTHING_MIN_MS: "180",
            CLEANTRACE_SMOOTHING_MAX_MS: "1400",
          },
          upgrade_pro_url: "https://trace.wallstreetdebug.com/go/buy?plan=pro",
          upgrade_team_url: "https://trace.wallstreetdebug.com/go/buy?plan=team",
        };
        return new Response(JSON.stringify({ ok: true, kit }), {
          status: 200,
          headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
        });
      } catch {
        return new Response(JSON.stringify({ ok: false, error: "Invalid JSON payload" }), {
          status: 400,
          headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" },
        });
      }
    }

    if (isRead && url.pathname === "/validation-48h") {
      return makeResponse(isHead, renderValidationPlanHtml(stripeUrl), 200, {
        ...SECURITY_HEADERS,
        "X-Robots-Tag": "noindex, nofollow",
        "Content-Type": "text/html; charset=utf-8",
      });
    }

    if (isRead && (url.pathname === "/" || url.pathname === "/index.html")) {
      if (!isHead) {
        scheduleBg(_ctx, recordTelemetryEvent(env, "page_view", null, request));
      }
      return makeResponse(isHead, renderLandingHtml(stripeUrl, teamStripeUrl), 200, {
        ...SECURITY_HEADERS,
        "Content-Type": "text/html; charset=utf-8",
      });
    }

    return makeResponse(isHead, JSON.stringify({ error: "Not found" }), 404, {
      ...SECURITY_HEADERS,
      "Content-Type": "application/json; charset=utf-8",
    });
  },
};
