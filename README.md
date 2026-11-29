# CleanTrace

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](./LICENSE)
[![Live Edge Auditor](https://img.shields.io/badge/Live_Demo-trace.wallstreetdebug.com-0ea5e9.svg)](https://trace.wallstreetdebug.com)
[![Agent Spec](https://img.shields.io/badge/AEO-%2Fllms.txt-8b5cf6.svg)](https://trace.wallstreetdebug.com/llms.txt)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776ab.svg)](./pyproject.toml)

**Zero-PII cryptographic attestation proxy, anti-distillation false-positive shield, and 24-hour Trust & Safety Proof Pack generator for OpenAI, Anthropic, and Gemini APIs.**

🌐 **Live 5-second Edge CI Log Auditor:** [https://trace.wallstreetdebug.com](https://trace.wallstreetdebug.com)  
🤖 **Machine-readable Agent Spec (`/llms.txt`):** [https://trace.wallstreetdebug.com/llms.txt](https://trace.wallstreetdebug.com/llms.txt)

---

## Why CleanTrace Exists

Frontier AI labs (Anthropic, OpenAI, Google) run automated anti-distillation classifiers that increasingly trigger **24-hour suspension ultimatums** against legitimate engineering teams running CI regression benchmarks, structured extraction pipelines, or batch evals.

When flagged, teams hit an impossible trap:
1. **You have 24 hours** to prove your API traffic is legitimate application usage — not model distillation.
2. **You cannot send raw prompt logs** to Trust & Safety without violating customer NDAs, SOC2, HIPAA, or GDPR.
3. **238+ open-source LLM proxies** route requests and track spend, but **zero** generate tamper-evident, Zero-PII cryptographic proof of non-distillation.

Verified primary incidents (Nov 2026):
- [Ask HN #50630809](https://news.ycombinator.com/item?id=50630809) (*"Anthropic is accusing my company of distilling. How can I prove I'm not?"* — 478 pts, 364 comments)
- [X `@complex_maths`](https://twitter.com/complex_maths/status/2126864616538165581) (552k+ views on automated Google/Gemini account ban blast radius & false positives)

---

## What CleanTrace Does

1. **Zero-PII Attestation Proxy (`cleantrace/zero_pii.py`, `cleantrace/proxy.py`)**
   - Drop-in async proxy for OpenAI (`/v1/chat/completions`, `/v1/responses`), Anthropic (`/v1/messages`), and Gemini (`/v1beta/models/*:generateContent`).
   - Strips emails, JWTs, API keys, UUIDs, SSNs, IPs, URLs, and quoted strings **in RAM before persistence**; stores only salted SHA-256 prompt-skeleton hashes, Shannon entropy, timing metrics, and Git CI commit SHAs.
2. **RFC 6962 Merkle Ledger + RFC 3161 Timestamping (`cleantrace/merkle.py`, `cleantrace/rfc3161.py`)**
   - Records every attested request in a domain-separated RFC 6962 SHA-256 Merkle Tree (`0x00` leaves / `0x01` nodes) with `O(log N)` inclusion proofs.
   - Anchors Merkle roots with genuine ASN.1 DER RFC 3161 `TimeStampReq` / `TSTInfo` tokens (local Ed25519 signing or external RFC 3161 TSA).
3. **Preventive Anti-Distillation False-Positive Shield (`cleantrace/detector.py`)**
   - Real-time `0–100` ban-risk scoring across 5 dimensions: burst RPS, robotic inter-arrival jitter CV, template repetition, extraction asymmetry, and CI commit provenance.
   - Automatic randomized CI burst smoothing + cross-provider failover with circuit breakers.
4. **1-Click 24h Trust & Safety Proof Pack (`cleantrace/evidence_pack.py`)**
   - Generates `cleantrace_proof_bundle.json` (Merkle root, inclusion proofs, RFC 3161 DER, Zero-PII audit report) + a pure-Python `cleantrace_trust_safety_pack.pdf`.
   - 100% offline cryptographic verification via `cleantrace verify`.

---

## Try It in 5 Seconds (No Install)

Run a live Zero-PII risk check against the stateless Cloudflare Edge Worker ([trace.wallstreetdebug.com](https://trace.wallstreetdebug.com)):

```bash
curl -s https://trace.wallstreetdebug.com/api/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "records": [
      {"provider": "anthropic", "model": "claude-sonnet-4-5", "prompt": "Score ticket alice@acme.com", "max_tokens": 4096, "temperature": 0.0, "timestamp_sec": 1764400000.0},
      {"provider": "anthropic", "model": "claude-sonnet-4-5", "prompt": "Score ticket bob@acme.com", "max_tokens": 4096, "temperature": 0.0, "timestamp_sec": 1764400000.2}
    ]
  }'
```

---

## Local Quickstart (Python 3.11+)

```bash
git clone https://github.com/fabien-pierret/cleantrace.git
cd cleantrace
pip install -e ".[dev]"
pytest -v
```

### Start the Zero-PII Attestation Proxy

```bash
cleantrace proxy --host 127.0.0.1 --port 8787 --db ./cleantrace_ledger.db
```

Control endpoints:
- `GET /_cleantrace/health`
- `GET /_cleantrace/stats`
- `POST /_cleantrace/analyze`
- `POST /_cleantrace/evidence-pack`
- `POST /_cleantrace/verify`

### Generate & Verify a 24h Trust & Safety Proof Pack

```bash
cleantrace pack --db ./cleantrace_ledger.db --out ./evidence_pack_out
cleantrace verify ./evidence_pack_out/cleantrace_proof_bundle.json
```

---

## Repository Layout

```text
cleantrace/
├── zero_pii.py        # In-RAM PII redaction, prompt skeletonizer, Shannon entropy, leak auditor
├── merkle.py          # RFC 6962 domain-separated SHA-256 Merkle Tree & SQLite ledger
├── rfc3161.py         # ASN.1 DER RFC 3161 TimeStampReq/TSTInfo encoder, Ed25519 + TSA client
├── detector.py        # 0-100 false-positive risk scorer, CI burst smoother, multi-provider failover
├── evidence_pack.py   # 1-click 24h Trust & Safety Proof Pack (verifiable JSON + pure-Python PDF)
├── proxy.py           # Async OpenAI/Anthropic/Gemini proxy + /_cleantrace/* control API
└── cli.py             # CLI: cleantrace proxy | analyze | pack | verify
tests/
└── test_core.py       # 25 unit, tamper-resistance, E2E proxy, PDF & Worker verification tests
worker/
├── wrangler.toml      # Cloudflare Workers deployment config
└── src/index.js       # Edge landing page, stateless /api/analyze workbench, /llms.txt, SEO/AEO
```

---

## Managed Shield & 24h Emergency Appeal Pack

CleanTrace's core proxy, Merkle ledger, and offline verifier are **100% open-source (MIT)**.  
Need hosted RFC 3161 external TSA anchoring, multi-provider failover, or an urgent 24h Trust & Safety appeal bundle?

👉 **[trace.wallstreetdebug.com](https://trace.wallstreetdebug.com)**

## License

MIT — © 2026 [Fabien Pierret](https://wallstreetdebug.com)
