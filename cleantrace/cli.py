"""CleanTrace CLI — Run proxy, analyze HAR/JSONL logs, export & verify 24h Proof Packs."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from aiohttp import web

from cleantrace.detector import analyze_traffic_logs
from cleantrace.evidence_pack import generate_evidence_pack, verify_evidence_bundle
from cleantrace.merkle import MerkleLedger
from cleantrace.proxy import CleanTraceProxy, ProxyConfig
from cleantrace.rfc3161 import LocalRFC3161Authority


def _cmd_proxy(args: argparse.Namespace) -> int:
    cfg = ProxyConfig(
        db_path=args.db,
        organization_id=args.org_id,
    )
    proxy = CleanTraceProxy(config=cfg)
    app = proxy.build_app()
    print(f"CleanTrace Zero-PII Attestation Proxy listening on http://{args.host}:{args.port}")
    print(f"Ledger DB: {args.db} | TSA Key Fingerprint: {proxy.tsa.key_fingerprint}")
    web.run_app(app, host=args.host, port=args.port, print=None)
    return 0


def _cmd_analyze(args: argparse.Namespace) -> int:
    path = Path(args.input)
    text = path.read_text(encoding="utf-8").strip()
    if text.startswith("["):
        records = json.loads(text)
    elif text.startswith("{"):
        parsed = json.loads(text)
        # Support HAR files as well as {"records": [...]}
        if "log" in parsed and "entries" in parsed["log"]:
            records = []
            for entry in parsed["log"]["entries"]:
                req = entry.get("request", {})
                url = str(req.get("url", ""))
                post_text = (req.get("postData") or {}).get("text", "{}")
                try:
                    payload = json.loads(post_text)
                except Exception:
                    payload = {}
                provider = (
                    "anthropic"
                    if "anthropic" in url or "/v1/messages" in url
                    else "gemini"
                    if "generativelanguage" in url or "generateContent" in url
                    else "openai"
                )
                hdrs = {h.get("name", ""): h.get("value", "") for h in req.get("headers", []) if isinstance(h, dict)}
                records.append({"provider": provider, "endpoint": url, "payload": payload, "headers": hdrs})
        else:
            records = parsed.get("records", [parsed])
    else:
        records = [json.loads(line) for line in text.splitlines() if line.strip()]

    report = analyze_traffic_logs(records)
    print(json.dumps(report, indent=2))
    return 0


def _cmd_pack(args: argparse.Namespace) -> int:
    ledger = MerkleLedger(args.db)
    tsa = LocalRFC3161Authority()
    try:
        bundle = generate_evidence_pack(
            ledger=ledger,
            tsa=tsa,
            organization_id=args.org_id,
            incident_reference=args.incident,
            window_hours=args.hours,
            include_all_window=args.all,
            output_dir=args.out,
        )
        print(
            json.dumps(
                {
                    "status": "generated",
                    "output_dir": str(Path(args.out).resolve()),
                    "merkle_root": bundle["cryptographic_anchor"]["merkle_root"],
                    "tree_size": bundle["cryptographic_anchor"]["tree_size"],
                    "zero_pii_audit": bundle["zero_pii_audit"]["status"],
                    "bundle_sha256": bundle["bundle_sha256"],
                },
                indent=2,
            )
        )
    finally:
        ledger.close()
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
    report = verify_evidence_bundle(bundle)
    print(json.dumps(report.to_dict(), indent=2))
    return 0 if report.valid else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cleantrace",
        description="CleanTrace — Zero-PII Merkle Attestation & Anti-Distillation Shield CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_proxy = sub.add_parser("proxy", help="Start the local OpenAI/Anthropic/Gemini attestation proxy")
    p_proxy.add_argument("--host", default="127.0.0.1")
    p_proxy.add_argument("--port", type=int, default=8787)
    p_proxy.add_argument("--db", default="./cleantrace_ledger.db")
    p_proxy.add_argument("--org-id", default="org_cleantrace_local")
    p_proxy.set_defaults(func=_cmd_proxy)

    p_analyze = sub.add_parser("analyze", help="Analyze HAR or JSONL LLM logs for false-positive distillation risk")
    p_analyze.add_argument("input", help="Path to HAR, JSON, or JSONL log file")
    p_analyze.set_defaults(func=_cmd_analyze)

    p_pack = sub.add_parser("pack", help="Generate a 1-click 24h Trust & Safety Proof Pack (JSON + PDF)")
    p_pack.add_argument("--db", default="./cleantrace_ledger.db")
    p_pack.add_argument("--out", default="./evidence_pack_out")
    p_pack.add_argument("--org-id", default="org_cleantrace_local")
    p_pack.add_argument("--incident", default="TS-24H-APPEAL")
    p_pack.add_argument("--hours", type=int, default=24)
    p_pack.add_argument("--all", action="store_true", help="Include entire ledger regardless of window")
    p_pack.set_defaults(func=_cmd_pack)

    p_verify = sub.add_parser("verify", help="Cryptographically verify a CleanTrace JSON Proof Pack offline")
    p_verify.add_argument("bundle", help="Path to cleantrace_proof_bundle.json")
    p_verify.set_defaults(func=_cmd_verify)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
