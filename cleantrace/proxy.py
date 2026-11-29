"""Lightweight Async LLM Attestation Proxy compatible with OpenAI, Anthropic, and Gemini.

Exposes:
  - OpenAI:    POST /v1/chat/completions, POST /v1/responses
  - Anthropic: POST /v1/messages
  - Gemini:    POST /v1beta/models/{model}:generateContent
  - CleanTrace Management & 1-Click Evidence API:
      GET  /_cleantrace/health
      GET  /_cleantrace/stats
      POST /_cleantrace/analyze
      POST /_cleantrace/evidence-pack
      POST /_cleantrace/verify
"""

from __future__ import annotations

import base64
import json
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from aiohttp import web

from cleantrace.detector import (
    AntiDistillationDetector,
    CIBurstSmoother,
    DetectorConfig,
    FailoverRouter,
    analyze_traffic_logs,
    extract_response_text_and_usage,
    translate_request,
    translate_response,
)
from cleantrace.evidence_pack import (
    generate_evidence_pack,
    render_evidence_pdf,
    verify_evidence_bundle,
)
from cleantrace.merkle import MerkleLedger
from cleantrace.rfc3161 import LocalRFC3161Authority
from cleantrace.zero_pii import detect_provider_from_path, extract_request_metadata

DEFAULT_UPSTREAM_BASES: dict[str, str] = {
    "openai": "https://api.openai.com",
    "anthropic": "https://api.anthropic.com",
    "gemini": "https://generativelanguage.googleapis.com",
}


@dataclass
class ProxyConfig:
    db_path: str | Path = ":memory:"
    org_salt: str = "cleantrace-org-salt"
    organization_id: str = "org_cleantrace_local"
    upstream_bases: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_UPSTREAM_BASES))
    detector_config: DetectorConfig = field(default_factory=DetectorConfig)
    smoothing_dry_run: bool = False
    checkpoint_interval: int = 50
    request_timeout_sec: float = 30.0
    fallback_api_keys: dict[str, str] = field(default_factory=dict)


class CleanTraceProxy:
    """Zero-PII Merkle Attestation & Anti-Distillation Shield Proxy."""

    def __init__(
        self,
        config: ProxyConfig | None = None,
        http_transport: httpx.AsyncBaseTransport | None = None,
        tsa: LocalRFC3161Authority | None = None,
    ) -> None:
        self.config = config or ProxyConfig()
        self.ledger = MerkleLedger(self.config.db_path)
        self.tsa = tsa or LocalRFC3161Authority()
        self.detector = AntiDistillationDetector(self.config.detector_config)
        self.smoother = CIBurstSmoother(dry_run=self.config.smoothing_dry_run)
        self.router = FailoverRouter()
        self._http_transport = http_transport
        self._client: httpx.AsyncClient | None = None

    async def start_client(self) -> None:
        if self._client is None:
            self._client = httpx.AsyncClient(
                transport=self._http_transport,
                timeout=self.config.request_timeout_sec,
            )

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None
        self.ledger.close()

    def build_app(self) -> web.Application:
        app = web.Application(client_max_size=10 * 1024 * 1024)
        app.on_startup.append(lambda _: self.start_client())
        app.on_cleanup.append(lambda _: self.close())

        # CleanTrace control plane & 1-click evidence routes
        app.router.add_get("/_cleantrace/health", self.handle_health)
        app.router.add_get("/_cleantrace/stats", self.handle_stats)
        app.router.add_post("/_cleantrace/analyze", self.handle_analyze)
        app.router.add_post("/_cleantrace/evidence-pack", self.handle_evidence_pack)
        app.router.add_post("/_cleantrace/verify", self.handle_verify)

        # OpenAI, Anthropic & Gemini compatible proxy routes
        app.router.add_post("/v1/chat/completions", self.handle_llm_proxy)
        app.router.add_post("/v1/responses", self.handle_llm_proxy)
        app.router.add_post("/v1/messages", self.handle_llm_proxy)
        app.router.add_post("/v1beta/models/{tail:.*}", self.handle_llm_proxy)
        return app

    async def handle_health(self, _request: web.Request) -> web.Response:
        integrity_ok, errors = self.ledger.verify_integrity()
        return web.json_response(
            {
                "status": "ok" if integrity_ok else "degraded",
                "ledger_integrity": integrity_ok,
                "integrity_errors": errors,
                "attested_requests": self.ledger.count(),
                "current_merkle_root": self.ledger.current_root(),
                "tsa_key_fingerprint": self.tsa.key_fingerprint,
                "circuits": self.router.circuit_snapshot(),
            }
        )

    async def handle_stats(self, _request: web.Request) -> web.Response:
        leaves = [r[0] for r in self.ledger.fetch_all_leaves()]
        ci_commits = sorted({l.ci_commit_sha for l in leaves if l.ci_commit_sha})
        return web.json_response(
            {
                "total_attested": len(leaves),
                "current_merkle_root": self.ledger.current_root(),
                "smoothed_requests": self.smoother.total_smoothed_requests,
                "total_smoothing_delay_ms": self.smoother.total_delay_ms,
                "failover_count": sum(1 for l in leaves if l.failover_provider is not None),
                "ci_commits_attested": ci_commits,
                "circuits": self.router.circuit_snapshot(),
            }
        )

    async def handle_analyze(self, request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:
            return web.json_response({"error": "Invalid JSON body"}, status=400)
        records = body.get("records") if isinstance(body, dict) else body
        if not isinstance(records, list):
            return web.json_response({"error": "Expected JSON array or {\"records\": [...]}"}, status=400)
        report = analyze_traffic_logs(records, org_salt=self.config.org_salt)
        return web.json_response(report)

    async def handle_evidence_pack(self, request: web.Request) -> web.Response:
        try:
            body = await request.json() if request.can_read_body else {}
        except Exception:
            body = {}
        incident_ref = str(body.get("incident_reference") or "TS-24H-APPEAL")
        window_hours = int(body.get("window_hours") or 24)
        include_pdf_b64 = bool(body.get("include_pdf_base64", True))

        bundle = generate_evidence_pack(
            ledger=self.ledger,
            tsa=self.tsa,
            organization_id=self.config.organization_id,
            incident_reference=incident_ref,
            window_hours=window_hours,
        )
        result: dict[str, Any] = {"bundle": bundle}
        if include_pdf_b64:
            pdf_bytes = render_evidence_pdf(bundle)
            result["pdf_base64"] = base64.b64encode(pdf_bytes).decode("ascii")
            result["pdf_size_bytes"] = len(pdf_bytes)
        return web.json_response(result)

    async def handle_verify(self, request: web.Request) -> web.Response:
        try:
            bundle = await request.json()
        except Exception:
            return web.json_response({"error": "Invalid JSON bundle"}, status=400)
        report = verify_evidence_bundle(bundle)
        return web.json_response(report.to_dict(), status=200 if report.valid else 422)

    def _build_upstream_headers(
        self,
        dst_provider: str,
        incoming_headers: dict[str, str],
        did_failover: bool,
    ) -> dict[str, str]:
        out: dict[str, str] = {"Content-Type": "application/json"}
        lower_in = {k.lower(): v for k, v in incoming_headers.items()}

        if not did_failover:
            # Forward caller credentials cleanly without ever logging them
            if dst_provider == "anthropic":
                if "x-api-key" in lower_in:
                    out["x-api-key"] = lower_in["x-api-key"]
                out["anthropic-version"] = lower_in.get("anthropic-version", "2023-06-01")
            elif dst_provider == "openai":
                if "authorization" in lower_in:
                    out["Authorization"] = lower_in["authorization"]
            elif dst_provider == "gemini":
                if "x-goog-api-key" in lower_in:
                    out["x-goog-api-key"] = lower_in["x-goog-api-key"]
        else:
            # Use configured failover credentials for backup provider
            key = self.config.fallback_api_keys.get(dst_provider, "")
            if dst_provider == "anthropic":
                if key:
                    out["x-api-key"] = key
                out["anthropic-version"] = "2023-06-01"
            elif dst_provider == "openai" and key:
                out["Authorization"] = f"Bearer {key}"
            elif dst_provider == "gemini" and key:
                out["x-goog-api-key"] = key

        return out

    async def _forward_once(
        self,
        provider: str,
        endpoint: str,
        payload: dict[str, Any],
        headers: dict[str, str],
    ) -> httpx.Response:
        assert self._client is not None
        base_url = self.config.upstream_bases[provider].rstrip("/")
        url = f"{base_url}{endpoint}"
        return await self._client.post(url, json=payload, headers=headers)

    async def handle_llm_proxy(self, request: web.Request) -> web.Response:
        if self._client is None:
            await self.start_client()

        raw_path = request.path
        incoming_headers = dict(request.headers)
        try:
            payload = await request.json()
            if not isinstance(payload, dict):
                raise ValueError("Payload must be a JSON object")
        except Exception as exc:
            return web.json_response({"error": f"Invalid JSON request body: {exc}"}, status=400)

        primary_provider = detect_provider_from_path(raw_path, incoming_headers)
        meta = extract_request_metadata(
            provider=primary_provider,
            endpoint=raw_path,
            payload=payload,
            headers=incoming_headers,
            org_salt=self.config.org_salt,
        )

        # Evaluate anti-distillation false-positive risk & apply CI burst smoothing
        assessment = self.detector.evaluate(meta)
        applied_delay_ms = await self.smoother.apply(assessment)

        # Select primary or failover provider
        chosen_provider, did_failover = self.router.select_provider(primary_provider, assessment)
        tried_providers: set[str] = {chosen_provider}

        target_endpoint, target_payload = (
            (raw_path, payload)
            if chosen_provider == primary_provider
            else translate_request(primary_provider, chosen_provider, payload)
        )
        upstream_headers = self._build_upstream_headers(chosen_provider, incoming_headers, did_failover)

        upstream_resp = await self._forward_once(chosen_provider, target_endpoint, target_payload, upstream_headers)

        # Reactive failover if upstream returns 403/429/503 or distillation ban signal
        if self.router.should_trigger_failover_on_response(upstream_resp.status_code, upstream_resp.text):
            self.router.record_failure(chosen_provider, upstream_resp.status_code, upstream_resp.text)
            backup = self.router.next_fallback(primary_provider, tried_providers)
            if backup is not None:
                chosen_provider = backup
                did_failover = True
                tried_providers.add(backup)
                target_endpoint, target_payload = translate_request(primary_provider, backup, payload)
                upstream_headers = self._build_upstream_headers(backup, incoming_headers, True)
                upstream_resp = await self._forward_once(backup, target_endpoint, target_payload, upstream_headers)
                if upstream_resp.status_code < 400:
                    self.router.record_success(backup)
                else:
                    self.router.record_failure(backup, upstream_resp.status_code, upstream_resp.text)
        elif upstream_resp.status_code < 400:
            self.router.record_success(chosen_provider)

        # Parse response JSON safely & translate back to caller wire schema if failed over
        response_json: dict[str, Any] | None = None
        output_tokens_est = 0
        try:
            parsed = upstream_resp.json()
            if isinstance(parsed, dict):
                _, in_tok, out_tok = extract_response_text_and_usage(chosen_provider, parsed)
                output_tokens_est = out_tok
                if did_failover and upstream_resp.status_code < 400:
                    response_json = translate_response(primary_provider, chosen_provider, parsed)
                else:
                    response_json = parsed
        except Exception:
            response_json = None

        request_id = f"ct_{secrets.token_hex(12)}"
        action_taken = "FAILOVER" if did_failover else assessment.recommended_action
        leaf, leaf_hash, merkle_root = self.ledger.append(
            {
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "request_id": request_id,
                "provider": primary_provider,
                "model": meta.model,
                "traffic_class": meta.traffic_class,
                "template_hash": meta.template_hash,
                "system_template_hash": meta.system_template_hash,
                "role_sequence": meta.role_sequence,
                "message_count": meta.message_count,
                "input_tokens_est": meta.estimated_input_tokens,
                "output_tokens_est": output_tokens_est,
                "max_tokens": meta.max_tokens,
                "prompt_entropy_bits": meta.prompt_entropy_bits,
                "lexical_diversity": meta.lexical_diversity,
                "burst_rps": assessment.burst_rps,
                "inter_arrival_ms": assessment.inter_arrival_ms,
                "risk_score": assessment.risk_score,
                "risk_level": assessment.risk_level,
                "action_taken": action_taken,
                "smoothing_delay_ms": applied_delay_ms,
                "failover_provider": chosen_provider if did_failover else None,
                "ci_commit_sha": meta.ci_commit_sha,
                "ci_workflow": meta.ci_workflow,
                "ci_repo_hash": meta.ci_repo_hash,
                "http_status": upstream_resp.status_code,
                "pii_patterns_redacted": meta.pii_patterns_redacted,
            }
        )

        # Periodic RFC 3161 checkpoint anchoring
        if leaf.seq_id == 1 or (leaf.seq_id % self.config.checkpoint_interval == 0):
            ts_token = self.tsa.timestamp_merkle_root(merkle_root)
            self.ledger.save_checkpoint(ts_token.to_dict(), leaf_count=leaf.seq_id)

        resp_headers = {
            "X-CleanTrace-Request-Id": request_id,
            "X-CleanTrace-Leaf-Hash": leaf_hash,
            "X-CleanTrace-Merkle-Root": merkle_root,
            "X-CleanTrace-Risk-Score": str(assessment.risk_score),
            "X-CleanTrace-Risk-Level": assessment.risk_level,
            "X-CleanTrace-Action": action_taken,
            "X-CleanTrace-Smoothing-Ms": str(applied_delay_ms),
            "X-CleanTrace-Provider-Used": chosen_provider,
            "X-CleanTrace-Zero-PII": "verified",
        }

        if response_json is not None:
            return web.json_response(response_json, status=upstream_resp.status_code, headers=resp_headers)
        return web.Response(
            text=upstream_resp.text,
            status=upstream_resp.status_code,
            content_type="application/json",
            headers=resp_headers,
        )
