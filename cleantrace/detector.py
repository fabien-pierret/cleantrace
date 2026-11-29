"""Anti-Distillation False-Positive Detector, CI Burst Smoother & Multi-Provider Failover.

Detects traffic patterns that commonly trigger automated anti-distillation classifiers
at frontier LLM providers (e.g., CI regression benchmarks, uniform-cadence eval bursts,
high template repetition, greedy extraction sweeps), applies randomized CI burst
smoothing to break robotic signatures, and fails over across OpenAI/Anthropic/Gemini
to eliminate single-account blast radius.
"""

from __future__ import annotations

import asyncio
import math
import secrets
import time
from collections import Counter, deque
from dataclasses import asdict, dataclass, field
from typing import Any

from cleantrace.zero_pii import ExtractedRequestMeta, extract_request_metadata

_SYS_RNG = secrets.SystemRandom()

BAN_OR_POLICY_KEYWORDS: tuple[str, ...] = (
    "distillation",
    "distilling",
    "model extraction",
    "account suspended",
    "account terminated",
    "terms of service",
    "policy violation",
    "abuse detected",
    "unauthorized training",
)

DEFAULT_FALLBACK_CHAINS: dict[str, list[str]] = {
    "anthropic": ["openai", "gemini"],
    "openai": ["anthropic", "gemini"],
    "gemini": ["anthropic", "openai"],
}

DEFAULT_FALLBACK_MODELS: dict[str, str] = {
    "anthropic": "claude-sonnet-4-5",
    "openai": "gpt-4.1-mini",
    "gemini": "gemini-2.5-flash",
}


@dataclass(frozen=True)
class RiskAssessment:
    """Explainable multi-signal anti-distillation false-positive assessment."""

    risk_score: int
    risk_level: str  # LOW | ELEVATED | HIGH | CRITICAL
    recommended_action: str  # ALLOW | SMOOTH_CI_BURST | SMOOTH_AND_WARN | FAILOVER
    burst_rps: float
    inter_arrival_ms: float
    inter_arrival_cv: float
    template_repeat_count: int
    smoothing_delay_ms: int
    signals: dict[str, int]
    reasons: list[str]
    is_ci_false_positive_candidate: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DetectorConfig:
    burst_window_sec: float = 10.0
    repetition_window_sec: float = 60.0
    burst_rps_threshold: float = 1.5
    high_burst_rps_threshold: float = 4.0
    template_repeat_threshold: int = 4
    high_repeat_threshold: int = 10
    low_jitter_cv_threshold: float = 0.22
    elevated_score: int = 35
    high_score: int = 65
    critical_score: int = 85
    min_smoothing_delay_ms: int = 120
    max_smoothing_delay_ms: int = 1800


class AntiDistillationDetector:
    """Sliding-window behavioral detector for anti-distillation false positives."""

    def __init__(self, config: DetectorConfig | None = None) -> None:
        self.config = config or DetectorConfig()
        self._timestamps: deque[float] = deque()
        self._template_events: deque[tuple[float, str]] = deque()
        self._inter_arrivals_ms: deque[float] = deque(maxlen=50)
        self._last_ts: float | None = None

    def reset(self) -> None:
        self._timestamps.clear()
        self._template_events.clear()
        self._inter_arrivals_ms.clear()
        self._last_ts = None

    def evaluate(
        self,
        meta: ExtractedRequestMeta,
        now_ts: float | None = None,
        observed_output_tokens: int | None = None,
    ) -> RiskAssessment:
        """Score an incoming request against 5 anti-distillation classifier heuristics."""
        now = float(now_ts if now_ts is not None else time.monotonic())
        cfg = self.config

        # Compute inter-arrival timing
        if self._last_ts is not None and now >= self._last_ts:
            inter_ms = round((now - self._last_ts) * 1000.0, 2)
            self._inter_arrivals_ms.append(inter_ms)
        else:
            inter_ms = 0.0
        self._last_ts = now

        # Update sliding windows
        self._timestamps.append(now)
        self._template_events.append((now, meta.template_hash))

        burst_cutoff = now - cfg.burst_window_sec
        while self._timestamps and self._timestamps[0] < burst_cutoff:
            self._timestamps.popleft()

        rep_cutoff = now - cfg.repetition_window_sec
        while self._template_events and self._template_events[0][0] < rep_cutoff:
            self._template_events.popleft()

        # 1. Burst RPS score (0..25)
        # For bursts with >= 5 requests, use active observed span (min 1.0s) so rapid
        # cold-start CI bursts aren't diluted by an empty 10s tail.
        burst_count = len(self._timestamps)
        if burst_count >= 5:
            active_span = max(1.0, min(cfg.burst_window_sec, now - self._timestamps[0]))
        else:
            active_span = max(cfg.burst_window_sec, 1.0)
        burst_rps = round(burst_count / active_span, 3)
        reasons: list[str] = []

        if burst_rps >= cfg.high_burst_rps_threshold:
            burst_score = 25
            reasons.append(f"High burst cadence ({burst_rps:.2f} req/s in {cfg.burst_window_sec:.0f}s window)")
        elif burst_rps >= cfg.burst_rps_threshold:
            ratio = (burst_rps - cfg.burst_rps_threshold) / max(
                cfg.high_burst_rps_threshold - cfg.burst_rps_threshold, 0.1
            )
            burst_score = int(round(10 + ratio * 15))
            reasons.append(f"Elevated burst cadence ({burst_rps:.2f} req/s)")
        elif burst_count >= 5 and inter_ms > 0 and inter_ms < 250:
            burst_score = 12
            reasons.append(f"Rapid consecutive requests ({inter_ms:.0f}ms spacing)")
        else:
            burst_score = 0

        # 2. Machine-regular inter-arrival jitter score (0..20)
        inter_cv = 1.0
        jitter_score = 0
        if len(self._inter_arrivals_ms) >= 4:
            samples = list(self._inter_arrivals_ms)[-12:]
            mean_ia = sum(samples) / len(samples)
            if mean_ia > 0:
                variance = sum((x - mean_ia) ** 2 for x in samples) / len(samples)
                std_ia = math.sqrt(variance)
                inter_cv = round(std_ia / mean_ia, 4)
                if inter_cv < cfg.low_jitter_cv_threshold and mean_ia < 2000.0:
                    jitter_score = 20
                    reasons.append(
                        f"Robotic uniform inter-arrival spacing (CV={inter_cv:.2f}, mean={mean_ia:.0f}ms)"
                    )
                elif inter_cv < 0.38 and mean_ia < 1500.0:
                    jitter_score = 10
                    reasons.append(f"Low inter-arrival jitter (CV={inter_cv:.2f})")

        # 3. Prompt template repetition / enumeration score (0..25)
        template_repeat_count = sum(1 for _, h in self._template_events if h == meta.template_hash)
        if template_repeat_count >= cfg.high_repeat_threshold:
            repetition_score = 25
            reasons.append(
                f"Heavy prompt template repetition ({template_repeat_count}x same skeleton in 60s)"
            )
        elif template_repeat_count >= cfg.template_repeat_threshold:
            ratio = (template_repeat_count - cfg.template_repeat_threshold) / max(
                cfg.high_repeat_threshold - cfg.template_repeat_threshold, 1
            )
            repetition_score = int(round(12 + ratio * 13))
            reasons.append(f"Repeated prompt template ({template_repeat_count}x in 60s)")
        else:
            repetition_score = 0

        # 4. Extraction asymmetry & greedy benchmark sweep score (0..20)
        extraction_score = 0
        if meta.max_tokens >= 4096:
            extraction_score += 10
            reasons.append(f"Large max_tokens ceiling ({meta.max_tokens})")
        elif meta.max_tokens >= 2048:
            extraction_score += 5

        if meta.temperature is not None and meta.temperature <= 0.05:
            extraction_score += 6
            reasons.append("Deterministic greedy sampling (temperature <= 0.05)")

        if meta.prompt_entropy_bits > 0 and meta.prompt_entropy_bits < 3.4 and meta.input_chars >= 40:
            extraction_score += 4
            reasons.append(f"Low prompt entropy ({meta.prompt_entropy_bits:.2f} bits/char)")

        if observed_output_tokens is not None and meta.estimated_input_tokens > 0:
            out_in_ratio = observed_output_tokens / max(meta.estimated_input_tokens, 1)
            if out_in_ratio >= 5.0 and observed_output_tokens >= 500:
                extraction_score += 6
                reasons.append(f"High output/input token asymmetry ({out_in_ratio:.1f}x)")

        extraction_score = min(20, extraction_score)

        # 5. Provenance signal (-10 to +10)
        # Verified CI commit provenance attenuates score slightly so legitimate CI bursts
        # get smoothed & attested rather than needlessly tripping failover, whereas
        # untagged bursts incur extra risk penalty.
        is_ci_tagged = bool(meta.ci_commit_sha or meta.traffic_class == "ci_regression")
        raw_behavioral = burst_score + jitter_score + repetition_score + extraction_score
        if is_ci_tagged:
            provenance_score = -10 if raw_behavioral >= 20 else -5
        elif raw_behavioral >= 30:
            provenance_score = 10
            reasons.append("Unlabeled automated burst lacking CI commit provenance header")
        else:
            provenance_score = 0

        risk_score = max(0, min(100, raw_behavioral + provenance_score))

        # Classify risk level & preventive action
        if risk_score >= cfg.critical_score:
            risk_level = "CRITICAL"
            action = "FAILOVER"
        elif risk_score >= cfg.high_score:
            risk_level = "HIGH"
            action = "SMOOTH_AND_WARN"
        elif risk_score >= cfg.elevated_score:
            risk_level = "ELEVATED"
            action = "SMOOTH_CI_BURST"
        else:
            risk_level = "LOW"
            action = "ALLOW"

        smoothing_delay_ms = self._compute_smoothing_delay_ms(risk_score, action)
        is_fp_candidate = is_ci_tagged and risk_score >= cfg.elevated_score

        return RiskAssessment(
            risk_score=risk_score,
            risk_level=risk_level,
            recommended_action=action,
            burst_rps=burst_rps,
            inter_arrival_ms=inter_ms,
            inter_arrival_cv=inter_cv,
            template_repeat_count=template_repeat_count,
            smoothing_delay_ms=smoothing_delay_ms,
            signals={
                "burst": burst_score,
                "jitter": jitter_score,
                "repetition": repetition_score,
                "extraction": extraction_score,
                "provenance": provenance_score,
            },
            reasons=reasons,
            is_ci_false_positive_candidate=is_fp_candidate,
        )

    def _compute_smoothing_delay_ms(self, risk_score: int, action: str) -> int:
        if action == "ALLOW":
            return 0
        cfg = self.config
        severity = max(0.0, min(1.0, (risk_score - cfg.elevated_score) / max(100 - cfg.elevated_score, 1)))
        base_ms = cfg.min_smoothing_delay_ms + severity * (cfg.max_smoothing_delay_ms - cfg.min_smoothing_delay_ms)
        # Cryptographic randomized jitter (+/- 35%) breaks machine-regular inter-arrival spacing
        jitter_factor = _SYS_RNG.uniform(0.65, 1.35)
        return int(min(cfg.max_smoothing_delay_ms, max(cfg.min_smoothing_delay_ms, round(base_ms * jitter_factor))))


class CIBurstSmoother:
    """Async pacer that injects randomized smoothing delays to defeat burst false positives."""

    def __init__(self, dry_run: bool = False) -> None:
        self.dry_run = dry_run
        self.total_smoothed_requests = 0
        self.total_delay_ms = 0

    async def apply(self, assessment: RiskAssessment) -> int:
        delay_ms = assessment.smoothing_delay_ms
        if delay_ms <= 0:
            return 0
        self.total_smoothed_requests += 1
        self.total_delay_ms += delay_ms
        if not self.dry_run:
            await asyncio.sleep(delay_ms / 1000.0)
        return delay_ms


@dataclass
class ProviderCircuitState:
    provider: str
    state: str = "CLOSED"  # CLOSED | OPEN | HALF_OPEN
    consecutive_failures: int = 0
    opened_at: float | None = None
    last_error: str | None = None


class FailoverRouter:
    """Multi-provider failover router with per-provider circuit breaker & payload translation."""

    def __init__(
        self,
        fallback_chains: dict[str, list[str]] | None = None,
        failure_threshold: int = 2,
        cooldown_seconds: float = 60.0,
    ) -> None:
        self.fallback_chains = fallback_chains or {
            k: list(v) for k, v in DEFAULT_FALLBACK_CHAINS.items()
        }
        self.failure_threshold = failure_threshold
        self.cooldown_seconds = cooldown_seconds
        self.circuits: dict[str, ProviderCircuitState] = {
            p: ProviderCircuitState(provider=p) for p in ("openai", "anthropic", "gemini")
        }

    def is_available(self, provider: str, now_ts: float | None = None) -> bool:
        now = float(now_ts if now_ts is not None else time.monotonic())
        circuit = self.circuits.setdefault(provider, ProviderCircuitState(provider=provider))
        if circuit.state == "CLOSED":
            return True
        if circuit.state == "OPEN" and circuit.opened_at is not None:
            if (now - circuit.opened_at) >= self.cooldown_seconds:
                circuit.state = "HALF_OPEN"
                return True
            return False
        return True

    def record_success(self, provider: str) -> None:
        circuit = self.circuits.setdefault(provider, ProviderCircuitState(provider=provider))
        circuit.state = "CLOSED"
        circuit.consecutive_failures = 0
        circuit.opened_at = None
        circuit.last_error = None

    def record_failure(
        self,
        provider: str,
        status_code: int,
        error_text: str = "",
        now_ts: float | None = None,
    ) -> bool:
        """Record an upstream error; returns True if the circuit breaker tripped OPEN."""
        now = float(now_ts if now_ts is not None else time.monotonic())
        circuit = self.circuits.setdefault(provider, ProviderCircuitState(provider=provider))
        circuit.consecutive_failures += 1
        circuit.last_error = f"HTTP {status_code}: {error_text[:120]}"

        lower_err = error_text.lower()
        is_immediate_ban = status_code == 403 and any(kw in lower_err for kw in BAN_OR_POLICY_KEYWORDS)

        if is_immediate_ban or circuit.consecutive_failures >= self.failure_threshold:
            circuit.state = "OPEN"
            circuit.opened_at = now
            return True
        return False

    def should_trigger_failover_on_response(self, status_code: int, body_text: str = "") -> bool:
        if status_code in (429, 502, 503, 504):
            return True
        if status_code == 403:
            return True
        lower = body_text.lower()
        return any(kw in lower for kw in BAN_OR_POLICY_KEYWORDS)

    def select_provider(
        self,
        primary_provider: str,
        assessment: RiskAssessment,
        now_ts: float | None = None,
    ) -> tuple[str, bool]:
        """Select primary or backup provider based on risk score & circuit health.

        Returns ``(chosen_provider, did_failover)``.
        """
        force_failover = assessment.recommended_action == "FAILOVER"
        if not force_failover and self.is_available(primary_provider, now_ts=now_ts):
            return primary_provider, False

        for candidate in self.fallback_chains.get(primary_provider, []):
            if self.is_available(candidate, now_ts=now_ts):
                return candidate, True

        # Last resort: return primary if all circuits are open
        return primary_provider, False

    def next_fallback(self, primary_provider: str, tried: set[str], now_ts: float | None = None) -> str | None:
        for candidate in self.fallback_chains.get(primary_provider, []):
            if candidate not in tried and self.is_available(candidate, now_ts=now_ts):
                return candidate
        return None

    def circuit_snapshot(self) -> dict[str, dict[str, Any]]:
        return {k: asdict(v) for k, v in self.circuits.items()}


# ---------------------------------------------------------------------------
# Cross-Provider Wire-Format Translation (OpenAI <-> Anthropic <-> Gemini)
# ---------------------------------------------------------------------------


def _extract_canonical_messages(provider: str, payload: dict[str, Any]) -> tuple[str, list[dict[str, str]], int, float | None]:
    """Normalize an incoming provider payload into (system_prompt, messages, max_tokens, temperature)."""
    system_parts: list[str] = []
    messages: list[dict[str, str]] = []
    max_tokens = 1024
    temperature: float | None = None

    if provider == "anthropic":
        if isinstance(payload.get("system"), str):
            system_parts.append(payload["system"])
        for m in payload.get("messages") or []:
            role = str(m.get("role", "user"))
            content = m.get("content", "")
            if isinstance(content, list):
                content = "\n".join(str(p.get("text", "")) for p in content if isinstance(p, dict))
            messages.append({"role": role, "content": str(content)})
        max_tokens = int(payload.get("max_tokens") or 1024)
        temperature = payload.get("temperature")

    elif provider == "gemini":
        sys_inst = payload.get("systemInstruction") or payload.get("system_instruction")
        if isinstance(sys_inst, dict):
            for p in sys_inst.get("parts") or []:
                if isinstance(p, dict) and "text" in p:
                    system_parts.append(str(p["text"]))
        for c in payload.get("contents") or []:
            role = "assistant" if c.get("role") == "model" else str(c.get("role", "user"))
            text = "\n".join(str(p.get("text", "")) for p in (c.get("parts") or []) if isinstance(p, dict))
            messages.append({"role": role, "content": text})
        gen_cfg = payload.get("generationConfig") or {}
        max_tokens = int(gen_cfg.get("maxOutputTokens") or 1024)
        temperature = gen_cfg.get("temperature")

    else:  # openai
        if payload.get("instructions"):
            system_parts.append(str(payload["instructions"]))
        for m in payload.get("messages") or []:
            role = str(m.get("role", "user"))
            content = m.get("content", "")
            if isinstance(content, list):
                content = "\n".join(str(p.get("text", "")) for p in content if isinstance(p, dict))
            if role in ("system", "developer"):
                system_parts.append(str(content))
            else:
                messages.append({"role": role, "content": str(content)})
        if not messages and isinstance(payload.get("input"), str):
            messages.append({"role": "user", "content": payload["input"]})
        max_tokens = int(payload.get("max_completion_tokens") or payload.get("max_tokens") or 1024)
        temperature = payload.get("temperature")

    return "\n".join(system_parts).strip(), messages, max_tokens, temperature


def translate_request(
    src_provider: str,
    dst_provider: str,
    payload: dict[str, Any],
    target_model: str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Translate a request payload from ``src_provider`` into ``dst_provider`` endpoint & body."""
    if src_provider == dst_provider:
        if dst_provider == "anthropic":
            return "/v1/messages", payload
        if dst_provider == "gemini":
            model = target_model or str(payload.get("model") or DEFAULT_FALLBACK_MODELS["gemini"])
            return f"/v1beta/models/{model}:generateContent", payload
        return "/v1/chat/completions", payload

    system_text, messages, max_tokens, temperature = _extract_canonical_messages(src_provider, payload)
    model = target_model or DEFAULT_FALLBACK_MODELS[dst_provider]

    if dst_provider == "openai":
        out_msgs: list[dict[str, str]] = []
        if system_text:
            out_msgs.append({"role": "system", "content": system_text})
        out_msgs.extend(messages or [{"role": "user", "content": ""}])
        body: dict[str, Any] = {
            "model": model,
            "messages": out_msgs,
            "max_tokens": max_tokens,
        }
        if temperature is not None:
            body["temperature"] = temperature
        return "/v1/chat/completions", body

    if dst_provider == "anthropic":
        body = {
            "model": model,
            "max_tokens": max_tokens,
            "messages": messages or [{"role": "user", "content": ""}],
        }
        if system_text:
            body["system"] = system_text
        if temperature is not None:
            body["temperature"] = temperature
        return "/v1/messages", body

    # dst_provider == "gemini"
    contents = [
        {
            "role": "model" if m["role"] == "assistant" else "user",
            "parts": [{"text": m["content"]}],
        }
        for m in (messages or [{"role": "user", "content": ""}])
    ]
    gen_cfg: dict[str, Any] = {"maxOutputTokens": max_tokens}
    if temperature is not None:
        gen_cfg["temperature"] = temperature
    body = {"contents": contents, "generationConfig": gen_cfg}
    if system_text:
        body["systemInstruction"] = {"parts": [{"text": system_text}]}
    return f"/v1beta/models/{model}:generateContent", body


def extract_response_text_and_usage(provider: str, response_json: dict[str, Any]) -> tuple[str, int, int]:
    """Extract (text, input_tokens, output_tokens) from OpenAI/Anthropic/Gemini responses."""
    if provider == "anthropic":
        blocks = response_json.get("content") or []
        text = "\n".join(str(b.get("text", "")) for b in blocks if isinstance(b, dict))
        usage = response_json.get("usage") or {}
        return text, int(usage.get("input_tokens") or 0), int(usage.get("output_tokens") or 0)

    if provider == "gemini":
        candidates = response_json.get("candidates") or []
        parts = candidates[0].get("content", {}).get("parts", []) if candidates else []
        text = "\n".join(str(p.get("text", "")) for p in parts if isinstance(p, dict))
        usage = response_json.get("usageMetadata") or {}
        return (
            text,
            int(usage.get("promptTokenCount") or 0),
            int(usage.get("candidatesTokenCount") or 0),
        )

    # openai
    choices = response_json.get("choices") or []
    text = ""
    if choices and isinstance(choices[0], dict):
        msg = choices[0].get("message") or {}
        text = str(msg.get("content") or "")
    elif isinstance(response_json.get("output_text"), str):
        text = response_json["output_text"]
    usage = response_json.get("usage") or {}
    return (
        text,
        int(usage.get("prompt_tokens") or usage.get("input_tokens") or 0),
        int(usage.get("completion_tokens") or usage.get("output_tokens") or 0),
    )


def translate_response(
    original_provider: str,
    actual_provider: str,
    response_json: dict[str, Any],
) -> dict[str, Any]:
    """Translate failover response back into the caller's expected API schema."""
    if original_provider == actual_provider:
        return response_json

    text, in_tok, out_tok = extract_response_text_and_usage(actual_provider, response_json)
    model_used = str(response_json.get("model") or DEFAULT_FALLBACK_MODELS[actual_provider])

    if original_provider == "anthropic":
        return {
            "id": f"msg_ct_failover_{secrets.token_hex(6)}",
            "type": "message",
            "role": "assistant",
            "model": model_used,
            "content": [{"type": "text", "text": text}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": in_tok, "output_tokens": out_tok},
            "_cleantrace_failover_from": actual_provider,
        }

    if original_provider == "gemini":
        return {
            "candidates": [
                {
                    "content": {"role": "model", "parts": [{"text": text}]},
                    "finishReason": "STOP",
                }
            ],
            "usageMetadata": {
                "promptTokenCount": in_tok,
                "candidatesTokenCount": out_tok,
                "totalTokenCount": in_tok + out_tok,
            },
            "_cleantrace_failover_from": actual_provider,
        }

    # original_provider == "openai"
    return {
        "id": f"chatcmpl_ct_failover_{secrets.token_hex(6)}",
        "object": "chat.completion",
        "model": model_used,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": text},
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": in_tok,
            "completion_tokens": out_tok,
            "total_tokens": in_tok + out_tok,
        },
        "_cleantrace_failover_from": actual_provider,
    }


def analyze_traffic_logs(
    records: list[dict[str, Any]],
    org_salt: str = "cleantrace-analyzer",
) -> dict[str, Any]:
    """Offline HAR / JSONL CI anti-distillation false-positive risk analyzer.

    Accepts a sequence of log records containing ``provider``, ``endpoint``, ``payload``,
    optional ``headers``, and optional ``timestamp_sec``. Never returns raw prompts.
    """
    detector = AntiDistillationDetector()
    assessments: list[dict[str, Any]] = []
    risk_counts: Counter[str] = Counter()
    providers: Counter[str] = Counter()
    ci_commits: set[str] = set()
    template_hashes: set[str] = set()
    total_pii_redacted = 0

    base_ts = 1_700_000_000.0
    for idx, rec in enumerate(records):
        provider = str(rec.get("provider") or "anthropic").lower()
        endpoint = str(rec.get("endpoint") or ("/v1/messages" if provider == "anthropic" else "/v1/chat/completions"))
        payload = rec.get("payload") if isinstance(rec.get("payload"), dict) else {}
        headers = rec.get("headers") if isinstance(rec.get("headers"), dict) else {}
        ts_sec = float(rec.get("timestamp_sec") if rec.get("timestamp_sec") is not None else (base_ts + idx * 0.25))

        meta = extract_request_metadata(provider, endpoint, payload, headers, org_salt=org_salt)
        assessment = detector.evaluate(meta, now_ts=ts_sec)

        providers[meta.provider] += 1
        risk_counts[assessment.risk_level] += 1
        template_hashes.add(meta.template_hash)
        total_pii_redacted += meta.pii_patterns_redacted
        if meta.ci_commit_sha:
            ci_commits.add(meta.ci_commit_sha)

        assessments.append(
            {
                "index": idx,
                "provider": meta.provider,
                "model": meta.model,
                "traffic_class": meta.traffic_class,
                "template_hash_prefix": meta.template_hash[:16],
                "risk_score": assessment.risk_score,
                "risk_level": assessment.risk_level,
                "recommended_action": assessment.recommended_action,
                "smoothing_delay_ms": assessment.smoothing_delay_ms,
                "reasons": assessment.reasons,
            }
        )

    max_risk = max((a["risk_score"] for a in assessments), default=0)
    avg_risk = round(sum(a["risk_score"] for a in assessments) / len(assessments), 2) if assessments else 0.0
    verdict = (
        "CRITICAL_BAN_EXPOSURE"
        if max_risk >= 85
        else "HIGH_FALSE_POSITIVE_RISK"
        if max_risk >= 65
        else "MODERATE_CI_BURST_RISK"
        if max_risk >= 35
        else "LOW_RISK_ORGANIC"
    )

    return {
        "total_requests_analyzed": len(assessments),
        "max_risk_score": max_risk,
        "avg_risk_score": avg_risk,
        "verdict": verdict,
        "risk_distribution": dict(risk_counts),
        "providers_observed": dict(providers),
        "unique_templates": len(template_hashes),
        "ci_commits_detected": sorted(ci_commits),
        "pii_patterns_redacted_in_memory": total_pii_redacted,
        "zero_pii_retained": True,
        "samples": assessments[:50],
    }
