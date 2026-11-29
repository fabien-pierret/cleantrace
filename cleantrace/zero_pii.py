"""Zero-PII prompt metadata extraction, structural skeletonization, and leakage auditing.

CleanTrace NEVER persists raw prompts, raw model outputs, API keys, or customer PII.
Every incoming OpenAI, Anthropic, or Gemini API request is reduced in-memory to:
  1. A salted SHA-256 structural template hash (for repetition/enumeration detection),
  2. Statistical metrics (Shannon entropy, lexical diversity, token estimates, max_tokens),
  3. Sanitized CI/CD provenance metadata (git commit SHA, workflow, traffic class).
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

# Ordered from most specific credentials/identifiers to generic numeric patterns
_PII_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "<JWT>"),
    (
        "api_key",
        re.compile(
            r"\b(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}"
            r"|AIza[0-9A-Za-z_-]{30,}"
            r"|gh[pousr]_[A-Za-z0-9]{20,}"
            r"|AKIA[0-9A-Z]{16}"
            r"|xox[baprs]-[A-Za-z0-9-]{16,})\b"
        ),
        "<SECRET>",
    ),
    (
        "bearer_token",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b"),
        "<SECRET>",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "<EMAIL>",
    ),
    (
        "uuid",
        re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
        "<UUID>",
    ),
    (
        "ssn",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "<GOV_ID>",
    ),
    (
        "credit_card",
        re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        "<CARD>",
    ),
    (
        "ipv4",
        re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"),
        "<IP>",
    ),
    (
        "phone",
        re.compile(r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(\d{2,4}\)|\d{2,4})[-.\s]\d{3,4}[-.\s]\d{3,4}(?!\w)"),
        "<PHONE>",
    ),
    (
        "url",
        re.compile(r"https?://[^\s\"'<>]+"),
        "<URL>",
    ),
    (
        "iso_timestamp",
        re.compile(r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?\b"),
        "<TIMESTAMP>",
    ),
]

# Strict patterns checked by audit_zero_pii against persisted ledger/bundle strings
_AUDIT_PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("jwt", _PII_PATTERNS[0][1]),
    ("api_key", _PII_PATTERNS[1][1]),
    ("bearer_token", _PII_PATTERNS[2][1]),
    ("email", _PII_PATTERNS[3][1]),
    ("ssn", _PII_PATTERNS[5][1]),
    ("phone", _PII_PATTERNS[8][1]),
]

_FORBIDDEN_RAW_KEYS: frozenset[str] = frozenset(
    {
        "prompt",
        "prompts",
        "messages",
        "message",
        "content",
        "contents",
        "raw_text",
        "raw_prompt",
        "raw_response",
        "completion",
        "completions",
        "authorization",
        "x-api-key",
        "api_key",
        "openai_api_key",
        "anthropic_api_key",
        "gemini_api_key",
        "system_prompt",
        "user_input",
    }
)

_GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
_SAFE_SLUG_RE = re.compile(r"[^A-Za-z0-9._:/-]")
_WORD_RE = re.compile(r"[A-Za-z0-9_]+")
_HEX_RE = re.compile(r"\b[0-9a-fA-F]{24,}\b")
_NUM_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
_QUOTED_STR_RE = re.compile(r'"[^"\n]{1,200}"|\'[^\'\n]{1,200}\'')


@dataclass(frozen=True)
class ExtractedRequestMeta:
    """Zero-PII structural and statistical representation of an LLM API call."""

    provider: str
    endpoint: str
    model: str
    template_hash: str
    system_template_hash: str
    role_sequence: str
    message_count: int
    input_chars: int
    estimated_input_tokens: int
    max_tokens: int
    temperature: float | None
    stream: bool
    prompt_entropy_bits: float
    lexical_diversity: float
    pii_patterns_redacted: int
    ci_commit_sha: str | None
    ci_workflow: str | None
    ci_repo_hash: str | None
    traffic_class: str


@dataclass(frozen=True)
class PIIAuditResult:
    """Result of scanning any serialized CleanTrace ledger or evidence pack for PII."""

    passed: bool
    violations: list[str] = field(default_factory=list)
    fields_scanned: int = 0


def _luhn_check(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse_digits = digits[::-1]
    for i, ch in enumerate(reverse_digits):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def skeletonize_text(text: str) -> tuple[str, int]:
    """Replace PII, secrets, literals, and variable payloads with canonical placeholders.

    Returns ``(skeleton, redaction_count)``. The skeleton is NEVER persisted directly;
    only its salted SHA-256 hash is stored in the Merkle ledger.
    """
    if not text:
        return "", 0

    redactions = 0
    cleaned = text

    for name, pattern, placeholder in _PII_PATTERNS:
        if name == "credit_card":
            def _cc_sub(match: re.Match[str]) -> str:
                nonlocal redactions
                digits = re.sub(r"\D", "", match.group(0))
                if _luhn_check(digits):
                    redactions += 1
                    return placeholder
                return match.group(0)

            cleaned = pattern.sub(_cc_sub, cleaned)
        else:
            cleaned, count = pattern.subn(placeholder, cleaned)
            redactions += count

    # Collapse long hex blobs, quoted user literals, numbers, and excessive whitespace
    # so structurally identical prompt templates map to the exact same template hash.
    cleaned = _HEX_RE.sub("<HEX>", cleaned)
    cleaned = _QUOTED_STR_RE.sub("<STR>", cleaned)
    cleaned = _NUM_RE.sub("<NUM>", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip().lower()
    return cleaned, redactions


def shannon_entropy(text: str) -> float:
    """Compute character-level Shannon entropy in bits/char (0.0 to ~8.0)."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = -sum((c / length) * math.log2(c / length) for c in counts.values())
    return round(entropy, 4)


def lexical_diversity(text: str) -> float:
    """Compute type-token ratio (unique words / total words) in [0.0, 1.0]."""
    tokens = _WORD_RE.findall(text.lower())
    if not tokens:
        return 0.0
    return round(len(set(tokens)) / len(tokens), 4)


def _flatten_content(content: Any) -> str:
    """Extract text from OpenAI/Anthropic/Gemini multimodal or string content fields."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                if "text" in item and isinstance(item["text"], str):
                    parts.append(item["text"])
                elif "input_text" in item and isinstance(item["input_text"], str):
                    parts.append(item["input_text"])
                elif item.get("type") in {"image_url", "image", "inlineData"}:
                    parts.append("<MEDIA>")
        return "\n".join(parts)
    if isinstance(content, dict):
        if "text" in content and isinstance(content["text"], str):
            return content["text"]
        if "parts" in content:
            return _flatten_content(content["parts"])
    return ""


def detect_provider_from_path(path: str, headers: dict[str, str] | None = None) -> str:
    """Infer LLM provider from API route or explicit CleanTrace header."""
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    explicit = hdrs.get("x-cleantrace-provider", "").strip().lower()
    if explicit in {"openai", "anthropic", "gemini"}:
        return explicit

    lower = path.lower()
    if "/v1/messages" in lower or "anthropic-version" in hdrs:
        return "anthropic"
    if ":generatecontent" in lower or ":streamgeneratecontent" in lower or "/v1beta/models/" in lower:
        return "gemini"
    return "openai"


def _extract_gemini_model(path: str, payload: dict[str, Any]) -> str:
    match = re.search(r"/models/([^/:?]+)", path)
    if match:
        return match.group(1)
    return str(payload.get("model") or "gemini-unknown")


def _sanitize_ci_sha(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = value.strip()
    if _GIT_SHA_RE.match(cleaned):
        return cleaned.lower()
    return None


def _sanitize_slug(value: str | None, max_len: int = 80) -> str | None:
    if not value:
        return None
    cleaned = _SAFE_SLUG_RE.sub("", value.strip())[:max_len]
    return cleaned or None


def _salted_hash(value: str, org_salt: str) -> str:
    return hashlib.sha256(f"{org_salt}:{value}".encode("utf-8")).hexdigest()


def extract_request_metadata(
    provider: str,
    endpoint: str,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
    org_salt: str = "cleantrace-default-salt",
) -> ExtractedRequestMeta:
    """Parse an OpenAI, Anthropic, or Gemini payload into strictly Zero-PII metadata."""
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    norm_provider = provider.lower().strip()

    system_texts: list[str] = []
    role_entries: list[tuple[str, str]] = []
    model = str(payload.get("model") or "unknown")
    max_tokens = 0
    temperature: float | None = None
    stream = bool(payload.get("stream", False))

    if norm_provider == "anthropic":
        if "system" in payload:
            sys_txt = _flatten_content(payload["system"])
            if sys_txt:
                system_texts.append(sys_txt)
        for msg in payload.get("messages") or []:
            if isinstance(msg, dict):
                role = str(msg.get("role") or "user").lower()
                text = _flatten_content(msg.get("content"))
                role_entries.append((role, text))
        max_tokens = int(payload.get("max_tokens") or 1024)
        if payload.get("temperature") is not None:
            temperature = float(payload["temperature"])

    elif norm_provider == "gemini":
        model = _extract_gemini_model(endpoint, payload)
        if "systemInstruction" in payload:
            sys_txt = _flatten_content(payload["systemInstruction"])
            if sys_txt:
                system_texts.append(sys_txt)
        elif "system_instruction" in payload:
            sys_txt = _flatten_content(payload["system_instruction"])
            if sys_txt:
                system_texts.append(sys_txt)
        for content_item in payload.get("contents") or []:
            if isinstance(content_item, dict):
                role = str(content_item.get("role") or "user").lower()
                text = _flatten_content(content_item.get("parts"))
                role_entries.append((role, text))
        gen_cfg = payload.get("generationConfig") or payload.get("generation_config") or {}
        if isinstance(gen_cfg, dict):
            max_tokens = int(gen_cfg.get("maxOutputTokens") or gen_cfg.get("max_output_tokens") or 1024)
            if gen_cfg.get("temperature") is not None:
                temperature = float(gen_cfg["temperature"])
        stream = stream or ("streamgeneratecontent" in endpoint.lower())

    else:  # openai (/v1/chat/completions or /v1/responses)
        norm_provider = "openai"
        if "instructions" in payload and payload["instructions"]:
            system_texts.append(_flatten_content(payload["instructions"]))
        if "messages" in payload and isinstance(payload["messages"], list):
            for msg in payload["messages"]:
                if isinstance(msg, dict):
                    role = str(msg.get("role") or "user").lower()
                    text = _flatten_content(msg.get("content"))
                    if role in {"system", "developer"}:
                        system_texts.append(text)
                    role_entries.append((role, text))
        elif "input" in payload:
            inp = payload["input"]
            if isinstance(inp, str):
                role_entries.append(("user", inp))
            elif isinstance(inp, list):
                for item in inp:
                    if isinstance(item, dict):
                        role = str(item.get("role") or "user").lower()
                        text = _flatten_content(item.get("content"))
                        role_entries.append((role, text))
                    elif isinstance(item, str):
                        role_entries.append(("user", item))
        max_tokens = int(
            payload.get("max_completion_tokens")
            or payload.get("max_output_tokens")
            or payload.get("max_tokens")
            or 1024
        )
        if payload.get("temperature") is not None:
            temperature = float(payload["temperature"])

    # Compute structural skeletons & aggregate statistics in-memory only
    total_redactions = 0
    skeleton_parts: list[str] = []
    all_raw_texts: list[str] = []

    sys_skeleton_parts: list[str] = []
    for st in system_texts:
        all_raw_texts.append(st)
        skel, cnt = skeletonize_text(st)
        total_redactions += cnt
        sys_skeleton_parts.append(skel)

    roles: list[str] = []
    for role, txt in role_entries:
        roles.append(role)
        all_raw_texts.append(txt)
        skel, cnt = skeletonize_text(txt)
        total_redactions += cnt
        # Keep structural length bucket alongside skeleton so templates stay discriminative
        # without storing any raw words.
        skeleton_parts.append(f"{role}:{skel}")

    combined_raw = "\n".join(all_raw_texts)
    combined_skeleton = "|".join(skeleton_parts) if skeleton_parts else "empty"
    sys_skeleton = "|".join(sys_skeleton_parts) if sys_skeleton_parts else "none"

    template_hash = _salted_hash(f"{norm_provider}|{model}|{sys_skeleton}|{combined_skeleton}", org_salt)
    system_template_hash = _salted_hash(f"sys|{sys_skeleton}", org_salt)

    input_chars = len(combined_raw)
    est_tokens = max(1, math.ceil(input_chars / 4)) if input_chars > 0 else 0

    ci_sha = _sanitize_ci_sha(
        hdrs.get("x-cleantrace-ci-sha")
        or hdrs.get("x-github-sha")
        or hdrs.get("x-ci-commit-sha")
    )
    ci_workflow = _sanitize_slug(
        hdrs.get("x-cleantrace-workflow")
        or hdrs.get("x-github-workflow")
        or hdrs.get("x-ci-workflow")
    )
    ci_repo_raw = hdrs.get("x-cleantrace-repo") or hdrs.get("x-github-repository")
    ci_repo_hash = _salted_hash(ci_repo_raw.strip().lower(), org_salt)[:16] if ci_repo_raw else None

    explicit_class = (hdrs.get("x-cleantrace-traffic-class") or "").strip().lower()
    if explicit_class in {"ci_regression", "production", "staging_eval", "batch_internal"}:
        traffic_class = explicit_class
    elif ci_sha or ci_workflow:
        traffic_class = "ci_regression"
    else:
        traffic_class = "production"

    return ExtractedRequestMeta(
        provider=norm_provider,
        endpoint=endpoint.split("?")[0],
        model=_sanitize_slug(model, max_len=64) or "unknown",
        template_hash=template_hash,
        system_template_hash=system_template_hash,
        role_sequence=">".join(roles[:12]) if roles else "empty",
        message_count=len(role_entries),
        input_chars=input_chars,
        estimated_input_tokens=est_tokens,
        max_tokens=max_tokens,
        temperature=temperature,
        stream=stream,
        prompt_entropy_bits=shannon_entropy(combined_raw),
        lexical_diversity=lexical_diversity(combined_raw),
        pii_patterns_redacted=total_redactions,
        ci_commit_sha=ci_sha,
        ci_workflow=ci_workflow,
        ci_repo_hash=ci_repo_hash,
        traffic_class=traffic_class,
    )


def audit_zero_pii(data: Any, path: str = "$") -> PIIAuditResult:
    """Recursively verify that an attestation object contains zero raw prompts or PII.

    This is a fail-closed privacy audit executed before exporting any Trust & Safety
    Proof Pack (JSON or PDF).
    """
    violations: list[str] = []
    fields_scanned = 0

    def _walk(node: Any, current_path: str) -> None:
        nonlocal fields_scanned
        if isinstance(node, dict):
            for key, value in node.items():
                fields_scanned += 1
                key_str = str(key)
                if key_str.lower() in _FORBIDDEN_RAW_KEYS:
                    violations.append(f"Forbidden raw-content key '{key_str}' at {current_path}.{key_str}")
                _walk(value, f"{current_path}.{key_str}")
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{current_path}[{idx}]")
        elif isinstance(node, str):
            fields_scanned += 1
            # Skip base64/PEM cryptographic artifacts from credit-card digit false alarms,
            # while still checking emails, JWTs, API keys, SSNs, and phones everywhere.
            for pii_name, pattern in _AUDIT_PII_PATTERNS:
                if pattern.search(node):
                    violations.append(f"Potential {pii_name} pattern detected at {current_path}")
            # Check for Luhn-valid credit cards in non-hash strings
            if not re.fullmatch(r"[0-9a-fA-F]{32,128}", node):
                for m in _PII_PATTERNS[6][1].finditer(node):
                    digits = re.sub(r"\D", "", m.group(0))
                    if _luhn_check(digits):
                        violations.append(f"Potential credit_card pattern detected at {current_path}")

    _walk(data, path)
    return PIIAuditResult(
        passed=(len(violations) == 0),
        violations=violations,
        fields_scanned=fields_scanned,
    )
