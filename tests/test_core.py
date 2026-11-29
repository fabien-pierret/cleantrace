"""Comprehensive pytest suite for CleanTrace MVP, cryptographic proofs, proxy & Worker."""

from __future__ import annotations

import asyncio
import base64
import copy
import json
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest
from aiohttp import web

from cleantrace.cli import main as cli_main
from cleantrace.detector import (
    AntiDistillationDetector,
    CIBurstSmoother,
    DetectorConfig,
    FailoverRouter,
    analyze_traffic_logs,
    translate_request,
    translate_response,
)
from cleantrace.evidence_pack import (
    generate_evidence_pack,
    render_evidence_pdf,
    verify_evidence_bundle,
)
from cleantrace.merkle import (
    MerkleLedger,
    compute_leaf_hash,
    compute_merkle_root,
    generate_inclusion_proof,
    verify_inclusion_proof,
)
from cleantrace.proxy import CleanTraceProxy, ProxyConfig
from cleantrace.rfc3161 import (
    SHA256_OID,
    LocalRFC3161Authority,
    build_timestamp_request,
    build_tst_info,
    parse_timestamp_request,
    parse_tst_info,
    verify_local_timestamp_token,
)
from cleantrace.zero_pii import (
    audit_zero_pii,
    extract_request_metadata,
    shannon_entropy,
    skeletonize_text,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
STRIPE_URL = "https://buy.stripe.com/00w00j4Mu3hn2Gk5pk5c401"


# ---------------------------------------------------------------------------
# 1. Zero-PII Extraction, Skeletonization & Leakage Audit
# ---------------------------------------------------------------------------


def test_zero_pii_redacts_secrets_and_maps_same_template_across_customers() -> None:
    payload_a = {
        "model": "claude-sonnet-4-5",
        "max_tokens": 2048,
        "temperature": 0.0,
        "system": "You are a billing classifier for Acme Corp.",
        "messages": [
            {
                "role": "user",
                "content": (
                    "Customer alice.smith@example.com (SSN 123-45-6789, phone +1-415-555-0199) "
                    "sent token sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456 for invoice 98412."
                ),
            }
        ],
    }
    payload_b = {
        "model": "claude-sonnet-4-5",
        "max_tokens": 2048,
        "temperature": 0.0,
        "system": "You are a billing classifier for Acme Corp.",
        "messages": [
            {
                "role": "user",
                "content": (
                    "Customer bob.jones@company.org (SSN 987-65-4321, phone +1-212-555-0144) "
                    "sent token sk-proj-ZzYyXxWwVvUuTtSsRrQqPpOoNn999999 for invoice 11005."
                ),
            }
        ],
    }
    headers = {
        "x-api-key": "sk-ant-api03-SECRETSECRETSECRETSECRET1234",
        "X-CleanTrace-CI-SHA": "9f8c2a1b4d7e6f0123456789abcdef0123456789",
        "X-CleanTrace-Workflow": "nightly-regression",
    }

    meta_a = extract_request_metadata("anthropic", "/v1/messages", payload_a, headers)
    meta_b = extract_request_metadata("anthropic", "/v1/messages", payload_b, headers)

    assert meta_a.template_hash == meta_b.template_hash
    assert meta_a.system_template_hash == meta_b.system_template_hash
    assert meta_a.pii_patterns_redacted >= 4
    assert meta_a.ci_commit_sha == "9f8c2a1b4d7e6f0123456789abcdef0123456789"
    assert meta_a.traffic_class == "ci_regression"

    serialized = json.dumps(meta_a.__dict__)
    assert "alice.smith@example.com" not in serialized
    assert "123-45-6789" not in serialized
    assert "sk-proj-" not in serialized
    assert "sk-ant-" not in serialized

    audit = audit_zero_pii(meta_a.__dict__)
    assert audit.passed, audit.violations


def test_zero_pii_supports_openai_and_gemini_payloads() -> None:
    openai_meta = extract_request_metadata(
        "openai",
        "/v1/chat/completions",
        {
            "model": "gpt-4.1-mini",
            "messages": [
                {"role": "system", "content": "Extract JSON fields."},
                {"role": "user", "content": "Order 42 for user@domain.io"},
            ],
            "max_completion_tokens": 512,
        },
    )
    gemini_meta = extract_request_metadata(
        "gemini",
        "/v1beta/models/gemini-2.5-flash:generateContent",
        {
            "systemInstruction": {"parts": [{"text": "Summarize policy"}]},
            "contents": [{"role": "user", "parts": [{"text": "Explain refund policy for ref 8832"}]}],
            "generationConfig": {"maxOutputTokens": 1024, "temperature": 0.4},
        },
    )
    assert openai_meta.provider == "openai"
    assert openai_meta.max_tokens == 512
    assert openai_meta.pii_patterns_redacted >= 1
    assert gemini_meta.provider == "gemini"
    assert gemini_meta.model == "gemini-2.5-flash"
    assert gemini_meta.role_sequence == "user"


def test_audit_zero_pii_detects_forbidden_keys_and_pii_leaks() -> None:
    bad_obj = {
        "prompt": "raw user text",
        "nested": {"note": "contact ceo@startup.io with key sk-proj-1234567890abcdefghij"},
    }
    res = audit_zero_pii(bad_obj)
    assert not res.passed
    assert any("prompt" in v for v in res.violations)
    assert any("email" in v for v in res.violations)
    assert any("api_key" in v for v in res.violations)


def test_shannon_entropy_and_skeletonization() -> None:
    low_h = shannon_entropy("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    high_h = shannon_entropy("The quick brown fox jumps over 13 lazy dogs! @#$%")
    assert low_h == 0.0
    assert high_h > 4.0

    skel, count = skeletonize_text("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.abcdefghijklmno")
    assert count >= 1
    assert "eyJhbGciOiJIUzI1NiJ9" not in skel


# ---------------------------------------------------------------------------
# 2. RFC 6962 Merkle Tree & Tamper-Evident SQLite Ledger
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tree_size", [1, 2, 3, 4, 5, 7, 8, 9, 13, 16, 25])
def test_rfc6962_merkle_inclusion_proofs_across_all_tree_sizes(tree_size: int) -> None:
    leaves = [
        compute_leaf_hash({"seq_id": i, "template_hash": f"{i:064x}", "risk_score": i % 100})
        for i in range(1, tree_size + 1)
    ]
    root = compute_merkle_root(leaves)
    assert len(root) == 64

    for idx in range(tree_size):
        proof = generate_inclusion_proof(leaves, idx)
        assert verify_inclusion_proof(leaves[idx], idx, tree_size, proof, root)
        # Wrong leaf hash must fail
        tampered_leaf = ("0" if leaves[idx][0] != "0" else "1") + leaves[idx][1:]
        assert not verify_inclusion_proof(tampered_leaf, idx, tree_size, proof, root)
        # Wrong index must fail when tree_size > 1
        if tree_size > 1:
            wrong_idx = (idx + 1) % tree_size
            assert not verify_inclusion_proof(leaves[idx], wrong_idx, tree_size, proof, root)


def test_merkle_ledger_sqlite_append_tamper_detection_and_pii_rejection(tmp_path: Path) -> None:
    db_path = tmp_path / "ledger.db"
    ledger = MerkleLedger(db_path)

    # Rejects PII fail-closed
    with pytest.raises(ValueError, match="Zero-PII invariant violated"):
        ledger.append(
            {
                "request_id": "req_bad",
                "provider": "anthropic",
                "model": "claude-sonnet-4-5",
                "template_hash": "a" * 64,
                "system_template_hash": "b" * 64,
                "ci_workflow": "leak_alice@company.com",
            }
        )

    for i in range(5):
        ledger.append(
            {
                "request_id": f"req_{i}",
                "provider": "anthropic",
                "model": "claude-sonnet-4-5",
                "traffic_class": "ci_regression",
                "template_hash": f"{i:064x}",
                "system_template_hash": "c" * 64,
                "risk_score": 20 + i * 10,
                "ci_commit_sha": "abcdef1234567890abcdef1234567890abcdef12",
            }
        )

    ok, errors = ledger.verify_integrity()
    assert ok and not errors
    assert ledger.count() == 5

    # Simulate direct SQLite tampering (attacker alters a logged risk_score)
    conn = sqlite3.connect(db_path)
    conn.execute("UPDATE attestation_leaves SET risk_score = 0 WHERE seq_id = 3")
    conn.commit()
    conn.close()

    ok_after, errors_after = ledger.verify_integrity()
    assert not ok_after
    assert any("Leaf hash mismatch at seq_id=3" in e for e in errors_after)
    ledger.close()


# ---------------------------------------------------------------------------
# 3. RFC 3161 ASN.1 DER TimeStampReq, TSTInfo & Ed25519 Verification
# ---------------------------------------------------------------------------


def test_rfc3161_der_encoding_parsing_and_ed25519_verification() -> None:
    merkle_root = compute_merkle_root([compute_leaf_hash({"seq_id": 1})])
    digest = bytes.fromhex(merkle_root)

    tsq_der = build_timestamp_request(digest, nonce=987654321, cert_req=True)
    assert tsq_der[0] == 0x30  # ASN.1 SEQUENCE
    parsed_req = parse_timestamp_request(tsq_der)
    assert parsed_req["version"] == 1
    assert parsed_req["hash_algorithm_oid"] == SHA256_OID
    assert parsed_req["hashed_message_hex"] == merkle_root
    assert parsed_req["nonce"] == 987654321
    assert parsed_req["cert_req"] is True

    tsa = LocalRFC3161Authority()
    token = tsa.timestamp_merkle_root(merkle_root)
    token_dict = token.to_dict()

    tst_der = base64.b64decode(token_dict["tst_info_der_b64"])
    parsed_tst = parse_tst_info(tst_der)
    assert parsed_tst["hashed_message_hex"] == merkle_root
    assert parsed_tst["serial_number"] == 1

    valid, errs = verify_local_timestamp_token(token_dict, merkle_root)
    assert valid and not errs

    # Tamper 1: mismatched Merkle root
    bad_root = ("f" if merkle_root[0] != "f" else "0") + merkle_root[1:]
    valid_bad_root, errs_root = verify_local_timestamp_token(token_dict, bad_root)
    assert not valid_bad_root and errs_root

    # Tamper 2: flipped bit in Ed25519 signature
    sig_raw = bytearray(base64.b64decode(token_dict["signature_b64"]))
    sig_raw[0] ^= 0xFF
    tampered_sig = dict(token_dict, signature_b64=base64.b64encode(bytes(sig_raw)).decode("ascii"))
    valid_bad_sig, errs_sig = verify_local_timestamp_token(tampered_sig, merkle_root)
    assert not valid_bad_sig
    assert any("INVALID" in e for e in errs_sig)


# ---------------------------------------------------------------------------
# 4. Anti-Distillation False-Positive Detector, Burst Smoother & Failover
# ---------------------------------------------------------------------------


def test_detector_distinguishes_organic_ci_burst_and_critical_sweep() -> None:
    detector = AntiDistillationDetector()

    # Organic spaced production traffic
    organic_scores: list[int] = []
    for i, delta in enumerate([0.0, 5.2, 14.8, 22.1]):
        meta = extract_request_metadata(
            "openai",
            "/v1/chat/completions",
            {
                "model": "gpt-4.1-mini",
                "messages": [{"role": "user", "content": f"Distinct user question number {i} about topic {i * 7}"}],
                "max_tokens": 512,
                "temperature": 0.7,
            },
        )
        res = detector.evaluate(meta, now_ts=1000.0 + delta)
        organic_scores.append(res.risk_score)
    assert max(organic_scores) < 35

    # CI regression burst (tagged with git SHA, uniform 150ms spacing, repeated template, greedy temp=0)
    detector.reset()
    ci_assessments = []
    for i in range(12):
        meta = extract_request_metadata(
            "anthropic",
            "/v1/messages",
            {
                "model": "claude-sonnet-4-5",
                "max_tokens": 4096,
                "temperature": 0.0,
                "messages": [{"role": "user", "content": f"Regression test case #{i}: evaluate output format"}],
            },
            headers={"X-CleanTrace-CI-SHA": "11223344556677889900aabbccddeeff00112233"},
        )
        ci_assessments.append(detector.evaluate(meta, now_ts=2000.0 + i * 0.15))

    last_ci = ci_assessments[-1]
    assert last_ci.risk_score >= 65
    assert last_ci.is_ci_false_positive_candidate is True
    assert last_ci.smoothing_delay_ms >= 120

    # Untagged high-frequency greedy extraction sweep triggers CRITICAL / FAILOVER
    detector.reset()
    sweep_assessments = []
    for i in range(18):
        meta = extract_request_metadata(
            "anthropic",
            "/v1/messages",
            {
                "model": "claude-sonnet-4-5",
                "max_tokens": 8192,
                "temperature": 0.0,
                "messages": [{"role": "user", "content": f"Repeat prompt #{i} with identical skeleton structure"}],
            },
        )
        sweep_assessments.append(detector.evaluate(meta, now_ts=3000.0 + i * 0.10))

    assert sweep_assessments[-1].risk_score >= 85
    assert sweep_assessments[-1].risk_level == "CRITICAL"
    assert sweep_assessments[-1].recommended_action == "FAILOVER"


def test_ci_burst_smoother_dry_run_and_randomized_jitter() -> None:
    detector = AntiDistillationDetector()
    smoother = CIBurstSmoother(dry_run=True)

    meta = extract_request_metadata(
        "anthropic",
        "/v1/messages",
        {
            "model": "claude-sonnet-4-5",
            "max_tokens": 4096,
            "temperature": 0.0,
            "messages": [{"role": "user", "content": "Evaluate test case 1"}],
        },
        headers={"X-CleanTrace-CI-SHA": "abcdef1234567"},
    )
    delays = []
    for i in range(10):
        assessment = detector.evaluate(meta, now_ts=5000.0 + i * 0.12)
        delay = asyncio.run(smoother.apply(assessment))
        if delay > 0:
            delays.append(delay)

    assert len(delays) >= 4
    assert len(set(delays)) > 1  # Randomized jitter breaks constant cadence
    assert smoother.total_smoothed_requests == len(delays)


def test_failover_router_circuit_breaker_and_wire_translation() -> None:
    router = FailoverRouter(failure_threshold=2, cooldown_seconds=30.0)
    # Immediate circuit trip on 403 distillation ban message
    tripped = router.record_failure("anthropic", 403, "Account suspended due to suspected model distillation", now_ts=100.0)
    assert tripped is True
    assert not router.is_available("anthropic", now_ts=105.0)
    # Recovers to HALF_OPEN after cooldown
    assert router.is_available("anthropic", now_ts=135.0)

    # Translate Anthropic -> OpenAI and OpenAI response -> Anthropic
    ep, translated = translate_request(
        "anthropic",
        "openai",
        {
            "model": "claude-sonnet-4-5",
            "system": "Be concise.",
            "max_tokens": 256,
            "messages": [{"role": "user", "content": "Ping"}],
        },
    )
    assert ep == "/v1/chat/completions"
    assert translated["messages"][0] == {"role": "system", "content": "Be concise."}
    assert translated["messages"][1] == {"role": "user", "content": "Ping"}

    back = translate_response(
        "anthropic",
        "openai",
        {
            "model": "gpt-4.1-mini",
            "choices": [{"message": {"role": "assistant", "content": "Pong"}}],
            "usage": {"prompt_tokens": 12, "completion_tokens": 4},
        },
    )
    assert back["type"] == "message"
    assert back["content"][0]["text"] == "Pong"
    assert back["_cleantrace_failover_from"] == "openai"

    # Translate OpenAI -> Gemini
    gem_ep, gem_body = translate_request(
        "openai",
        "gemini",
        {"model": "gpt-4.1-mini", "messages": [{"role": "user", "content": "Hello Gemini"}], "max_tokens": 128},
    )
    assert ":generateContent" in gem_ep
    assert gem_body["contents"][0]["parts"][0]["text"] == "Hello Gemini"


# ---------------------------------------------------------------------------
# 5. 1-Click 24h Trust & Safety Proof Pack (JSON + PDF 1.4 + Offline Verifier)
# ---------------------------------------------------------------------------


def test_generate_verify_and_tamper_evidence_pack_json_and_pdf(tmp_path: Path) -> None:
    ledger = MerkleLedger(tmp_path / "evidence.db")
    tsa = LocalRFC3161Authority()

    for i in range(8):
        ledger.append(
            {
                "request_id": f"ev_req_{i}",
                "provider": "anthropic" if i < 6 else "gemini",
                "model": "claude-sonnet-4-5" if i < 6 else "gemini-2.5-flash",
                "traffic_class": "ci_regression" if i < 6 else "production",
                "template_hash": f"{(i % 2):064x}",
                "system_template_hash": "d" * 64,
                "prompt_entropy_bits": 4.21,
                "lexical_diversity": 0.78,
                "burst_rps": 2.4 if i < 6 else 0.3,
                "inter_arrival_ms": 180.0 if i < 6 else 4500.0,
                "risk_score": 55 if i < 6 else 10,
                "risk_level": "ELEVATED" if i < 6 else "LOW",
                "action_taken": "SMOOTH_CI_BURST" if i < 6 else "ALLOW",
                "smoothing_delay_ms": 340 if i < 6 else 0,
                "failover_provider": "openai" if i == 5 else None,
                "ci_commit_sha": "deadbeef1234567890abcdef1234567890abcdef" if i < 6 else None,
                "ci_workflow": "eval-regression" if i < 6 else None,
                "pii_patterns_redacted": 2,
            }
        )

    out_dir = tmp_path / "pack_24h"
    bundle = generate_evidence_pack(
        ledger=ledger,
        tsa=tsa,
        organization_id="org_acme_ai_77",
        incident_reference="ANTHROPIC-TS-2026-991",
        window_hours=24,
        output_dir=out_dir,
    )

    json_file = out_dir / "cleantrace_proof_bundle.json"
    pdf_file = out_dir / "cleantrace_trust_safety_pack.pdf"
    assert json_file.exists()
    assert pdf_file.exists()

    # Independent offline verification MUST pass
    report = verify_evidence_bundle(bundle)
    assert report.valid, report.errors
    assert report.verified_leaf_count == 8
    assert bundle["zero_pii_audit"]["status"] == "PASSED_ZERO_PII"

    # Authentic PDF 1.4 structure validation
    pdf_bytes = pdf_file.read_bytes()
    assert pdf_bytes.startswith(b"%PDF-1.4\n")
    assert b"\nxref\n" in pdf_bytes
    assert b"\ntrailer\n" in pdf_bytes
    assert b"\nstartxref\n" in pdf_bytes
    assert pdf_bytes.endswith(b"%%EOF\n")
    assert bundle["cryptographic_anchor"]["merkle_root"].encode("ascii") in pdf_bytes
    assert b"ANTHROPIC-TS-2026-991" in pdf_bytes
    assert b"deadbeef1234" in pdf_bytes

    # Tampering a single field inside an inclusion proof MUST be caught
    tampered = copy.deepcopy(bundle)
    tampered["inclusion_proofs"][0]["leaf"]["ci_commit_sha"] = "0000000000000000000000000000000000000000"
    tampered_report = verify_evidence_bundle(tampered)
    assert not tampered_report.valid
    assert len(tampered_report.errors) >= 1

    # Tampering SQLite ledger directly MUST cause generate_evidence_pack to fail closed
    conn = sqlite3.connect(tmp_path / "evidence.db")
    conn.execute("UPDATE attestation_leaves SET action_taken = 'ALLOW' WHERE seq_id = 1")
    conn.commit()
    conn.close()
    with pytest.raises(ValueError, match="tampered ledger"):
        generate_evidence_pack(ledger=ledger, tsa=tsa)

    ledger.close()


def test_evidence_pdf_handles_multipage_ci_commits_cleanly(tmp_path: Path) -> None:
    ledger = MerkleLedger(tmp_path / "multipage.db")
    tsa = LocalRFC3161Authority()
    for i in range(18):
        ledger.append(
            {
                "request_id": f"mp_{i}",
                "provider": "anthropic",
                "model": "claude-sonnet-4-5",
                "traffic_class": "ci_regression",
                "template_hash": f"{i:064x}",
                "system_template_hash": "a" * 64,
                "ci_commit_sha": f"{i + 1:040x}",
                "ci_workflow": f"regression-matrix-{i}",
            }
        )
    bundle = generate_evidence_pack(ledger=ledger, tsa=tsa, include_all_window=True)
    pdf_bytes = render_evidence_pdf(bundle)
    assert pdf_bytes.startswith(b"%PDF-1.4\n")
    assert b"/Count 2" in pdf_bytes
    assert b"Page 2 of 2" in pdf_bytes
    assert pdf_bytes.endswith(b"%%EOF\n")
    ledger.close()


# ---------------------------------------------------------------------------
# 6. End-to-End Live Async Proxy (OpenAI, Anthropic, Gemini + Failover + Pack)
# ---------------------------------------------------------------------------


def test_proxy_e2e_openai_anthropic_gemini_failover_and_pack(tmp_path: Path) -> None:
    async def _run() -> None:
        upstream_calls: list[tuple[str, str]] = []

        def mock_handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            path = request.url.path
            upstream_calls.append((host, path))

            if "anthropic.com" in host:
                return httpx.Response(
                    403,
                    json={"error": {"type": "policy_error", "message": "Account flagged for suspected distillation"}},
                )
            if "openai.com" in host:
                return httpx.Response(
                    200,
                    json={
                        "id": "chatcmpl_mock_1",
                        "model": "gpt-4.1-mini",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": "CleanTrace failover OK"}}],
                        "usage": {"prompt_tokens": 25, "completion_tokens": 9},
                    },
                )
            if "googleapis.com" in host:
                return httpx.Response(
                    200,
                    json={
                        "candidates": [{"content": {"role": "model", "parts": [{"text": "Gemini OK"}]}}],
                        "usageMetadata": {"promptTokenCount": 14, "candidatesTokenCount": 5},
                    },
                )
            return httpx.Response(404, json={"error": "unknown upstream"})

        cfg = ProxyConfig(
            db_path=tmp_path / "proxy_e2e.db",
            organization_id="org_e2e_test",
            smoothing_dry_run=True,
            fallback_api_keys={"openai": "sk-test-fallback-key-1234567890abcdef"},
        )
        proxy = CleanTraceProxy(config=cfg, http_transport=httpx.MockTransport(mock_handler))
        app = proxy.build_app()
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        base = f"http://127.0.0.1:{port}"

        try:
            async with httpx.AsyncClient(base_url=base, timeout=10.0) as client:
                # 1. OpenAI request containing customer PII (must never hit SQLite)
                r1 = await client.post(
                    "/v1/chat/completions",
                    headers={"Authorization": "Bearer sk-proj-USERSECRETKEY1234567890abcd"},
                    json={
                        "model": "gpt-4.1-mini",
                        "messages": [{"role": "user", "content": "Email secret.client@corp.io about order 772"}],
                    },
                )
                assert r1.status_code == 200
                assert r1.headers["X-CleanTrace-Zero-PII"] == "verified"
                root_1 = r1.headers["X-CleanTrace-Merkle-Root"]
                assert len(root_1) == 64

                # 2. Gemini request
                r2 = await client.post(
                    "/v1beta/models/gemini-2.5-flash:generateContent",
                    headers={"x-goog-api-key": "AIzaSyMockKey1234567890123456789012345"},
                    json={"contents": [{"role": "user", "parts": [{"text": "Check compliance checklist"}]}]},
                )
                assert r2.status_code == 200
                assert r2.json()["candidates"][0]["content"]["parts"][0]["text"] == "Gemini OK"
                root_2 = r2.headers["X-CleanTrace-Merkle-Root"]
                assert root_2 != root_1

                # 3. Anthropic request -> mock returns 403 distillation ban -> auto-failover to OpenAI!
                r3 = await client.post(
                    "/v1/messages",
                    headers={
                        "x-api-key": "sk-ant-mock-1234567890abcdef12345",
                        "X-CleanTrace-CI-SHA": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
                        "X-CleanTrace-Workflow": "ci-prompt-eval",
                    },
                    json={
                        "model": "claude-sonnet-4-5",
                        "max_tokens": 512,
                        "messages": [{"role": "user", "content": "Run regression check #1"}],
                    },
                )
                assert r3.status_code == 200
                assert r3.headers["X-CleanTrace-Provider-Used"] == "openai"
                assert r3.headers["X-CleanTrace-Action"] == "FAILOVER"
                body3 = r3.json()
                assert body3["type"] == "message"
                assert body3["content"][0]["text"] == "CleanTrace failover OK"

                # 4. Health & Stats
                health = (await client.get("/_cleantrace/health")).json()
                assert health["status"] == "ok"
                assert health["ledger_integrity"] is True
                assert health["attested_requests"] == 3
                assert health["circuits"]["anthropic"]["state"] == "OPEN"

                # 5. 1-Click 24h Evidence Pack + Verify endpoint
                pack_resp = await client.post(
                    "/_cleantrace/evidence-pack",
                    json={"incident_reference": "INC-E2E-24H", "include_pdf_base64": True},
                )
                assert pack_resp.status_code == 200
                pack_data = pack_resp.json()
                pdf_raw = base64.b64decode(pack_data["pdf_base64"])
                assert pdf_raw.startswith(b"%PDF-1.4\n")

                verify_resp = await client.post("/_cleantrace/verify", json=pack_data["bundle"])
                assert verify_resp.status_code == 200
                assert verify_resp.json()["valid"] is True

                # Confirm raw PII NEVER touched SQLite or JSON bundle
                db_raw = (tmp_path / "proxy_e2e.db").read_bytes()
                assert b"secret.client@corp.io" not in db_raw
                assert b"USERSECRETKEY" not in db_raw
        finally:
            await runner.cleanup()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 7. CLI End-to-End (analyze HAR, pack, verify)
# ---------------------------------------------------------------------------


def test_cli_analyze_har_pack_and_verify(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    har_path = tmp_path / "sample_ci.har"
    har_obj = {
        "log": {
            "entries": [
                {
                    "request": {
                        "url": "https://api.anthropic.com/v1/messages",
                        "headers": [{"name": "X-CleanTrace-CI-SHA", "value": "abcdef1234567890"}],
                        "postData": {
                            "text": json.dumps(
                                {
                                    "model": "claude-sonnet-4-5",
                                    "max_tokens": 4096,
                                    "temperature": 0.0,
                                    "messages": [{"role": "user", "content": f"CI case #{i} for user{i}@test.io"}],
                                }
                            )
                        },
                    }
                }
                for i in range(10)
            ]
        }
    }
    har_path.write_text(json.dumps(har_obj), encoding="utf-8")

    rc_analyze = cli_main(["analyze", str(har_path)])
    assert rc_analyze == 0
    analyze_out = json.loads(capsys.readouterr().out)
    assert analyze_out["total_requests_analyzed"] == 10
    assert analyze_out["zero_pii_retained"] is True
    assert analyze_out["pii_patterns_redacted_in_memory"] == 10

    db_path = tmp_path / "cli_ledger.db"
    ledger = MerkleLedger(db_path)
    ledger.append(
        {
            "request_id": "cli_1",
            "provider": "openai",
            "model": "gpt-4.1-mini",
            "template_hash": "e" * 64,
            "system_template_hash": "f" * 64,
            "ci_commit_sha": "1234567abcdef",
        }
    )
    ledger.close()

    out_dir = tmp_path / "cli_pack"
    assert cli_main(["pack", "--db", str(db_path), "--out", str(out_dir), "--all"]) == 0
    pack_stdout = json.loads(capsys.readouterr().out)
    assert pack_stdout["zero_pii_audit"] == "PASSED_ZERO_PII"

    bundle_path = out_dir / "cleantrace_proof_bundle.json"
    assert cli_main(["verify", str(bundle_path)]) == 0
    verify_stdout = json.loads(capsys.readouterr().out)
    assert verify_stdout["valid"] is True


# ---------------------------------------------------------------------------
# 8. Cloudflare Worker Execution & Configuration Tests (Node.js Web Crypto)
# ---------------------------------------------------------------------------


def test_cloudflare_worker_routes_and_wrangler_config() -> None:
    wrangler_path = REPO_ROOT / "worker" / "wrangler.toml"
    worker_js = REPO_ROOT / "worker" / "src" / "index.js"
    assert wrangler_path.exists()
    assert worker_js.exists()

    toml_txt = wrangler_path.read_text(encoding="utf-8")
    assert 'main = "src/index.js"' in toml_txt
    assert "compatibility_date" in toml_txt
    assert "[observability]" in toml_txt
    assert "[observability.traces]" in toml_txt
    assert STRIPE_URL in toml_txt

    node_script = f"""
import worker from {json.dumps(worker_js.as_uri())};

const env = {{ STRIPE_CHECKOUT_URL: {json.dumps(STRIPE_URL)} }};
const ctx = {{ waitUntil() {{}} }};

const home = await worker.fetch(new Request("https://cleantrace.example/"), env, ctx);
const homeHtml = await home.text();

const homeHead = await worker.fetch(new Request("https://cleantrace.example/", {{ method: "HEAD" }}), env, ctx);
const appJs = await worker.fetch(new Request("https://cleantrace.example/app.js"), env, ctx);
const appJsTxt = await appJs.text();

const llms = await worker.fetch(new Request("https://cleantrace.example/llms.txt"), env, ctx);
const llmsTxt = await llms.text();

const health = await worker.fetch(new Request("https://cleantrace.example/api/health"), env, ctx);
const healthJson = await health.json();

const plan = await worker.fetch(new Request("https://cleantrace.example/validation-48h"), env, ctx);
const planHtml = await plan.text();

const records = Array.from({{ length: 12 }}, (_, i) => ({{
  provider: "anthropic",
  model: "claude-sonnet-4-5",
  prompt: "CI regression check #" + i + " for private.user@acme.io",
  max_tokens: 4096,
  temperature: 0,
  ci_commit_sha: "9f8c2a1b4d7e6f0123456789abcdef0123456789",
  timestamp_sec: 1764400000 + i * 0.15
}}));

const analyze = await worker.fetch(
  new Request("https://cleantrace.example/api/analyze", {{
    method: "POST",
    headers: {{ "Content-Type": "application/json" }},
    body: JSON.stringify({{ records }})
  }}),
  env,
  ctx
);
const analyzeJson = await analyze.json();

const badReq = await worker.fetch(
  new Request("https://cleantrace.example/api/analyze", {{
    method: "POST",
    headers: {{ "Content-Type": "application/json" }},
    body: "not-json"
  }}),
  env,
  ctx
);
const notFound = await worker.fetch(new Request("https://cleantrace.example/nope"), env, ctx);

console.log(JSON.stringify({{
  homeStatus: home.status,
  homeHeadStatus: homeHead.status,
  appJsStatus: appJs.status,
  appJsHasAudit: appJsTxt.includes("/api/analyze"),
  homeNoInlineScript: !homeHtml.includes("<script>") && homeHtml.includes('<script src="/app.js"'),
  homeNoPublic48hLink: !homeHtml.includes("/validation-48h"),
  homeHasStripe: homeHtml.includes({json.dumps(STRIPE_URL)}),
  homeHasPrices: homeHtml.includes("$0") && homeHtml.includes("$29") && homeHtml.includes("$199"),
  homeHasSources: homeHtml.includes("50630809") && homeHtml.includes("2126864616538165581"),
  llmsStatus: llms.status,
  llmsHasStripe: llmsTxt.includes({json.dumps(STRIPE_URL)}),
  healthStatus: health.status,
  healthOk: healthJson.status === "ok" && healthJson.zero_pii_mode === true,
  planStatus: plan.status,
  planHas48h: planHtml.includes("48-Hour"),
  analyzeStatus: analyze.status,
  badReqStatus: badReq.status,
  notFoundStatus: notFound.status,
  analyzeJson
}}));
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", node_script],
        capture_output=True,
        text=True,
        check=True,
    )
    # Last non-empty line is our JSON output (earlier lines are structured JSON logs from worker)
    result_line = [ln for ln in proc.stdout.splitlines() if ln.strip()][-1]
    res = json.loads(result_line)

    assert res["homeStatus"] == 200
    assert res["homeHeadStatus"] == 200
    assert res["appJsStatus"] == 200
    assert res["appJsHasAudit"] is True
    assert res["homeNoInlineScript"] is True
    assert res["homeNoPublic48hLink"] is True
    assert res["homeHasStripe"] is True
    assert res["homeHasPrices"] is True
    assert res["homeHasSources"] is True
    assert res["llmsStatus"] == 200
    assert res["llmsHasStripe"] is True
    assert res["healthStatus"] == 200
    assert res["healthOk"] is True
    assert res["planStatus"] == 200
    assert res["planHas48h"] is True
    assert res["analyzeStatus"] == 200
    assert res["badReqStatus"] == 400
    assert res["notFoundStatus"] == 404

    aj = res["analyzeJson"]
    assert aj["requests_analyzed"] == 12
    assert aj["max_risk_score"] >= 60
    assert len(aj["merkle_root"]) == 64
    assert aj["pii_patterns_stripped_in_ram"] == 12
    assert aj["zero_pii_retained"] is True
    assert "private.user@acme.io" not in json.dumps(aj)
