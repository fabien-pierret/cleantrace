"""RFC 6962 domain-separated SHA-256 Merkle Tree & tamper-evident SQLite ledger.

Uses Certificate Transparency (RFC 6962) tree construction:
  - Leaf hash:     SHA-256(0x00 || canonical_json(leaf))
  - Internal node: SHA-256(0x01 || left_digest || right_digest)
  - Tree split:    largest power of two strictly less than tree size n

This guarantees resistance against second-preimage attacks and yields compact,
unambiguous O(log N) inclusion proofs for any tree size N >= 1.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cleantrace.zero_pii import audit_zero_pii

EMPTY_MERKLE_ROOT = hashlib.sha256(b"").hexdigest()


def canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    """Deterministic UTF-8 JSON encoding with sorted keys and no insignificant whitespace."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


@dataclass(frozen=True)
class AttestationLeaf:
    """Single Zero-PII attestation record stored as a Merkle tree leaf."""

    seq_id: int
    timestamp_utc: str
    request_id: str
    provider: str
    model: str
    traffic_class: str
    template_hash: str
    system_template_hash: str
    role_sequence: str
    message_count: int
    input_tokens_est: int
    output_tokens_est: int
    max_tokens: int
    prompt_entropy_bits: float
    lexical_diversity: float
    burst_rps: float
    inter_arrival_ms: float
    risk_score: int
    risk_level: str
    action_taken: str
    smoothing_delay_ms: int
    failover_provider: str | None
    ci_commit_sha: str | None
    ci_workflow: str | None
    ci_repo_hash: str | None
    http_status: int
    pii_patterns_redacted: int

    def to_canonical_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_leaf_hash(leaf: AttestationLeaf | dict[str, Any]) -> str:
    """Compute RFC 6962 domain-separated leaf digest: SHA-256(0x00 || canonical_json)."""
    payload = leaf.to_canonical_dict() if isinstance(leaf, AttestationLeaf) else leaf
    return hashlib.sha256(b"\x00" + canonical_json_bytes(payload)).hexdigest()


def _hash_children(left_bytes: bytes, right_bytes: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left_bytes + right_bytes).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    if n <= 1:
        raise ValueError("n must be > 1")
    return 1 << ((n - 1).bit_length() - 1)


def _merkle_tree_hash_bytes(leaf_bytes: list[bytes]) -> bytes:
    n = len(leaf_bytes)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaf_bytes[0]
    k = _largest_power_of_two_less_than(n)
    left = _merkle_tree_hash_bytes(leaf_bytes[:k])
    right = _merkle_tree_hash_bytes(leaf_bytes[k:])
    return _hash_children(left, right)


def compute_merkle_root(leaf_hashes: list[str]) -> str:
    """Compute the RFC 6962 Merkle Tree Root over an ordered list of hex leaf digests."""
    if not leaf_hashes:
        return EMPTY_MERKLE_ROOT
    raw = [bytes.fromhex(h) for h in leaf_hashes]
    return _merkle_tree_hash_bytes(raw).hex()


def generate_inclusion_proof(leaf_hashes: list[str], index: int) -> list[dict[str, str]]:
    """Generate an RFC 6962 audit path proving ``leaf_hashes[index]`` is in the tree.

    Each step is ``{"position": "left" | "right", "hash": "<64-char hex>"}``,
    indicating which side the sibling sits on when folding bottom-up to the root.
    """
    n = len(leaf_hashes)
    if n == 0:
        raise ValueError("Cannot generate inclusion proof for an empty tree")
    if not (0 <= index < n):
        raise IndexError(f"Leaf index {index} out of range for tree size {n}")

    raw = [bytes.fromhex(h) for h in leaf_hashes]

    def _prove(m: int, subtree: list[bytes]) -> list[dict[str, str]]:
        size = len(subtree)
        if size == 1:
            return []
        k = _largest_power_of_two_less_than(size)
        if m < k:
            path = _prove(m, subtree[:k])
            sibling = _merkle_tree_hash_bytes(subtree[k:]).hex()
            path.append({"position": "right", "hash": sibling})
            return path
        path = _prove(m - k, subtree[k:])
        sibling = _merkle_tree_hash_bytes(subtree[:k]).hex()
        path.append({"position": "left", "hash": sibling})
        return path

    return _prove(index, raw)


def _expected_proof_positions(index: int, tree_size: int) -> list[str]:
    """Deterministically compute expected left/right step order for (index, tree_size)."""
    if tree_size == 1:
        return []
    k = _largest_power_of_two_less_than(tree_size)
    if index < k:
        return _expected_proof_positions(index, k) + ["right"]
    return _expected_proof_positions(index - k, tree_size - k) + ["left"]


def verify_inclusion_proof(
    leaf_hash: str,
    index: int,
    tree_size: int,
    proof: list[dict[str, str]],
    expected_root: str,
) -> bool:
    """Verify an RFC 6962 Merkle inclusion proof mathematically."""
    if tree_size <= 0 or not (0 <= index < tree_size):
        return False
    expected_positions = _expected_proof_positions(index, tree_size)
    if len(proof) != len(expected_positions):
        return False

    try:
        current = bytes.fromhex(leaf_hash)
    except ValueError:
        return False

    for step, expected_pos in zip(proof, expected_positions):
        pos = step.get("position")
        sib_hex = step.get("hash", "")
        if pos != expected_pos:
            return False
        try:
            sibling = bytes.fromhex(sib_hex)
        except ValueError:
            return False
        if len(sibling) != 32:
            return False
        if pos == "left":
            current = _hash_children(sibling, current)
        else:
            current = _hash_children(current, sibling)

    return current.hex() == expected_root


class MerkleLedger:
    """Append-only SQLite Zero-PII attestation ledger with tamper verification."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        if self.db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS attestation_leaves (
                seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_utc TEXT NOT NULL,
                request_id TEXT NOT NULL UNIQUE,
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                traffic_class TEXT NOT NULL,
                template_hash TEXT NOT NULL,
                system_template_hash TEXT NOT NULL,
                role_sequence TEXT NOT NULL,
                message_count INTEGER NOT NULL,
                input_tokens_est INTEGER NOT NULL,
                output_tokens_est INTEGER NOT NULL,
                max_tokens INTEGER NOT NULL,
                prompt_entropy_bits REAL NOT NULL,
                lexical_diversity REAL NOT NULL,
                burst_rps REAL NOT NULL,
                inter_arrival_ms REAL NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                action_taken TEXT NOT NULL,
                smoothing_delay_ms INTEGER NOT NULL,
                failover_provider TEXT,
                ci_commit_sha TEXT,
                ci_workflow TEXT,
                ci_repo_hash TEXT,
                http_status INTEGER NOT NULL,
                pii_patterns_redacted INTEGER NOT NULL,
                leaf_hash TEXT NOT NULL,
                merkle_root TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS rfc3161_checkpoints (
                checkpoint_id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at_utc TEXT NOT NULL,
                leaf_count INTEGER NOT NULL,
                merkle_root TEXT NOT NULL,
                tsa_mode TEXT NOT NULL,
                tsa_policy_oid TEXT NOT NULL,
                serial_number INTEGER NOT NULL,
                gen_time_utc TEXT NOT NULL,
                token_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_leaves_timestamp ON attestation_leaves(timestamp_utc);
            CREATE INDEX IF NOT EXISTS idx_leaves_ci_sha ON attestation_leaves(ci_commit_sha);
            CREATE INDEX IF NOT EXISTS idx_leaves_template ON attestation_leaves(template_hash);
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def count(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) AS c FROM attestation_leaves").fetchone()
        return int(row["c"]) if row else 0

    def current_root(self) -> str:
        row = self._conn.execute(
            "SELECT merkle_root FROM attestation_leaves ORDER BY seq_id DESC LIMIT 1"
        ).fetchone()
        return str(row["merkle_root"]) if row else EMPTY_MERKLE_ROOT

    def append(self, fields: dict[str, Any]) -> tuple[AttestationLeaf, str, str]:
        """Append a Zero-PII record to the ledger and return ``(leaf, leaf_hash, merkle_root)``.

        Fail-closed: runs ``audit_zero_pii`` before inserting any record into SQLite.
        """
        pii_check = audit_zero_pii(fields)
        if not pii_check.passed:
            raise ValueError(f"Zero-PII invariant violated before ledger write: {pii_check.violations}")

        cur = self._conn.cursor()
        row = cur.execute("SELECT COALESCE(MAX(seq_id), 0) AS max_id FROM attestation_leaves").fetchone()
        next_seq = int(row["max_id"]) + 1

        ts = fields.get("timestamp_utc") or datetime.now(timezone.utc).isoformat()
        leaf = AttestationLeaf(
            seq_id=next_seq,
            timestamp_utc=str(ts),
            request_id=str(fields["request_id"]),
            provider=str(fields["provider"]),
            model=str(fields["model"]),
            traffic_class=str(fields.get("traffic_class", "production")),
            template_hash=str(fields["template_hash"]),
            system_template_hash=str(fields["system_template_hash"]),
            role_sequence=str(fields.get("role_sequence", "user")),
            message_count=int(fields.get("message_count", 1)),
            input_tokens_est=int(fields.get("input_tokens_est", 0)),
            output_tokens_est=int(fields.get("output_tokens_est", 0)),
            max_tokens=int(fields.get("max_tokens", 1024)),
            prompt_entropy_bits=float(fields.get("prompt_entropy_bits", 0.0)),
            lexical_diversity=float(fields.get("lexical_diversity", 0.0)),
            burst_rps=float(fields.get("burst_rps", 0.0)),
            inter_arrival_ms=float(fields.get("inter_arrival_ms", 0.0)),
            risk_score=int(fields.get("risk_score", 0)),
            risk_level=str(fields.get("risk_level", "LOW")),
            action_taken=str(fields.get("action_taken", "ALLOW")),
            smoothing_delay_ms=int(fields.get("smoothing_delay_ms", 0)),
            failover_provider=fields.get("failover_provider"),
            ci_commit_sha=fields.get("ci_commit_sha"),
            ci_workflow=fields.get("ci_workflow"),
            ci_repo_hash=fields.get("ci_repo_hash"),
            http_status=int(fields.get("http_status", 200)),
            pii_patterns_redacted=int(fields.get("pii_patterns_redacted", 0)),
        )

        leaf_hash = compute_leaf_hash(leaf)
        existing_hashes = [
            str(r["leaf_hash"])
            for r in cur.execute("SELECT leaf_hash FROM attestation_leaves ORDER BY seq_id ASC").fetchall()
        ]
        existing_hashes.append(leaf_hash)
        new_root = compute_merkle_root(existing_hashes)

        cur.execute(
            """
            INSERT INTO attestation_leaves (
                seq_id, timestamp_utc, request_id, provider, model, traffic_class,
                template_hash, system_template_hash, role_sequence, message_count,
                input_tokens_est, output_tokens_est, max_tokens, prompt_entropy_bits,
                lexical_diversity, burst_rps, inter_arrival_ms, risk_score, risk_level,
                action_taken, smoothing_delay_ms, failover_provider, ci_commit_sha,
                ci_workflow, ci_repo_hash, http_status, pii_patterns_redacted,
                leaf_hash, merkle_root
            ) VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
            )
            """,
            (
                leaf.seq_id,
                leaf.timestamp_utc,
                leaf.request_id,
                leaf.provider,
                leaf.model,
                leaf.traffic_class,
                leaf.template_hash,
                leaf.system_template_hash,
                leaf.role_sequence,
                leaf.message_count,
                leaf.input_tokens_est,
                leaf.output_tokens_est,
                leaf.max_tokens,
                leaf.prompt_entropy_bits,
                leaf.lexical_diversity,
                leaf.burst_rps,
                leaf.inter_arrival_ms,
                leaf.risk_score,
                leaf.risk_level,
                leaf.action_taken,
                leaf.smoothing_delay_ms,
                leaf.failover_provider,
                leaf.ci_commit_sha,
                leaf.ci_workflow,
                leaf.ci_repo_hash,
                leaf.http_status,
                leaf.pii_patterns_redacted,
                leaf_hash,
                new_root,
            ),
        )
        self._conn.commit()
        return leaf, leaf_hash, new_root

    def _row_to_leaf(self, row: sqlite3.Row) -> AttestationLeaf:
        return AttestationLeaf(
            seq_id=int(row["seq_id"]),
            timestamp_utc=str(row["timestamp_utc"]),
            request_id=str(row["request_id"]),
            provider=str(row["provider"]),
            model=str(row["model"]),
            traffic_class=str(row["traffic_class"]),
            template_hash=str(row["template_hash"]),
            system_template_hash=str(row["system_template_hash"]),
            role_sequence=str(row["role_sequence"]),
            message_count=int(row["message_count"]),
            input_tokens_est=int(row["input_tokens_est"]),
            output_tokens_est=int(row["output_tokens_est"]),
            max_tokens=int(row["max_tokens"]),
            prompt_entropy_bits=float(row["prompt_entropy_bits"]),
            lexical_diversity=float(row["lexical_diversity"]),
            burst_rps=float(row["burst_rps"]),
            inter_arrival_ms=float(row["inter_arrival_ms"]),
            risk_score=int(row["risk_score"]),
            risk_level=str(row["risk_level"]),
            action_taken=str(row["action_taken"]),
            smoothing_delay_ms=int(row["smoothing_delay_ms"]),
            failover_provider=row["failover_provider"],
            ci_commit_sha=row["ci_commit_sha"],
            ci_workflow=row["ci_workflow"],
            ci_repo_hash=row["ci_repo_hash"],
            http_status=int(row["http_status"]),
            pii_patterns_redacted=int(row["pii_patterns_redacted"]),
        )

    def fetch_all_leaves(
        self,
        since_utc: str | None = None,
        until_utc: str | None = None,
    ) -> list[tuple[AttestationLeaf, str, str]]:
        """Return ``[(leaf, stored_leaf_hash, stored_merkle_root), ...]`` in sequence order."""
        clauses: list[str] = []
        params: list[Any] = []
        if since_utc:
            clauses.append("timestamp_utc >= ?")
            params.append(since_utc)
        if until_utc:
            clauses.append("timestamp_utc <= ?")
            params.append(until_utc)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._conn.execute(
            f"SELECT * FROM attestation_leaves {where} ORDER BY seq_id ASC",
            params,
        ).fetchall()
        return [(self._row_to_leaf(r), str(r["leaf_hash"]), str(r["merkle_root"])) for r in rows]

    def save_checkpoint(self, token_dict: dict[str, Any], leaf_count: int) -> int:
        cur = self._conn.cursor()
        cur.execute(
            """
            INSERT INTO rfc3161_checkpoints (
                created_at_utc, leaf_count, merkle_root, tsa_mode,
                tsa_policy_oid, serial_number, gen_time_utc, token_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                datetime.now(timezone.utc).isoformat(),
                leaf_count,
                str(token_dict["merkle_root"]),
                str(token_dict["tsa_mode"]),
                str(token_dict["policy_oid"]),
                int(token_dict["serial_number"]),
                str(token_dict["gen_time_utc"]),
                json.dumps(token_dict, sort_keys=True),
            ),
        )
        self._conn.commit()
        return int(cur.lastrowid)

    def latest_checkpoint(self) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT token_json FROM rfc3161_checkpoints ORDER BY checkpoint_id DESC LIMIT 1"
        ).fetchone()
        if not row:
            return None
        return json.loads(str(row["token_json"]))

    def verify_integrity(self) -> tuple[bool, list[str]]:
        """Recompute every leaf hash and progressive Merkle root to detect any DB tampering."""
        errors: list[str] = []
        rows = self.fetch_all_leaves()
        recomputed_hashes: list[str] = []

        for expected_seq, (leaf, stored_leaf_hash, stored_root) in enumerate(rows, start=1):
            if leaf.seq_id != expected_seq:
                errors.append(f"Sequence gap or reordering at index {expected_seq}: found seq_id={leaf.seq_id}")
            calc_leaf = compute_leaf_hash(leaf)
            if calc_leaf != stored_leaf_hash:
                errors.append(
                    f"Leaf hash mismatch at seq_id={leaf.seq_id}: expected {calc_leaf}, stored {stored_leaf_hash}"
                )
            recomputed_hashes.append(calc_leaf)
            calc_root = compute_merkle_root(recomputed_hashes)
            if calc_root != stored_root:
                errors.append(
                    f"Merkle root mismatch at seq_id={leaf.seq_id}: expected {calc_root}, stored {stored_root}"
                )

        return (len(errors) == 0), errors
