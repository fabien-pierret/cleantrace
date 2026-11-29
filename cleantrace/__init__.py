"""CleanTrace — Zero-PII LLM Anti-Distillation Attestation & Continuity Shield."""

__version__ = "0.1.0"

from cleantrace.zero_pii import (
    ExtractedRequestMeta,
    PIIAuditResult,
    audit_zero_pii,
    extract_request_metadata,
    shannon_entropy,
    skeletonize_text,
)
from cleantrace.merkle import (
    AttestationLeaf,
    MerkleLedger,
    compute_leaf_hash,
    compute_merkle_root,
    generate_inclusion_proof,
    verify_inclusion_proof,
)
from cleantrace.rfc3161 import (
    LocalRFC3161Authority,
    TimestampToken,
    build_timestamp_request,
    parse_timestamp_request,
    parse_tst_info,
    verify_local_timestamp_token,
)

__all__ = [
    "__version__",
    "ExtractedRequestMeta",
    "PIIAuditResult",
    "audit_zero_pii",
    "extract_request_metadata",
    "shannon_entropy",
    "skeletonize_text",
    "AttestationLeaf",
    "MerkleLedger",
    "compute_leaf_hash",
    "compute_merkle_root",
    "generate_inclusion_proof",
    "verify_inclusion_proof",
    "LocalRFC3161Authority",
    "TimestampToken",
    "build_timestamp_request",
    "parse_timestamp_request",
    "parse_tst_info",
    "verify_local_timestamp_token",
]
