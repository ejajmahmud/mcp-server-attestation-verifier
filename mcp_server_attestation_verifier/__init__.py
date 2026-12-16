"""MCP Server Attestation Verifier: canonical SHA-256 & HMAC-SHA256 schema lockfile engine."""
from .core import (
    AttestationError,
    AttestationLockfile,
    ComponentDrift,
    VerificationReport,
    canonicalize_manifest,
    create_lockfile,
    verify_manifest,
)

__version__ = "0.1.0"
__all__ = [
    "AttestationError",
    "AttestationLockfile",
    "ComponentDrift",
    "VerificationReport",
    "canonicalize_manifest",
    "create_lockfile",
    "verify_manifest",
]
