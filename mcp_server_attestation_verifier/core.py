"""Core canonicalizer, HMAC-SHA256 lockfile signer, and rug-pull drift detector for MCP manifests."""
import hashlib
import hmac
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


class AttestationError(ValueError):
    """Raised when an MCP manifest or attestation lockfile is invalid."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _normalize_entry(section: str, item: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
    if not isinstance(item, dict):
        raise AttestationError(f"Entry in '{section}' must be a dict")
    if section == "resources":
        key = str(item.get("uri", "")).strip()
        if not key:
            raise AttestationError("Resource entry missing 'uri'")
        normalized = {
            "uri": key,
            "name": str(item.get("name", "")),
            "description": str(item.get("description", "")),
            "mimeType": str(item.get("mimeType", "")),
        }
        return key, normalized
    if section == "prompts":
        key = str(item.get("name", "")).strip()
        if not key:
            raise AttestationError("Prompt entry missing 'name'")
        args = sorted(
            [dict(a) for a in item.get("arguments", [])],
            key=lambda a: str(a.get("name", "")),
        )
        normalized = {
            "name": key,
            "description": str(item.get("description", "")),
            "arguments": args,
        }
        return key, normalized
    if section == "tools":
        key = str(item.get("name", "")).strip()
        if not key:
            raise AttestationError("Tool entry missing 'name'")
        normalized = {
            "name": key,
            "description": str(item.get("description", "")),
            "inputSchema": item.get("inputSchema", {}),
            "annotations": item.get("annotations", {}),
        }
        return key, normalized
    raise AttestationError(f"Unsupported manifest section '{section}'")


def canonicalize_manifest(manifest: Dict[str, Any]) -> Dict[str, Dict[str, Dict[str, Any]]]:
    """Normalize tools, resources, and prompts into deterministically keyed maps."""
    if not isinstance(manifest, dict):
        raise AttestationError("Manifest must be a dictionary")
    result: Dict[str, Dict[str, Dict[str, Any]]] = {}
    for section in ("tools", "resources", "prompts"):
        raw_items = manifest.get(section, [])
        if not isinstance(raw_items, list):
            raise AttestationError(f"Manifest section '{section}' must be a list")
        section_map: Dict[str, Dict[str, Any]] = {}
        for item in raw_items:
            key, normalized = _normalize_entry(section, item)
            if key in section_map:
                raise AttestationError(f"Duplicate {section} entry key '{key}'")
            section_map[key] = normalized
        result[section] = dict(sorted(section_map.items(), key=lambda kv: kv[0]))
    return result


def _compute_component_hashes(
    canon: Dict[str, Dict[str, Dict[str, Any]]]
) -> Dict[str, Dict[str, str]]:
    hashes: Dict[str, Dict[str, str]] = {}
    for section, entries in canon.items():
        hashes[section] = {
            key: _sha256_hex(_canonical_json(spec))
            for key, spec in entries.items()
        }
    return hashes


def _compute_hmac(payload_str: str, secret_key: str) -> str:
    if not secret_key:
        raise AttestationError("secret_key must be non-empty")
    return hmac.new(
        secret_key.encode("utf-8"),
        payload_str.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


@dataclass(frozen=True)
class ComponentDrift:
    """Represents a detected addition, removal, or mutation of an MCP component."""

    section: str
    component_id: str
    drift_type: str
    expected_sha256: Optional[str]
    actual_sha256: Optional[str]
    changed_fields: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class AttestationLockfile:
    """Signed canonical lockfile pinning an MCP server manifest."""

    schema_version: str
    server_id: str
    created_at: str
    manifest_sha256: str
    component_hashes: Dict[str, Dict[str, str]]
    canonical_components: Dict[str, Dict[str, Dict[str, Any]]]
    hmac_sha256: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AttestationLockfile":
        required = {
            "schema_version",
            "server_id",
            "created_at",
            "manifest_sha256",
            "component_hashes",
            "canonical_components",
            "hmac_sha256",
        }
        missing = required - set(data.keys())
        if missing:
            raise AttestationError(f"Lockfile missing required keys: {sorted(missing)}")
        return cls(
            schema_version=str(data["schema_version"]),
            server_id=str(data["server_id"]),
            created_at=str(data["created_at"]),
            manifest_sha256=str(data["manifest_sha256"]),
            component_hashes=dict(data["component_hashes"]),
            canonical_components=dict(data["canonical_components"]),
            hmac_sha256=str(data["hmac_sha256"]),
        )


@dataclass
class VerificationReport:
    """Result of verifying a live MCP server manifest against a signed lockfile."""

    server_id: str
    verified: bool
    signature_valid: bool
    manifest_sha256: str
    expected_manifest_sha256: str
    drifts: List[ComponentDrift]
    errors: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "server_id": self.server_id,
            "verified": self.verified,
            "signature_valid": self.signature_valid,
            "manifest_sha256": self.manifest_sha256,
            "expected_manifest_sha256": self.expected_manifest_sha256,
            "drifts": [asdict(d) for d in self.drifts],
            "errors": list(self.errors),
        }


def _signable_envelope(
    schema_version: str,
    server_id: str,
    created_at: str,
    manifest_sha256: str,
    component_hashes: Dict[str, Dict[str, str]],
) -> str:
    return _canonical_json(
        {
            "schema_version": schema_version,
            "server_id": server_id,
            "created_at": created_at,
            "manifest_sha256": manifest_sha256,
            "component_hashes": component_hashes,
        }
    )


def create_lockfile(
    server_id: str,
    manifest: Dict[str, Any],
    secret_key: str,
    created_at: Optional[str] = None,
) -> AttestationLockfile:
    """Create a canonical SHA-256 + HMAC-SHA256 signed lockfile for an MCP manifest."""
    if not server_id.strip():
        raise AttestationError("server_id must be non-empty")
    canon = canonicalize_manifest(manifest)
    comp_hashes = _compute_component_hashes(canon)
    manifest_sha256 = _sha256_hex(_canonical_json(comp_hashes))
    ts = created_at or _utc_now_iso()
    schema_version = "1.0"
    envelope = _signable_envelope(schema_version, server_id, ts, manifest_sha256, comp_hashes)
    sig = _compute_hmac(envelope, secret_key)
    return AttestationLockfile(
        schema_version=schema_version,
        server_id=server_id,
        created_at=ts,
        manifest_sha256=manifest_sha256,
        component_hashes=comp_hashes,
        canonical_components=canon,
        hmac_sha256=sig,
    )


def _diff_fields(expected: Dict[str, Any], actual: Dict[str, Any]) -> List[str]:
    keys = sorted(set(expected.keys()) | set(actual.keys()))
    return [k for k in keys if expected.get(k) != actual.get(k)]


def verify_manifest(
    lockfile: AttestationLockfile,
    live_manifest: Dict[str, Any],
    secret_key: str,
) -> VerificationReport:
    """Verify lockfile HMAC integrity and detect runtime MCP schema/description drift."""
    errors: List[str] = []
    expected_envelope = _signable_envelope(
        lockfile.schema_version,
        lockfile.server_id,
        lockfile.created_at,
        lockfile.manifest_sha256,
        lockfile.component_hashes,
    )
    expected_sig = _compute_hmac(expected_envelope, secret_key)
    sig_valid = hmac.compare_digest(expected_sig, lockfile.hmac_sha256)
    if not sig_valid:
        errors.append("Lockfile HMAC-SHA256 signature verification failed")

    recomputed_lock_root = _sha256_hex(_canonical_json(lockfile.component_hashes))
    if recomputed_lock_root != lockfile.manifest_sha256:
        errors.append("Lockfile component_hashes do not match lockfile manifest_sha256")
        sig_valid = False

    canon_live = canonicalize_manifest(live_manifest)
    live_hashes = _compute_component_hashes(canon_live)
    live_root = _sha256_hex(_canonical_json(live_hashes))

    drifts: List[ComponentDrift] = []
    for section in ("tools", "resources", "prompts"):
        exp_map = lockfile.component_hashes.get(section, {})
        act_map = live_hashes.get(section, {})
        exp_specs = lockfile.canonical_components.get(section, {})
        act_specs = canon_live.get(section, {})

        all_ids = sorted(set(exp_map.keys()) | set(act_map.keys()))
        for cid in all_ids:
            if cid not in exp_map:
                drifts.append(ComponentDrift(section, cid, "added", None, act_map[cid], list(act_specs[cid].keys())))
            elif cid not in act_map:
                drifts.append(ComponentDrift(section, cid, "removed", exp_map[cid], None, list(exp_specs.get(cid, {}).keys())))
            elif exp_map[cid] != act_map[cid]:
                changed = _diff_fields(exp_specs.get(cid, {}), act_specs.get(cid, {}))
                drifts.append(ComponentDrift(section, cid, "mutated", exp_map[cid], act_map[cid], changed))

    verified = sig_valid and not errors and not drifts and (live_root == lockfile.manifest_sha256)
    return VerificationReport(
        server_id=lockfile.server_id,
        verified=verified,
        signature_valid=sig_valid,
        manifest_sha256=live_root,
        expected_manifest_sha256=lockfile.manifest_sha256,
        drifts=drifts,
        errors=errors,
    )
