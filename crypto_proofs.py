"""Cryptographic Proof Engine for ProofStack 48.

Implements:
- RFC-8785 JSON Canonicalization Scheme (JCS)
- Domain-separated binary SHA-256 Merkle tree (0x00 leaf, 0x01 internal node)
- Per-step Merkle inclusion proof generation and verification
- Ed25519 asymmetric signing and verification (via ``cryptography``) with a
  deterministic HMAC-SHA256 fallback only when ``cryptography`` is unavailable
- CLI verifier: ``python3 crypto_proofs.py --verify <bundle.json>``
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    _HAS_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover - fallback only when cryptography absent
    InvalidSignature = Exception  # type: ignore[misc,assignment]
    serialization = None  # type: ignore[assignment]
    ed25519 = None  # type: ignore[assignment]
    _HAS_CRYPTOGRAPHY = False


LEAF_DOMAIN_PREFIX = b"\x00"
NODE_DOMAIN_PREFIX = b"\x01"
DEFAULT_KEY_SEED_ENV = "PROOFSTACK_SIGNING_SEED"


def _escape_jcs_string(value: str) -> str:
    """Serialize a Python string according to RFC-8785 / ECMA-262 rules."""
    out: list[str] = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x09:
            out.append("\\t")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0D:
            out.append("\\r")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _format_jcs_number(value: int | float) -> str:
    """Format JSON numbers according to RFC-8785 (ES6 Number serialization)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if math.isnan(value) or math.isinf(value):
        raise ValueError("RFC-8785 JCS forbids NaN and Infinity float values")
    if value == 0.0:
        return "0"
    if value.is_integer() and abs(value) < 1e21:
        return str(int(value))
    text = repr(value)
    if "e" in text or "E" in text:
        mantissa, exp = text.lower().split("e")
        sign = ""
        if exp.startswith("+"):
            exp_num = int(exp[1:])
        else:
            exp_num = int(exp)
        if exp_num >= 0:
            sign = "+"
        return f"{mantissa}e{sign}{exp_num}"
    return text


def canonical_json_str(value: Any) -> str:
    """Return RFC-8785 JCS canonical JSON string."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _format_jcs_number(value)
    if isinstance(value, str):
        return _escape_jcs_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json_str(item) for item in value) + "]"
    if isinstance(value, dict):
        items: list[tuple[str, Any]] = []
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"JCS object keys must be strings, got {type(k).__name__}")
            items.append((k, v))
        # RFC-8785 Section 3.2.3: sort property names by UTF-16 code units
        items.sort(key=lambda kv: kv[0].encode("utf-16-be"))
        parts = [f"{_escape_jcs_string(k)}:{canonical_json_str(v)}" for k, v in items]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"Unsupported type for RFC-8785 JCS serialization: {type(value).__name__}")


def canonicalize_jcs(value: Any) -> bytes:
    """Encode value as UTF-8 RFC-8785 canonical JSON bytes."""
    return canonical_json_str(value).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_merkle_leaf(leaf: Any) -> bytes:
    """Compute domain-separated leaf digest SHA256(0x00 || JCS(leaf))."""
    return hashlib.sha256(LEAF_DOMAIN_PREFIX + canonicalize_jcs(leaf)).digest()


def hash_merkle_node(left: bytes, right: bytes) -> bytes:
    """Compute domain-separated internal node digest SHA256(0x01 || left || right)."""
    return hashlib.sha256(NODE_DOMAIN_PREFIX + left + right).digest()


@dataclass(frozen=True)
class MerkleInclusionProof:
    """Per-leaf Merkle inclusion proof path from leaf to Merkle root."""

    leaf_index: int
    leaf_hash: str
    siblings: list[dict[str, str]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "leaf_index": self.leaf_index,
            "leaf_hash": self.leaf_hash,
            "siblings": [dict(s) for s in self.siblings],
        }


class MerkleTree:
    """Deterministic binary SHA-256 Merkle tree with domain separation."""

    def __init__(self, leaves: list[Any]) -> None:
        if not leaves:
            raise ValueError("MerkleTree requires at least one leaf")
        self.raw_leaves = list(leaves)
        self.leaf_hashes: list[bytes] = [hash_merkle_leaf(item) for item in leaves]
        self.levels: list[list[bytes]] = []
        self._proof_paths: list[list[dict[str, str]]] = [[] for _ in leaves]
        self._build()

    def _build(self) -> None:
        current: list[tuple[bytes, list[int]]] = [
            (h, [idx]) for idx, h in enumerate(self.leaf_hashes)
        ]
        self.levels = [[h for h, _ in current]]

        while len(current) > 1:
            next_level: list[tuple[bytes, list[int]]] = []
            for i in range(0, len(current), 2):
                if i + 1 < len(current):
                    left_hash, left_indices = current[i]
                    right_hash, right_indices = current[i + 1]
                    parent_hash = hash_merkle_node(left_hash, right_hash)
                    right_hex = right_hash.hex()
                    left_hex = left_hash.hex()
                    for idx in left_indices:
                        self._proof_paths[idx].append({"position": "right", "hash": right_hex})
                    for idx in right_indices:
                        self._proof_paths[idx].append({"position": "left", "hash": left_hex})
                    next_level.append((parent_hash, left_indices + right_indices))
                else:
                    # Odd trailing node promoted directly without duplicating siblings
                    next_level.append(current[i])
            current = next_level
            self.levels.append([h for h, _ in current])

    @property
    def root_bytes(self) -> bytes:
        return self.levels[-1][0]

    @property
    def root_hex(self) -> str:
        return self.root_bytes.hex()

    def get_proof(self, leaf_index: int) -> MerkleInclusionProof:
        if leaf_index < 0 or leaf_index >= len(self.leaf_hashes):
            raise IndexError(f"Leaf index {leaf_index} out of range")
        return MerkleInclusionProof(
            leaf_index=leaf_index,
            leaf_hash=self.leaf_hashes[leaf_index].hex(),
            siblings=list(self._proof_paths[leaf_index]),
        )

    def all_proofs(self) -> list[MerkleInclusionProof]:
        return [self.get_proof(i) for i in range(len(self.leaf_hashes))]


def verify_merkle_inclusion(
    leaf_hash_hex: str,
    siblings: list[dict[str, str]],
    expected_root_hex: str,
) -> bool:
    """Verify a single leaf's Merkle inclusion path against an expected root."""
    try:
        current = bytes.fromhex(leaf_hash_hex)
        expected = bytes.fromhex(expected_root_hex)
    except ValueError:
        return False
    if len(current) != 32 or len(expected) != 32:
        return False

    for step in siblings:
        pos = step.get("position")
        sib_hex = step.get("hash", "")
        try:
            sib = bytes.fromhex(sib_hex)
        except ValueError:
            return False
        if len(sib) != 32:
            return False
        if pos == "right":
            current = hash_merkle_node(current, sib)
        elif pos == "left":
            current = hash_merkle_node(sib, current)
        else:
            return False
    return hmac.compare_digest(current, expected)


class ProofSigner:
    """Asymmetric Ed25519 proof envelope signer (with fallback only if cryptography missing)."""

    def __init__(self, seed_bytes: bytes | None = None) -> None:
        if seed_bytes is None:
            env_seed = os.environ.get(DEFAULT_KEY_SEED_ENV, "").strip()
            if env_seed:
                seed_bytes = hashlib.sha256(env_seed.encode("utf-8")).digest()
            else:
                seed_bytes = os.urandom(32)
        if len(seed_bytes) != 32:
            seed_bytes = hashlib.sha256(seed_bytes).digest()
        self._seed = seed_bytes

        if _HAS_CRYPTOGRAPHY:
            self._priv = ed25519.Ed25519PrivateKey.from_private_bytes(self._seed)
            self._pub = self._priv.public_key()
            self.algorithm = "Ed25519"
            self.public_key_hex = self._pub.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ).hex()
        else:  # pragma: no cover
            self._priv = None
            self._pub = None
            self.algorithm = "HMAC-SHA256-fallback"
            self.public_key_hex = hashlib.sha256(b"pub:" + self._seed).hexdigest()

        self.key_id = f"ps48-{self.public_key_hex[:12]}"

    def sign_bytes(self, message: bytes) -> str:
        if _HAS_CRYPTOGRAPHY and self._priv is not None:
            return self._priv.sign(message).hex()
        return hmac.new(self._seed, message, hashlib.sha256).hexdigest()  # pragma: no cover

    def descriptor(self) -> dict[str, str]:
        return {
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "public_key_hex": self.public_key_hex,
        }


def verify_signature(
    message: bytes,
    signature_hex: str,
    public_key_hex: str,
    algorithm: str = "Ed25519",
) -> bool:
    """Verify Ed25519 signature over message bytes."""
    if algorithm == "Ed25519":
        if not _HAS_CRYPTOGRAPHY:
            return False
        try:
            pub_bytes = bytes.fromhex(public_key_hex)
            sig_bytes = bytes.fromhex(signature_hex)
            if len(pub_bytes) != 32 or len(sig_bytes) != 64:
                return False
            pub = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
            pub.verify(sig_bytes, message)
            return True
        except (ValueError, InvalidSignature):
            return False
    return False


def build_signed_envelope(bundle: dict[str, Any]) -> dict[str, Any]:
    """Extract canonical signed header fields bound to the Merkle root."""
    return {
        "bundle_version": bundle.get("bundle_version", "2.0"),
        "task_id": bundle.get("task_id", ""),
        "workflow_id": bundle.get("workflow_id", ""),
        "capsule_digest": bundle.get("capsule_digest", ""),
        "execution_status": bundle.get("execution_status", ""),
        "leaf_count": len(bundle.get("leaves", [])),
        "merkle_root": bundle.get("merkle_root", ""),
        "assertions_passed": list(bundle.get("assertions_passed", [])),
        "saga_status": (bundle.get("saga_rollback") or {}).get("status", "NOT_TRIGGERED"),
        "created_utc": bundle.get("created_utc", 0.0),
    }


def seal_proof_bundle(
    *,
    task_id: str,
    workflow_id: str,
    capsule_digest: str,
    execution_status: str,
    leaves: list[dict[str, Any]],
    assertions_passed: list[str],
    saga_rollback: dict[str, Any] | None = None,
    signer: ProofSigner | None = None,
    created_utc: float | None = None,
    extra_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a Merkle tree, per-step inclusion proofs, and Ed25519 signature envelope."""
    if not leaves:
        raise ValueError("Cannot seal a proof bundle with zero leaves")
    active_signer = signer or ProofSigner()
    tree = MerkleTree(leaves)
    proofs = [p.to_dict() for p in tree.all_proofs()]

    bundle: dict[str, Any] = {
        "bundle_version": "2.0",
        "task_id": task_id,
        "workflow_id": workflow_id,
        "capsule_digest": capsule_digest,
        "execution_status": execution_status,
        "created_utc": round(created_utc if created_utc is not None else __import__("time").time(), 6),
        "leaves": leaves,
        "merkle_root": tree.root_hex,
        "merkle_proofs": proofs,
        "assertions_passed": list(assertions_passed),
        "saga_rollback": saga_rollback or {"status": "NOT_TRIGGERED", "compensated_steps": []},
        "signer": active_signer.descriptor(),
    }
    if extra_metadata:
        bundle.update(extra_metadata)

    envelope_bytes = canonicalize_jcs(build_signed_envelope(bundle))
    bundle["envelope_sha256"] = sha256_hex(envelope_bytes)
    bundle["signature"] = active_signer.sign_bytes(envelope_bytes)
    return bundle


def verify_proof_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    """Independently verify every leaf, Merkle inclusion proof, root, and Ed25519 signature."""
    required_keys = (
        "bundle_version",
        "task_id",
        "capsule_digest",
        "execution_status",
        "leaves",
        "merkle_root",
        "merkle_proofs",
        "signature",
        "signer",
    )
    missing = [k for k in required_keys if k not in bundle]
    if missing:
        return {
            "valid": False,
            "task_id": bundle.get("task_id", "unknown"),
            "corrupted_steps": [],
            "failure_reasons": [f"missing_required_fields:{','.join(missing)}"],
            "merkle_root_valid": False,
            "signature_valid": False,
            "leaves_verified": 0,
        }

    leaves = bundle["leaves"]
    proofs = bundle["merkle_proofs"]
    expected_root = bundle["merkle_root"]

    corrupted_steps: list[dict[str, Any]] = []
    failure_reasons: list[str] = []

    if not isinstance(leaves, list) or not leaves:
        return {
            "valid": False,
            "task_id": bundle["task_id"],
            "corrupted_steps": [],
            "failure_reasons": ["invalid_or_empty_leaves"],
            "merkle_root_valid": False,
            "signature_valid": False,
            "leaves_verified": 0,
        }

    if not isinstance(proofs, list) or len(proofs) != len(leaves):
        failure_reasons.append(f"proof_count_mismatch:{len(proofs) if isinstance(proofs, list) else 'invalid'}!={len(leaves)}")

    recomputed_hashes: list[str] = []
    for idx, leaf in enumerate(leaves):
        step_id = leaf.get("step_id", f"step_{idx}") if isinstance(leaf, dict) else f"step_{idx}"
        leaf_hash = hash_merkle_leaf(leaf).hex()
        recomputed_hashes.append(leaf_hash)

        if isinstance(leaf, dict) and "step_index" in leaf and leaf["step_index"] != idx:
            corrupted_steps.append(
                {
                    "step_index": idx,
                    "step_id": step_id,
                    "reason": f"leaf_order_mismatch:declared_step_index={leaf['step_index']}",
                }
            )
            failure_reasons.append(f"leaf_order_mismatch:step[{idx}]={step_id}")

        if isinstance(proofs, list) and idx < len(proofs):
            proof_obj = proofs[idx]
            stored_hash = proof_obj.get("leaf_hash", "")
            if not hmac.compare_digest(leaf_hash, stored_hash):
                corrupted_steps.append(
                    {
                        "step_index": idx,
                        "step_id": step_id,
                        "reason": "leaf_digest_mismatch",
                        "expected_leaf_hash": stored_hash,
                        "actual_leaf_hash": leaf_hash,
                    }
                )
                failure_reasons.append(f"leaf_digest_mismatch:step[{idx}]={step_id}")
            elif not verify_merkle_inclusion(leaf_hash, proof_obj.get("siblings", []), expected_root):
                corrupted_steps.append(
                    {
                        "step_index": idx,
                        "step_id": step_id,
                        "reason": "merkle_inclusion_mismatch",
                    }
                )
                failure_reasons.append(f"merkle_inclusion_mismatch:step[{idx}]={step_id}")

    recomputed_tree = MerkleTree(leaves)
    merkle_root_valid = hmac.compare_digest(recomputed_tree.root_hex, str(expected_root))
    if not merkle_root_valid:
        failure_reasons.append("merkle_root_mismatch")

    signer_info = bundle.get("signer") or {}
    algorithm = str(signer_info.get("algorithm", "Ed25519"))
    pub_hex = str(signer_info.get("public_key_hex", ""))
    signature_hex = str(bundle.get("signature", ""))
    envelope = build_signed_envelope(bundle)
    envelope_bytes = canonicalize_jcs(envelope)

    signature_valid = verify_signature(envelope_bytes, signature_hex, pub_hex, algorithm=algorithm)
    if not signature_valid:
        failure_reasons.append("ed25519_signature_invalid")

    if "envelope_sha256" in bundle:
        if not hmac.compare_digest(sha256_hex(envelope_bytes), str(bundle["envelope_sha256"])):
            failure_reasons.append("envelope_sha256_mismatch")

    # Deduplicate step indices cleanly
    seen_indices: set[int] = set()
    unique_corrupted: list[dict[str, Any]] = []
    for item in corrupted_steps:
        if item["step_index"] not in seen_indices:
            seen_indices.add(item["step_index"])
            unique_corrupted.append(item)

    valid = (
        len(failure_reasons) == 0
        and len(unique_corrupted) == 0
        and merkle_root_valid
        and signature_valid
    )
    return {
        "valid": valid,
        "task_id": bundle["task_id"],
        "workflow_id": bundle.get("workflow_id", ""),
        "execution_status": bundle["execution_status"],
        "algorithm": algorithm,
        "merkle_root": expected_root,
        "recomputed_merkle_root": recomputed_tree.root_hex,
        "merkle_root_valid": merkle_root_valid,
        "signature_valid": signature_valid,
        "leaves_verified": len(leaves) - len(unique_corrupted),
        "total_leaves": len(leaves),
        "corrupted_steps": unique_corrupted,
        "failure_reasons": list(dict.fromkeys(failure_reasons)),
    }


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ProofStack 48 Cryptographic Proof Verifier")
    parser.add_argument("--verify", metavar="BUNDLE_JSON", help="Path to ProofStack .proof.json bundle")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if not args.verify:
        parser.print_help()
        return 2

    bundle_path = Path(args.verify)
    if not bundle_path.is_file():
        err = {"valid": False, "error": f"Bundle file not found: {bundle_path}"}
        print(json.dumps(err) if args.json else f"ERROR: {err['error']}")
        return 1

    try:
        bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    except Exception as exc:
        err = {"valid": False, "error": f"Invalid JSON bundle: {exc}"}
        print(json.dumps(err) if args.json else f"ERROR: {err['error']}")
        return 1

    report = verify_proof_bundle(bundle)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        if report["valid"]:
            print(
                f"VERIFIED: task={report['task_id']} status={report['execution_status']} "
                f"algo={report['algorithm']} leaves={report['leaves_verified']}/{report['total_leaves']} "
                f"merkle_root={report['merkle_root']}"
            )
        else:
            corrupt = report["corrupted_steps"]
            if corrupt:
                first = corrupt[0]
                print(
                    f"TAMPER_DETECTED: corrupted step {first['step_index']} "
                    f"(step_id={first['step_id']}, reason={first['reason']}) "
                    f"reasons={','.join(report['failure_reasons'])}"
                )
            else:
                print(f"TAMPER_DETECTED: reasons={','.join(report['failure_reasons'])}")
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    sys.exit(_main())
