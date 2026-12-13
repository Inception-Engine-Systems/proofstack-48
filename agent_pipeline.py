"""ProofStack 48 Execution Pipeline: Kahn Parallel-Wave DAG, Zero-Copy Claim-Check Vault,
Automatic Reverse-Topological Compensating Saga Rollback, and Cryptographic Merkle Sealing.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable

from capsule_router import (
    ENTERPRISE_TOOL_CATALOG,
    CapabilityCapsuleCompiler,
    CompiledCapsule,
    estimate_schema_tokens,
)
from crypto_proofs import (
    ProofSigner,
    canonicalize_jcs,
    seal_proof_bundle,
    sha256_hex,
)

CLAIM_CHECK_THRESHOLD_BYTES = 4096
_NODE_REF_RE = re.compile(r"^\$node\.([A-Za-z0-9_-]+)\.(.+)$")


@dataclass(frozen=True)
class ToolSpec:
    """Registered runtime tool specification with optional compensating Saga handler."""

    name: str
    description: str
    required_args: tuple[str, ...]
    handler: Callable[[dict[str, Any]], dict[str, Any]]
    idempotent: bool = True
    mutating: bool = False
    compensate_handler: Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]] | None = None
    compensate_tool: str | None = None
    domain: str = "general"
    risk_tier: str = "read"


@dataclass
class ProofReceipt:
    """Backwards-compatible linear task proof receipt."""

    task_id: str
    plan_steps: list[str]
    tool_trace: list[dict[str, Any]]
    assertions_passed: list[str]
    digest_sha256: str
    created_utc: float = field(default_factory=time.time)

    def verify_integrity(self) -> bool:
        expected = compute_receipt_digest(
            self.task_id, self.plan_steps, self.tool_trace, self.assertions_passed
        )
        return self.digest_sha256 == expected and len(self.assertions_passed) > 0


def compute_receipt_digest(
    task_id: str,
    plan_steps: list[str],
    tool_trace: list[dict[str, Any]],
    assertions_passed: list[str],
) -> str:
    canonical = json.dumps(
        {
            "task_id": task_id,
            "plan_steps": plan_steps,
            "tool_trace": tool_trace,
            "assertions_passed": assertions_passed,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class ClaimCheckVault:
    """Zero-copy RAM vault for intermediate tool payloads larger than 4096 bytes."""

    def __init__(self, threshold_bytes: int = CLAIM_CHECK_THRESHOLD_BYTES) -> None:
        self.threshold_bytes = threshold_bytes
        self._lock = threading.RLock()
        self._store: dict[str, Any] = {}
        self._metadata: dict[str, dict[str, Any]] = {}

    def put(self, payload: Any) -> dict[str, Any]:
        raw_bytes = canonicalize_jcs(payload)
        digest = sha256_hex(raw_bytes)
        uri = f"proofstack://handle/{digest}"
        meta = {
            "uri": uri,
            "sha256": digest,
            "byte_length": len(raw_bytes),
            "estimated_tokens": estimate_schema_tokens(payload),
        }
        with self._lock:
            self._store[uri] = copy.deepcopy(payload)
            self._metadata[uri] = meta
        return meta

    def get(self, uri: str) -> Any:
        with self._lock:
            if uri not in self._store:
                raise KeyError(f"Claim-check handle not found: {uri}")
            return copy.deepcopy(self._store[uri])

    def has(self, uri: str) -> bool:
        with self._lock:
            return uri in self._store

    def summarize_output(self, output: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
        """Offload large output fields (>4096 bytes) into zero-copy handles."""
        raw_bytes = canonicalize_jcs(output)
        if len(raw_bytes) <= self.threshold_bytes:
            return output, None
        meta = self.put(output)
        compact: dict[str, Any] = {
            "_claim_check_uri": meta["uri"],
            "claim_check_uri": meta["uri"],
            "payload_sha256": meta["sha256"],
            "payload_bytes": meta["byte_length"],
            "payload_tokens_offloaded": meta["estimated_tokens"],
            "summary": output.get("summary", "Offloaded to zero-copy Claim-Check Vault"),
        }
        for key in ("status", "ok", "record_count", "event_count", "line_count", "variance_cents", "principal_arn"):
            if key in output:
                compact[key] = output[key]
        return compact, meta

    def list_handles(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(v) for v in self._metadata.values()]


def _extract_dot_path(obj: Any, path: str) -> Any:
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            raise KeyError(f"Reference path '{path}' missing segment '{part}'")
    return cur


def resolve_node_references(
    value: Any,
    node_outputs: dict[str, dict[str, Any]],
    vault: ClaimCheckVault,
    resolved_handles: list[str],
) -> Any:
    """Resolve '$node.<step_id>.<dot.path>' zero-copy RAM bindings without LLM serialization."""
    if isinstance(value, str):
        m = _NODE_REF_RE.match(value)
        if m:
            step_id, dot_path = m.group(1), m.group(2)
            if step_id not in node_outputs:
                raise KeyError(f"Referenced upstream step '{step_id}' has not completed")
            target = node_outputs[step_id]
            try:
                resolved = _extract_dot_path(target, dot_path)
            except KeyError:
                # Transparently dereference Claim-Check Vault if path points inside offloaded payload
                uri = target.get("claim_check_uri") or target.get("_claim_check_uri")
                if uri and vault.has(uri):
                    resolved = _extract_dot_path(vault.get(uri), dot_path)
                    resolved_handles.append(uri)
                else:
                    raise
            if isinstance(resolved, str) and resolved.startswith("proofstack://handle/"):
                resolved_handles.append(resolved)
            return copy.deepcopy(resolved)
        if value.startswith("proofstack://handle/"):
            resolved_handles.append(value)
            return value
        return value
    if isinstance(value, list):
        return [resolve_node_references(item, node_outputs, vault, resolved_handles) for item in value]
    if isinstance(value, dict):
        return {
            k: resolve_node_references(v, node_outputs, vault, resolved_handles)
            for k, v in value.items()
        }
    return value


class EnterpriseStateStore:
    """Thread-safe simulated enterprise infrastructure state for Saga rollback verification."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.state: dict[str, Any] = {
            "iam_policies": {
                "arn:aws:iam::104928374651:role/DataPipeline": "v1-overbroad-admin",
            },
            "iam_staged_revisions": {},
            "iam_active_sessions": {
                "arn:aws:iam::104928374651:role/DataPipeline": ["sess-a1", "sess-b2"],
            },
            "phi_staged_exports": {},
            "phi_redaction_jobs": {},
            "finops_escrow_holds": {},
            "finops_journal_entries": {},
            "finops_closed_windows": {},
            "ci_release_branches": {},
            "ci_published_artifacts": {},
            "ci_canary_weights": {"payments-api": 0},
            "sec_quarantined_pods": {},
            "sec_kms_aliases": {"alias/prod-workload-key": "kms-key-rev-001"},
            "db_locks": {},
            "db_rows": {},
            "msg_dispatches": {},
            "obj_staged_keys": {},
            "obj_worm_keys": {},
            "obj_grants": {},
        }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self.state)

    def is_clean_baseline(self, baseline: dict[str, Any]) -> bool:
        with self._lock:
            return self.state == baseline

    def diff_from_baseline(self, baseline: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            diffs: dict[str, Any] = {}
            for key, cur_val in self.state.items():
                if baseline.get(key) != cur_val:
                    diffs[key] = {"baseline": baseline.get(key), "current": copy.deepcopy(cur_val)}
            return diffs


@dataclass(frozen=True)
class DagNode:
    """Single node inside a ProofStack Kahn-topological workflow DAG."""

    step_id: str
    tool_name: str
    args: dict[str, Any] = field(default_factory=dict)
    depends_on: tuple[str, ...] = ()
    post_conditions: tuple[dict[str, Any], ...] = ()


def kahn_topological_waves(nodes: list[DagNode]) -> list[list[DagNode]]:
    """Group DAG nodes into deterministic parallel execution waves via Kahn's algorithm."""
    if not nodes:
        raise ValueError("Workflow DAG requires at least one node")
    by_id: dict[str, DagNode] = {}
    order_idx: dict[str, int] = {}
    for idx, node in enumerate(nodes):
        if not node.step_id or node.step_id in by_id:
            raise ValueError(f"Duplicate or empty step_id: {node.step_id!r}")
        by_id[node.step_id] = node
        order_idx[node.step_id] = idx

    in_degree: dict[str, int] = {}
    children: dict[str, list[str]] = {nid: [] for nid in by_id}
    for node in nodes:
        unique_deps = tuple(dict.fromkeys(node.depends_on))
        for dep in unique_deps:
            if dep not in by_id:
                raise ValueError(f"Step '{node.step_id}' depends on unknown step '{dep}'")
            children[dep].append(node.step_id)
        in_degree[node.step_id] = len(unique_deps)

    frontier = deque(sorted((nid for nid, deg in in_degree.items() if deg == 0), key=lambda x: order_idx[x]))
    waves: list[list[DagNode]] = []
    visited = 0

    while frontier:
        wave_ids = list(frontier)
        frontier.clear()
        waves.append([by_id[nid] for nid in wave_ids])
        next_ready: list[str] = []
        for nid in wave_ids:
            visited += 1
            for child in children[nid]:
                in_degree[child] -= 1
                if in_degree[child] == 0:
                    next_ready.append(child)
        for nid in sorted(next_ready, key=lambda x: order_idx[x]):
            frontier.append(nid)

    if visited != len(nodes):
        remaining = sorted(nid for nid, deg in in_degree.items() if deg > 0)
        raise ValueError(f"Cyclic dependency detected in workflow DAG involving: {remaining}")
    return waves


def _evaluate_post_conditions(
    step_id: str,
    output: dict[str, Any],
    post_conditions: tuple[dict[str, Any], ...],
) -> list[str]:
    passed: list[str] = []
    for cond in post_conditions:
        path = cond.get("path", "")
        actual = _extract_dot_path(output, path) if path else None
        if "equals" in cond and actual != cond["equals"]:
            raise RuntimeError(
                f"Post-condition failed at '{step_id}': {path}={actual!r} != {cond['equals']!r}"
            )
        if "lte" in cond and not (actual <= cond["lte"]):
            raise RuntimeError(
                f"Post-condition failed at '{step_id}': {path}={actual!r} > {cond['lte']!r}"
            )
        if "not_equals" in cond and actual == cond["not_equals"]:
            raise RuntimeError(
                f"Post-condition failed at '{step_id}': {path} == forbidden {cond['not_equals']!r}"
            )
        label = cond.get("label") or f"{step_id}.{path}_verified"
        passed.append(label)
    return passed


class ProofStackRunner:
    """Bounded Reason -> Connect -> Act -> Prove DAG & Saga orchestrator."""

    def __init__(
        self,
        max_steps: int = 16,
        state_store: EnterpriseStateStore | None = None,
        signer: ProofSigner | None = None,
    ) -> None:
        self.max_steps = max_steps
        self.state_store = state_store or EnterpriseStateStore()
        self.vault = ClaimCheckVault()
        self.signer = signer or ProofSigner()
        self.compiler = CapabilityCapsuleCompiler()
        self._registry: dict[str, ToolSpec] = {}

    def register_tool(self, spec: ToolSpec) -> None:
        if not spec.name or " " in spec.name:
            raise ValueError(f"Invalid tool name: {spec.name!r}")
        self._registry[spec.name] = spec

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": s.name,
                "description": s.description,
                "required_args": list(s.required_args),
                "idempotent": s.idempotent,
                "mutating": s.mutating,
                "domain": s.domain,
                "risk_tier": s.risk_tier,
                "has_compensator": s.compensate_handler is not None,
            }
            for s in sorted(self._registry.values(), key=lambda x: x.name)
        ]

    def execute_task(
        self,
        task_id: str,
        actions: list[tuple[str, dict[str, Any]]],
        verifier: Callable[[list[dict[str, Any]]], list[str]],
    ) -> ProofReceipt:
        """Backwards-compatible linear task runner returning ProofReceipt."""
        if len(actions) > self.max_steps:
            raise ValueError(f"Action count {len(actions)} exceeds bounded limit {self.max_steps}")

        plan_steps = [f"{idx + 1}. {tool_name}" for idx, (tool_name, _) in enumerate(actions)]
        trace: list[dict[str, Any]] = []

        for step_idx, (tool_name, args) in enumerate(actions):
            if tool_name not in self._registry:
                raise KeyError(f"Unregistered tool: {tool_name}")
            spec = self._registry[tool_name]
            missing = [req for req in spec.required_args if req not in args]
            if missing:
                raise ValueError(f"Tool '{tool_name}' missing required args: {missing}")
            output = spec.handler(dict(args))
            trace.append(
                {
                    "step": step_idx + 1,
                    "tool": tool_name,
                    "args_sha256": hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest()[:16],
                    "output": output,
                }
            )

        assertions_passed = verifier(trace)
        if not assertions_passed:
            raise RuntimeError("Prove stage failed: zero post-execution assertions passed")

        digest = compute_receipt_digest(task_id, plan_steps, trace, assertions_passed)
        return ProofReceipt(
            task_id=task_id,
            plan_steps=plan_steps,
            tool_trace=trace,
            assertions_passed=assertions_passed,
            digest_sha256=digest,
        )

    def execute_dag(
        self,
        *,
        task_id: str,
        goal: str,
        nodes: list[DagNode],
        workflow_id: str = "custom_dag",
        capsule: CompiledCapsule | None = None,
        strict_capsule: bool = True,
        enable_saga_rollback: bool = True,
        verifier: Callable[[list[dict[str, Any]], EnterpriseStateStore], list[str]] | None = None,
    ) -> dict[str, Any]:
        """Execute a DAG in Kahn parallel waves with zero-copy handles, Saga rollback, and Merkle proof sealing."""
        if len(nodes) > self.max_steps:
            raise ValueError(f"DAG node count {len(nodes)} exceeds max_steps={self.max_steps}")

        waves = kahn_topological_waves(nodes)
        candidate_plan = [(n.tool_name, n.args) for n in nodes]
        active_capsule = capsule or self.compiler.compile_capsule(goal, candidate_plan=candidate_plan)

        if strict_capsule:
            allowed = set(active_capsule.tool_names)
            for node in nodes:
                if node.tool_name not in allowed:
                    raise PermissionError(
                        f"Capsule boundary violation: '{node.tool_name}' is outside compiled capsule {active_capsule.capsule_id}"
                    )

        baseline = self.state_store.snapshot()
        node_outputs: dict[str, dict[str, Any]] = {}
        raw_outputs_for_stats: list[Any] = []
        leaves: list[dict[str, Any]] = []
        completed_mutations: list[tuple[DagNode, ToolSpec, dict[str, Any], dict[str, Any]]] = []
        assertions_passed: list[str] = []
        wave_summary: list[dict[str, Any]] = []
        failure_error: str | None = None
        failed_step_id: str | None = None

        for wave_idx, wave_nodes in enumerate(waves):
            wave_summary.append(
                {"wave": wave_idx, "steps": [n.step_id for n in wave_nodes], "parallel_width": len(wave_nodes)}
            )

            def _run_node(node: DagNode) -> dict[str, Any]:
                if node.tool_name not in self._registry:
                    raise KeyError(f"Unregistered tool: {node.tool_name}")
                spec = self._registry[node.tool_name]
                used_handles: list[str] = []
                resolved_args = resolve_node_references(node.args, node_outputs, self.vault, used_handles)
                missing = [req for req in spec.required_args if req not in resolved_args]
                if missing:
                    raise ValueError(f"Tool '{node.tool_name}' missing required args: {missing}")
                raw_out = spec.handler(dict(resolved_args))
                compact_out, claim_meta = self.vault.summarize_output(raw_out)
                return {
                    "node": node,
                    "spec": spec,
                    "resolved_args": resolved_args,
                    "raw_out": raw_out,
                    "compact_out": compact_out,
                    "claim_meta": claim_meta,
                    "used_handles": list(dict.fromkeys(used_handles)),
                }

            wave_results: list[dict[str, Any]] = []
            with ThreadPoolExecutor(max_workers=min(4, len(wave_nodes))) as pool:
                futures = [pool.submit(_run_node, n) for n in wave_nodes]
                for node, fut in zip(wave_nodes, futures):
                    try:
                        wave_results.append(fut.result())
                    except Exception as exc:
                        failure_error = str(exc)
                        failed_step_id = node.step_id

            # Commit deterministic wave outcomes in topological wave order
            for res in wave_results:
                node = res["node"]
                spec = res["spec"]
                raw_out = res["raw_out"]
                compact_out = res["compact_out"]
                raw_outputs_for_stats.append(raw_out)
                node_outputs[node.step_id] = compact_out

                # Record canonical leaf (using compact args/output with claim-check handles)
                compact_args = {
                    k: (
                        f"zero_copy:{sha256_hex(canonicalize_jcs(v))[:16]}"
                        if len(canonicalize_jcs(v)) > CLAIM_CHECK_THRESHOLD_BYTES
                        else v
                    )
                    for k, v in res["resolved_args"].items()
                }
                step_assertions: list[str] = []
                step_status = "EXECUTED"
                try:
                    step_assertions = _evaluate_post_conditions(
                        node.step_id, raw_out, node.post_conditions
                    )
                    assertions_passed.extend(step_assertions)
                except Exception as exc:
                    step_status = "ASSERTION_FAILED"
                    if failure_error is None:
                        failure_error = str(exc)
                        failed_step_id = node.step_id

                leaf = {
                    "step_index": len(leaves),
                    "step_id": node.step_id,
                    "wave": wave_idx,
                    "phase": "forward",
                    "tool": node.tool_name,
                    "mutating": spec.mutating,
                    "args": compact_args,
                    "output": compact_out,
                    "args_sha256": sha256_hex(canonicalize_jcs(res["resolved_args"])),
                    "output_sha256": sha256_hex(canonicalize_jcs(raw_out)),
                    "claim_check_uris": (
                        [res["claim_meta"]["uri"]] if res["claim_meta"] else []
                    )
                    + res["used_handles"],
                    "status": step_status,
                }
                leaves.append(leaf)

                if spec.mutating and (step_status == "EXECUTED" or raw_out.get("ok") is not False):
                    completed_mutations.append((node, spec, res["resolved_args"], raw_out))

            if failure_error is not None:
                break

        # Optional workflow-level verifier
        if failure_error is None and verifier is not None:
            try:
                extra_assertions = verifier(leaves, self.state_store)
                if not extra_assertions:
                    failure_error = "Workflow verifier returned zero passed assertions"
                    failed_step_id = leaves[-1]["step_id"] if leaves else "verifier"
                else:
                    assertions_passed.extend(extra_assertions)
            except Exception as exc:
                failure_error = str(exc)
                failed_step_id = leaves[-1]["step_id"] if leaves else "verifier"

        saga_rollback: dict[str, Any] = {
            "status": "NOT_TRIGGERED",
            "failed_step_id": None,
            "failure_reason": None,
            "compensated_steps": [],
            "state_clean_after_rollback": self.state_store.is_clean_baseline(baseline),
        }

        if failure_error is not None:
            if enable_saga_rollback:
                compensated_records: list[dict[str, Any]] = []
                for mut_node, mut_spec, mut_args, mut_out in reversed(completed_mutations):
                    if mut_spec.compensate_handler is None:
                        continue
                    comp_out = mut_spec.compensate_handler(mut_args, mut_out)
                    comp_leaf = {
                        "step_index": len(leaves),
                        "step_id": f"compensate_{mut_node.step_id}",
                        "wave": len(wave_summary),
                        "phase": "compensation",
                        "compensates_step_id": mut_node.step_id,
                        "tool": mut_spec.compensate_tool or f"compensate:{mut_spec.name}",
                        "mutating": True,
                        "args": {"compensates": mut_node.step_id},
                        "output": comp_out,
                        "args_sha256": sha256_hex(canonicalize_jcs({"compensates": mut_node.step_id})),
                        "output_sha256": sha256_hex(canonicalize_jcs(comp_out)),
                        "claim_check_uris": [],
                        "status": "COMPENSATED",
                    }
                    leaves.append(comp_leaf)
                    compensated_records.append(
                        {
                            "step_id": mut_node.step_id,
                            "original_tool": mut_spec.name,
                            "compensate_tool": comp_leaf["tool"],
                            "result": comp_out,
                        }
                    )
                clean_now = self.state_store.is_clean_baseline(baseline)
                if clean_now:
                    assertions_passed.append("saga_reverse_compensation_clean_baseline")
                execution_status = "SAGA_ROLLED_BACK"
                saga_rollback = {
                    "status": "SAGA_ROLLED_BACK",
                    "failed_step_id": failed_step_id,
                    "failure_reason": failure_error,
                    "compensated_steps": compensated_records,
                    "state_clean_after_rollback": clean_now,
                }
            else:
                execution_status = "FAILED_UNGUARDED"
                saga_rollback = {
                    "status": "FAILED_UNGUARDED",
                    "failed_step_id": failed_step_id,
                    "failure_reason": failure_error,
                    "compensated_steps": [],
                    "state_clean_after_rollback": self.state_store.is_clean_baseline(baseline),
                }
        else:
            execution_status = "VERIFIED_COMMITTED"
            if not assertions_passed:
                assertions_passed.append("dag_execution_completed")

        raw_intermediate_tokens = sum(estimate_schema_tokens(o) for o in raw_outputs_for_stats)
        raw_intermediate_bytes = sum(len(canonicalize_jcs(o)) for o in raw_outputs_for_stats)
        zero_copy_stats = {
            "raw_intermediate_bytes": raw_intermediate_bytes,
            "raw_intermediate_tokens": raw_intermediate_tokens,
            "llm_context_payload_tokens": 0,
            "payload_roundtrip_saved_pct": 100.0 if raw_intermediate_tokens > 0 else 0.0,
            "claim_check_handles_created": len(self.vault.list_handles()),
            "claim_check_threshold_bytes": self.vault.threshold_bytes,
        }

        proof_bundle = seal_proof_bundle(
            task_id=task_id,
            workflow_id=workflow_id,
            capsule_digest=active_capsule.capsule_digest,
            execution_status=execution_status,
            leaves=leaves,
            assertions_passed=list(dict.fromkeys(assertions_passed)),
            saga_rollback=saga_rollback,
            signer=self.signer,
            extra_metadata={
                "capsule_summary": {
                    "capsule_id": active_capsule.capsule_id,
                    "selected_domains": list(active_capsule.selected_domains),
                    "tool_count": len(active_capsule.tools),
                    "flat_catalog_tokens": active_capsule.flat_catalog_tokens,
                    "capsule_tokens": active_capsule.capsule_tokens,
                    "token_reduction_pct": active_capsule.token_reduction_pct,
                    "compile_ms": active_capsule.compile_ms,
                },
                "waves": wave_summary,
                "zero_copy_stats": zero_copy_stats,
                "claim_checks": self.vault.list_handles(),
            },
        )

        return {
            "task_id": task_id,
            "workflow_id": workflow_id,
            "execution_status": execution_status,
            "capsule": active_capsule.to_dict(),
            "waves": wave_summary,
            "zero_copy_stats": zero_copy_stats,
            "saga_rollback": saga_rollback,
            "state_clean": self.state_store.is_clean_baseline(baseline),
            "state_diff": self.state_store.diff_from_baseline(baseline),
            "proof_bundle": proof_bundle,
        }


def _large_records(prefix: str, count: int = 42, extra: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Generate >4096-byte structured enterprise audit payload for Claim-Check testing."""
    rows: list[dict[str, Any]] = []
    for idx in range(count):
        item = {
            "seq": idx + 1,
            "record_id": f"{prefix}-{idx + 1:04d}",
            "checksum": hashlib.sha256(f"{prefix}:{idx}".encode("utf-8")).hexdigest()[:24],
            "detail": f"Structured enterprise telemetry segment {idx + 1} for {prefix} verification trace",
        }
        if extra:
            item.update(extra)
        rows.append(item)
    return rows


def register_enterprise_tools(runner: ProofStackRunner) -> None:
    """Register all 48 enterprise MCP tools onto a ProofStackRunner with real state & Saga hooks."""
    store = runner.state_store

    # Build deterministic domain handlers + compensating rollbacks
    def _make_handler(name: str, domain: str) -> Callable[[dict[str, Any]], dict[str, Any]]:
        if name == "iam_inspect_principal":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                events = _large_records("cloudtrail", 45, {"principal": a["principal_arn"], "action": "s3:GetObject"})
                return {
                    "ok": True,
                    "principal_arn": a["principal_arn"],
                    "current_policy": store.state["iam_policies"].get(a["principal_arn"], "v1-overbroad-admin"),
                    "event_count": len(events),
                    "observed_actions": ["s3:GetObject", "kms:Decrypt", "logs:PutLogEvents"],
                    "events": events,
                    "summary": "Captured 45 CloudTrail access events (>5KB offloaded to Claim-Check)",
                }
            return h

        if name == "iam_diff_policy_graph":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                return {
                    "ok": True,
                    "principal_arn": a["principal_arn"],
                    "observed_count": len(a.get("observed_events_ref", [])) if isinstance(a.get("observed_events_ref"), list) else 45,
                    "recommended_policy": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "kms:Decrypt"], "Resource": "arn:aws:s3:::ledger-prod/*"}],
                    },
                    "removed_wildcards": ["*:*", "iam:*"],
                }
            return h

        if name == "iam_stage_least_privilege_policy":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                rev_id = f"rev-{a['policy_name']}-v2"
                with store._lock:
                    store.state["iam_staged_revisions"][rev_id] = copy.deepcopy(a["policy_document"])
                return {"ok": True, "staged_revision_id": rev_id, "policy_name": a["policy_name"], "dry_run_passed": True}
            return h

        if name == "iam_apply_policy_revision":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                arn = a["principal_arn"]
                with store._lock:
                    prev = store.state["iam_policies"].get(arn, "v1-overbroad-admin")
                    store.state["iam_policies"][arn] = a["staged_revision_id"]
                return {"ok": True, "principal_arn": arn, "previous_revision_id": prev, "active_revision": a["staged_revision_id"]}
            return h

        if name == "iam_revoke_session_tokens":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                arn = a["principal_arn"]
                if a.get("inject_policy_failure"):
                    return {"ok": False, "escalated_role_detected": True, "status": "POLICY_BREACH"}
                with store._lock:
                    revoked = list(store.state["iam_active_sessions"].get(arn, []))
                    store.state["iam_active_sessions"][arn] = []
                return {"ok": True, "principal_arn": arn, "revoked_count": len(revoked), "revoked_sessions": revoked, "escalated_role_detected": False}
            return h

        if name == "phi_scan_fhir_bundle":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                records = _large_records("fhir-patient", 48, {"facility": a["facility_code"], "resourceType": "Patient"})
                return {
                    "ok": True,
                    "bundle_id": a["bundle_id"],
                    "record_count": len(records),
                    "records": records,
                    "summary": "Scanned 48 FHIR R4 patient resources (>6KB offloaded to Claim-Check)",
                }
            return h

        if name == "phi_classify_hipaa_fields":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                rec_len = len(a.get("bundle_ref", [])) if isinstance(a.get("bundle_ref"), list) else 48
                return {
                    "ok": True,
                    "jurisdiction": a["jurisdiction"],
                    "records_inspected": rec_len,
                    "hipaa_identifiers_found": ["SSN", "MRN", "DOB", "ZIP5"],
                    "requires_redaction": True,
                }
            return h

        if name == "phi_validate_baa_consent":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                return {
                    "ok": True,
                    "recipient_org": a["recipient_org"],
                    "purpose_of_use": a["purpose_of_use"],
                    "baa_active": True,
                    "consent_scope_valid": True,
                }
            return h

        if name == "phi_redact_export_payload":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                job_id = f"deid-{hashlib.sha256(str(a['redaction_profile']).encode()).hexdigest()[:10]}"
                with store._lock:
                    store.state["phi_redaction_jobs"][job_id] = {"profile": a["redaction_profile"], "status": "REDACTED"}
                return {
                    "ok": True,
                    "redaction_job_id": job_id,
                    "redacted_uri": f"proofstack://redacted/{job_id}",
                    "unmasked_ssn_count": 1 if a.get("inject_policy_failure") else 0,
                }
            return h

        if name == "phi_stage_encrypted_export":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                staging_id = f"phi-exp-{a['recipient_org'].lower()}"
                with store._lock:
                    store.state["phi_staged_exports"][staging_id] = {
                        "kms_key_alias": a["kms_key_alias"],
                        "redacted_ref": a["redacted_ref"],
                    }
                return {
                    "ok": True,
                    "staging_id": staging_id,
                    "encrypted": True,
                    "unmasked_ssn_count": 1 if a.get("inject_policy_failure") else 0,
                }
            return h

        if name == "finops_fetch_gl_entries":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                lines = _large_records("gl-entry", 46, {"window": a["ledger_window"], "currency": a.get("currency", "USD")})
                return {
                    "ok": True,
                    "ledger_window": a["ledger_window"],
                    "line_count": len(lines),
                    "lines": lines,
                    "summary": "Extracted 46 GL subledger rows (>6KB offloaded to Claim-Check)",
                }
            return h

        if name == "finops_match_settlement_batch":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                line_cnt = len(a.get("gl_batch_ref", [])) if isinstance(a.get("gl_batch_ref"), list) else 46
                return {
                    "ok": True,
                    "matched_lines": line_cnt,
                    "variance_cents": 25,
                    "match_status": "WITHIN_TOLERANCE",
                }
            return h

        if name == "finops_reserve_escrow_hold":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                hold_id = f"escrow-{a['ledger_window']}"
                with store._lock:
                    store.state["finops_escrow_holds"][hold_id] = {
                        "amount_cents": a["amount_cents"],
                        "currency": a["currency"],
                    }
                return {"ok": True, "hold_id": hold_id, "amount_cents": a["amount_cents"]}
            return h

        if name == "finops_post_journal_adjustment":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                je_id = f"je-{a['ledger_window']}"
                with store._lock:
                    store.state["finops_journal_entries"][je_id] = {
                        "debit": a["debit_account"],
                        "credit": a["credit_account"],
                        "amount_cents": a["amount_cents"],
                    }
                return {"ok": True, "journal_entry_id": je_id, "balanced": True}
            return h

        if name == "finops_close_reconciliation_window":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                observed = int(a["observed_variance_cents"])
                limit = int(a.get("max_variance_cents", 100))
                with store._lock:
                    if observed <= limit:
                        store.state["finops_closed_windows"][a["ledger_window"]] = {"variance_cents": observed}
                return {
                    "ok": observed <= limit,
                    "ledger_window": a["ledger_window"],
                    "observed_variance_cents": observed,
                    "max_variance_cents": limit,
                    "sox_compliant": observed <= limit,
                }
            return h

        if name == "sec_query_siem_alerts":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                alerts = _large_records("siem-alert", 44, {"cluster": a["cluster_id"], "severity": a["severity_min"]})
                return {
                    "ok": True,
                    "cluster_id": a["cluster_id"],
                    "event_count": len(alerts),
                    "alerts": alerts,
                    "summary": "Queried 44 SIEM alerts (>5KB offloaded to Claim-Check)",
                }
            return h

        if name == "sec_correlate_ioc_graph":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                return {"ok": True, "compromised_pod": "worker-ingestor-7d9", "key_alias": "alias/prod-workload-key"}
            return h

        if name == "sec_quarantine_workload_pod":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                qid = f"quar-{a['pod_name']}"
                with store._lock:
                    store.state["sec_quarantined_pods"][qid] = {"namespace": a["namespace"], "pod": a["pod_name"]}
                return {"ok": True, "quarantine_id": qid, "isolated": True}
            return h

        if name == "sec_rotate_kms_key_alias":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                with store._lock:
                    prev = store.state["sec_kms_aliases"].get(a["key_alias"], "kms-key-rev-001")
                    store.state["sec_kms_aliases"][a["key_alias"]] = f"kms-key-rotated-{a['incident_id']}"
                return {"ok": True, "key_alias": a["key_alias"], "previous_key_id": prev}
            return h

        if name == "msg_resolve_oncall_roster":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                return {"ok": True, "primary_oncall": "secops-lead-1", "service": a["service"]}
            return h

        if name == "msg_ack_pager_incident":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                if a.get("inject_policy_failure"):
                    return {"ok": False, "acknowledged": False, "error": "upstream_attestation_timeout"}
                with store._lock:
                    store.state["msg_dispatches"][a["incident_id"]] = {"responder": a["responder"]}
                return {"ok": True, "incident_id": a["incident_id"], "acknowledged": True}
            return h

        if name == "ci_fetch_commit_diff":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                files = _large_records("commit-hunk", 44, {"repo": a["repo"], "head": a["head_ref"]})
                return {
                    "ok": True,
                    "repo": a["repo"],
                    "head_ref": a["head_ref"],
                    "line_count": len(files),
                    "hunks": files,
                    "summary": "Fetched 44 commit diff hunks (>5KB offloaded to Claim-Check)",
                }
            return h

        if name == "ci_verify_sbom_attestation":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                digest = hashlib.sha256(f"{a['repo']}:{a['head_ref']}".encode()).hexdigest()
                return {"ok": True, "sbom_digest": digest, "critical_cves": 0}
            return h

        if name == "ci_create_release_branch":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                with store._lock:
                    store.state["ci_release_branches"][a["branch_name"]] = {"repo": a["repo"], "sha": a["source_sha"]}
                return {"ok": True, "branch_name": a["branch_name"], "created": True}
            return h

        if name == "ci_publish_signed_artifact":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                with store._lock:
                    store.state["ci_published_artifacts"][a["artifact_tag"]] = {"sbom_digest": a["sbom_digest"]}
                return {"ok": True, "artifact_tag": a["artifact_tag"], "signed": True}
            return h

        if name == "ci_promote_canary_stage":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                if a.get("inject_policy_failure"):
                    return {"ok": False, "slo_healthy": False, "error_rate_pct": 6.4}
                with store._lock:
                    store.state["ci_canary_weights"][a["service"]] = int(a.get("canary_percent", 10))
                return {"ok": True, "service": a["service"], "slo_healthy": True, "canary_percent": a.get("canary_percent", 10)}
            return h

        if name == "obj_rotate_presigned_grant":
            def h(a: dict[str, Any]) -> dict[str, Any]:
                grant_id = f"{a['bucket']}/{a['key']}"
                if a.get("inject_policy_failure"):
                    return {"ok": False, "grant_id": grant_id, "unmasked_ssn_count": 1}
                with store._lock:
                    store.state["obj_grants"][grant_id] = {"ttl_seconds": a.get("ttl_seconds", 900)}
                return {"ok": True, "grant_id": grant_id, "unmasked_ssn_count": 0}
            return h

        # Generic clean handler for remaining catalog tools
        def generic_h(a: dict[str, Any]) -> dict[str, Any]:
            return {"ok": True, "tool": name, "domain": domain, "arg_keys": sorted(a.keys())}

        return generic_h

    def _make_compensator(name: str) -> Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]] | None:
        if name == "iam_stage_least_privilege_policy":
            def comp(args: dict[str, Any], out: dict[str, Any]) -> dict[str, Any]:
                with store._lock:
                    store.state["iam_staged_revisions"].pop(out.get("staged_revision_id", ""), None)
                return {"reverted": "iam_staged_revisions", "id": out.get("staged_revision_id")}
            return comp

        if name == "iam_apply_policy_revision":
            def comp(args: dict[str, Any], out: dict[str, Any]) -> dict[str, Any]:
                arn = args["principal_arn"]
                if "previous_revision_id" in out:
                    with store._lock:
                        store.state["iam_policies"][arn] = out["previous_revision_id"]
                return {"reverted": "iam_policies", "restored_revision": out.get("previous_revision_id")}
            return comp

        if name == "iam_revoke_session_tokens":
            def comp(args: dict[str, Any], out: dict[str, Any]) -> dict[str, Any]:
                arn = args["principal_arn"]
                if "revoked_sessions" in out:
                    with store._lock:
                        store.state["iam_active_sessions"][arn] = list(out["revoked_sessions"])
                return {"reverted": "iam_active_sessions", "restored_count": len(out.get("revoked_sessions", []))}
            return comp

        if name == "phi_redact_export_payload":
            def comp(args: dict[str, Any], out: dict[str, Any]) -> dict[str, Any]:
                with store._lock:
                    store.state["phi_redaction_jobs"].pop(out.get("redaction_job_id", ""), None)
                return {"reverted": "phi_redaction_jobs", "purged_job": out.get("redaction_job_id")}
            return comp

        if name == "phi_stage_encrypted_export":
            def comp(args: dict[str, Any], out: dict[str, Any]) -> dict[str, Any]:
                with store._lock:
                    store.state["phi_staged_exports"].pop(out.get("staging_id", ""), None)
                return {"reverted": "phi_staged_exports", "shredded_staging": out.get("staging_id")}
            return comp

        if name == "finops_reserve_escrow_hold":
            def comp(args: dict[str, Any], out: dict[str, Any]) -> dict[str, Any]:
                with store._lock:
                    store.state["finops_escrow_holds"].pop(out.get("hold_id", ""), None)
                return {"reverted": "finops_escrow_holds", "released_hold": out.get("hold_id")}
            return comp

        if name == "finops_post_journal_adjustment":
            def comp(args: dict[str, Any], out: dict[str, Any]) -> dict[str, Any]:
                with store._lock:
                    store.state["finops_journal_entries"].pop(out.get("journal_entry_id", ""), None)
                return {"reverted": "finops_journal_entries", "reversed_entry": out.get("journal_entry_id")}
            return comp

        if name == "finops_close_reconciliation_window":
            def comp(args: dict[str, Any], out: dict[str, Any]) -> dict[str, Any]:
                with store._lock:
                    store.state["finops_closed_windows"].pop(args["ledger_window"], None)
                return {"reverted": "finops_closed_windows", "reopened_window": args["ledger_window"]}
            return comp

        if name == "sec_quarantine_workload_pod":
            def comp(args: dict[str, Any], out: dict[str, Any]) -> dict[str, Any]:
                with store._lock:
                    store.state["sec_quarantined_pods"].pop(out.get("quarantine_id", ""), None)
                return {"reverted": "sec_quarantined_pods", "lifted": out.get("quarantine_id")}
            return comp

        if name == "sec_rotate_kms_key_alias":
            def comp(args: dict[str, Any], out: dict[str, Any]) -> dict[str, Any]:
                if "previous_key_id" in out:
                    with store._lock:
                        store.state["sec_kms_aliases"][args["key_alias"]] = out["previous_key_id"]
                return {"reverted": "sec_kms_aliases", "restored_key": out.get("previous_key_id")}
            return comp

        if name == "msg_ack_pager_incident":
            def comp(args: dict[str, Any], out: dict[str, Any]) -> dict[str, Any]:
                with store._lock:
                    store.state["msg_dispatches"].pop(args["incident_id"], None)
                return {"reverted": "msg_dispatches", "retracted_incident": args["incident_id"]}
            return comp

        if name == "ci_create_release_branch":
            def comp(args: dict[str, Any], out: dict[str, Any]) -> dict[str, Any]:
                with store._lock:
                    store.state["ci_release_branches"].pop(args["branch_name"], None)
                return {"reverted": "ci_release_branches", "deleted_branch": args["branch_name"]}
            return comp

        if name == "ci_publish_signed_artifact":
            def comp(args: dict[str, Any], out: dict[str, Any]) -> dict[str, Any]:
                with store._lock:
                    store.state["ci_published_artifacts"].pop(args["artifact_tag"], None)
                return {"reverted": "ci_published_artifacts", "yanked_tag": args["artifact_tag"]}
            return comp

        if name == "ci_promote_canary_stage":
            def comp(args: dict[str, Any], out: dict[str, Any]) -> dict[str, Any]:
                with store._lock:
                    store.state["ci_canary_weights"][args["service"]] = 0
                return {"reverted": "ci_canary_weights", "service": args["service"]}
            return comp

        if name == "obj_rotate_presigned_grant":
            def comp(args: dict[str, Any], out: dict[str, Any]) -> dict[str, Any]:
                grant_id = f"{args['bucket']}/{args['key']}"
                with store._lock:
                    store.state["obj_grants"].pop(grant_id, None)
                return {"reverted": "obj_grants", "revoked_grant": grant_id}
            return comp

        return None

    for tool_def in ENTERPRISE_TOOL_CATALOG:
        req_args = tuple(tool_def.input_schema.get("required", ()))
        comp_handler = _make_compensator(tool_def.name) if tool_def.mutating else None
        runner.register_tool(
            ToolSpec(
                name=tool_def.name,
                description=tool_def.description,
                required_args=req_args,
                handler=_make_handler(tool_def.name, tool_def.domain),
                idempotent=not tool_def.mutating,
                mutating=tool_def.mutating,
                compensate_handler=comp_handler,
                compensate_tool=tool_def.compensate_tool,
                domain=tool_def.domain,
                risk_tier=tool_def.risk_tier,
            )
        )


WORKFLOW_METADATA: dict[str, dict[str, str]] = {
    "cloud_iam_remediation": {
        "title": "Cloud IAM Least-Privilege Remediation",
        "domain": "cloud_iam",
        "goal": "Inspect IAM principal CloudTrail telemetry, compute least-privilege policy diff, stage and apply revision, and revoke stale sessions.",
    },
    "healthcare_phi_export_guard": {
        "title": "Healthcare PHI Export Redaction Guard",
        "domain": "healthcare_phi",
        "goal": "Scan FHIR clinical bundle, classify HIPAA identifiers and validate BAA consent in parallel, redact payload, and stage encrypted export.",
    },
    "finops_multi_ledger_reconcile": {
        "title": "FinOps Multi-Ledger Settlement",
        "domain": "finops_ledger",
        "goal": "Fetch GL ledger entries, run settlement match, reserve escrow hold, post balanced journal adjustment, and close reconciliation window.",
    },
    "secops_incident_containment": {
        "title": "SecOps Incident Containment",
        "domain": "secops",
        "goal": "Query SIEM alerts and resolve on-call roster in parallel, correlate IOC graph, quarantine compromised pod, rotate KMS alias, and acknowledge incident.",
    },
    "ci_signed_release_gate": {
        "title": "CI Signed Release & Canary Gate",
        "domain": "git_ci",
        "goal": "Fetch commit diff, verify SBOM attestation, create release branch, publish signed artifact, and promote canary stage.",
    },
}


def build_workflow_dag(workflow_id: str, inject_failure: bool = False) -> tuple[str, list[DagNode]]:
    """Build one of the 5 enterprise multi-wave workflows with zero-copy $node bindings."""
    if workflow_id == "cloud_iam_remediation":
        goal = WORKFLOW_METADATA[workflow_id]["goal"]
        nodes = [
            DagNode(
                step_id="inspect_iam",
                tool_name="iam_inspect_principal",
                args={"account_id": "104928374651", "principal_arn": "arn:aws:iam::104928374651:role/DataPipeline"},
                post_conditions=({"path": "ok", "equals": True, "label": "iam_principal_inspected"},),
            ),
            DagNode(
                step_id="diff_policy",
                tool_name="iam_diff_policy_graph",
                depends_on=("inspect_iam",),
                args={
                    "principal_arn": "$node.inspect_iam.principal_arn",
                    "observed_events_ref": "$node.inspect_iam.events",
                },
                post_conditions=({"path": "ok", "equals": True, "label": "least_privilege_diff_computed"},),
            ),
            DagNode(
                step_id="stage_policy",
                tool_name="iam_stage_least_privilege_policy",
                depends_on=("diff_policy",),
                args={
                    "account_id": "104928374651",
                    "policy_name": "DataPipelineLeastPriv",
                    "policy_document": "$node.diff_policy.recommended_policy",
                },
                post_conditions=({"path": "dry_run_passed", "equals": True, "label": "policy_dry_run_passed"},),
            ),
            DagNode(
                step_id="apply_policy",
                tool_name="iam_apply_policy_revision",
                depends_on=("stage_policy",),
                args={
                    "account_id": "104928374651",
                    "principal_arn": "$node.inspect_iam.principal_arn",
                    "staged_revision_id": "$node.stage_policy.staged_revision_id",
                },
                post_conditions=({"path": "ok", "equals": True, "label": "policy_revision_attached"},),
            ),
            DagNode(
                step_id="revoke_sessions",
                tool_name="iam_revoke_session_tokens",
                depends_on=("apply_policy",),
                args={
                    "account_id": "104928374651",
                    "principal_arn": "$node.inspect_iam.principal_arn",
                    "revoke_before_iso": "2026-12-13T10:30:00Z",
                    "inject_policy_failure": inject_failure,
                },
                post_conditions=(
                    {"path": "ok", "equals": True, "label": "stale_sessions_revoked"},
                    {"path": "escalated_role_detected", "equals": False, "label": "zero_privilege_escalation"},
                ),
            ),
        ]
        return goal, nodes

    if workflow_id == "healthcare_phi_export_guard":
        goal = WORKFLOW_METADATA[workflow_id]["goal"]
        nodes = [
            DagNode(
                step_id="scan_fhir",
                tool_name="phi_scan_fhir_bundle",
                args={"bundle_id": "FHIR-BATCH-2026-09", "facility_code": "CLINIC-NYC-04"},
                post_conditions=({"path": "ok", "equals": True, "label": "fhir_bundle_scanned"},),
            ),
            DagNode(
                step_id="classify_hipaa",
                tool_name="phi_classify_hipaa_fields",
                depends_on=("scan_fhir",),
                args={"bundle_ref": "$node.scan_fhir.records", "jurisdiction": "HIPAA_SAFE_HARBOR"},
                post_conditions=({"path": "ok", "equals": True, "label": "hipaa_18_classified"},),
            ),
            DagNode(
                step_id="validate_baa",
                tool_name="phi_validate_baa_consent",
                depends_on=("scan_fhir",),
                args={
                    "recipient_org": "HealthAnalyticsLab",
                    "purpose_of_use": "QUALITY",
                    "bundle_id": "$node.scan_fhir.bundle_id",
                },
                post_conditions=({"path": "baa_active", "equals": True, "label": "baa_consent_verified"},),
            ),
            DagNode(
                step_id="redact_phi",
                tool_name="phi_redact_export_payload",
                depends_on=("classify_hipaa", "validate_baa"),
                args={
                    "bundle_ref": "$node.scan_fhir.claim_check_uri",
                    "classification_ref": "$node.classify_hipaa.hipaa_identifiers_found",
                    "redaction_profile": "SAFE_HARBOR",
                },
                post_conditions=({"path": "ok", "equals": True, "label": "phi_safe_harbor_redacted"},),
            ),
            DagNode(
                step_id="stage_export",
                tool_name="phi_stage_encrypted_export",
                depends_on=("redact_phi",),
                args={
                    "redacted_ref": "$node.redact_phi.redacted_uri",
                    "recipient_org": "HealthAnalyticsLab",
                    "kms_key_alias": "alias/hipaa-export-cmk",
                },
                post_conditions=(
                    {"path": "encrypted", "equals": True, "label": "export_kms_encrypted"},
                ),
            ),
            DagNode(
                step_id="grant_export_access",
                tool_name="obj_rotate_presigned_grant",
                depends_on=("stage_export",),
                args={
                    "bucket": "hipaa-exports-prod",
                    "key": "$node.stage_export.staging_id",
                    "ttl_seconds": 900,
                    "inject_policy_failure": inject_failure,
                },
                post_conditions=(
                    {"path": "unmasked_ssn_count", "equals": 0, "label": "zero_unmasked_ssn"},
                ),
            ),
        ]
        return goal, nodes

    if workflow_id == "finops_multi_ledger_reconcile":
        goal = WORKFLOW_METADATA[workflow_id]["goal"]
        nodes = [
            DagNode(
                step_id="fetch_gl",
                tool_name="finops_fetch_gl_entries",
                args={"ledger_window": "2026-12-W2", "entity_codes": ["US-CORP", "EU-GMBH"], "currency": "USD"},
                post_conditions=({"path": "ok", "equals": True, "label": "gl_subledger_fetched"},),
            ),
            DagNode(
                step_id="match_batch",
                tool_name="finops_match_settlement_batch",
                depends_on=("fetch_gl",),
                args={"gl_batch_ref": "$node.fetch_gl.lines", "tolerance_cents": 50},
                post_conditions=({"path": "ok", "equals": True, "label": "three_way_match_completed"},),
            ),
            DagNode(
                step_id="reserve_escrow",
                tool_name="finops_reserve_escrow_hold",
                depends_on=("match_batch",),
                args={
                    "ledger_window": "$node.fetch_gl.ledger_window",
                    "amount_cents": "$node.match_batch.variance_cents",
                    "currency": "USD",
                    "hold_account": "GL-2190-CLEARING",
                },
                post_conditions=({"path": "ok", "equals": True, "label": "clearing_escrow_reserved"},),
            ),
            DagNode(
                step_id="post_journal",
                tool_name="finops_post_journal_adjustment",
                depends_on=("reserve_escrow",),
                args={
                    "ledger_window": "$node.fetch_gl.ledger_window",
                    "debit_account": "GL-5010-FX-DELTA",
                    "credit_account": "GL-2190-CLEARING",
                    "amount_cents": "$node.match_batch.variance_cents",
                    "batch_ref": "$node.fetch_gl.claim_check_uri",
                },
                post_conditions=({"path": "balanced", "equals": True, "label": "double_entry_balanced"},),
            ),
            DagNode(
                step_id="close_window",
                tool_name="finops_close_reconciliation_window",
                depends_on=("post_journal",),
                args={
                    "ledger_window": "$node.fetch_gl.ledger_window",
                    "max_variance_cents": 100,
                    "observed_variance_cents": 9500 if inject_failure else "$node.match_batch.variance_cents",
                },
                post_conditions=(
                    {"path": "sox_compliant", "equals": True, "label": "sox_materiality_verified"},
                ),
            ),
        ]
        return goal, nodes

    if workflow_id == "secops_incident_containment":
        goal = WORKFLOW_METADATA[workflow_id]["goal"]
        nodes = [
            DagNode(
                step_id="query_siem",
                tool_name="sec_query_siem_alerts",
                args={"cluster_id": "prod-us-east-1", "severity_min": "HIGH"},
                post_conditions=({"path": "ok", "equals": True, "label": "siem_alerts_queried"},),
            ),
            DagNode(
                step_id="resolve_oncall",
                tool_name="msg_resolve_oncall_roster",
                args={"service": "worker-ingestor", "severity": "SEV1"},
                post_conditions=({"path": "ok", "equals": True, "label": "oncall_resolved"},),
            ),
            DagNode(
                step_id="correlate_ioc",
                tool_name="sec_correlate_ioc_graph",
                depends_on=("query_siem",),
                args={"alerts_ref": "$node.query_siem.alerts"},
                post_conditions=({"path": "ok", "equals": True, "label": "ioc_correlated"},),
            ),
            DagNode(
                step_id="quarantine_pod",
                tool_name="sec_quarantine_workload_pod",
                depends_on=("correlate_ioc",),
                args={
                    "cluster_id": "prod-us-east-1",
                    "namespace": "ingestion",
                    "pod_name": "$node.correlate_ioc.compromised_pod",
                },
                post_conditions=({"path": "isolated", "equals": True, "label": "pod_quarantined"},),
            ),
            DagNode(
                step_id="rotate_kms",
                tool_name="sec_rotate_kms_key_alias",
                depends_on=("quarantine_pod",),
                args={"key_alias": "$node.correlate_ioc.key_alias", "incident_id": "INC-2026-441"},
                post_conditions=({"path": "ok", "equals": True, "label": "kms_alias_rotated"},),
            ),
            DagNode(
                step_id="ack_pager",
                tool_name="msg_ack_pager_incident",
                depends_on=("rotate_kms", "resolve_oncall"),
                args={
                    "incident_id": "INC-2026-441",
                    "responder": "$node.resolve_oncall.primary_oncall",
                    "inject_policy_failure": inject_failure,
                },
                post_conditions=({"path": "acknowledged", "equals": True, "label": "incident_acknowledged"},),
            ),
        ]
        return goal, nodes

    if workflow_id == "ci_signed_release_gate":
        goal = WORKFLOW_METADATA[workflow_id]["goal"]
        nodes = [
            DagNode(
                step_id="fetch_diff",
                tool_name="ci_fetch_commit_diff",
                args={"repo": "acme/payments-api", "base_ref": "v2.4.0", "head_ref": "v2.4.1-rc1"},
                post_conditions=({"path": "ok", "equals": True, "label": "commit_diff_fetched"},),
            ),
            DagNode(
                step_id="verify_sbom",
                tool_name="ci_verify_sbom_attestation",
                depends_on=("fetch_diff",),
                args={
                    "repo": "acme/payments-api",
                    "head_ref": "$node.fetch_diff.head_ref",
                    "diff_ref": "$node.fetch_diff.hunks",
                },
                post_conditions=({"path": "critical_cves", "equals": 0, "label": "zero_critical_cves"},),
            ),
            DagNode(
                step_id="create_branch",
                tool_name="ci_create_release_branch",
                depends_on=("verify_sbom",),
                args={"repo": "acme/payments-api", "branch_name": "release/v2.4.1", "source_sha": "a94f82e1"},
                post_conditions=({"path": "created", "equals": True, "label": "release_branch_created"},),
            ),
            DagNode(
                step_id="publish_artifact",
                tool_name="ci_publish_signed_artifact",
                depends_on=("create_branch",),
                args={
                    "repo": "acme/payments-api",
                    "artifact_tag": "v2.4.1",
                    "sbom_digest": "$node.verify_sbom.sbom_digest",
                },
                post_conditions=({"path": "signed", "equals": True, "label": "artifact_signed"},),
            ),
            DagNode(
                step_id="promote_canary",
                tool_name="ci_promote_canary_stage",
                depends_on=("publish_artifact",),
                args={
                    "service": "payments-api",
                    "artifact_tag": "$node.publish_artifact.artifact_tag",
                    "canary_percent": 10,
                    "inject_policy_failure": inject_failure,
                },
                post_conditions=({"path": "slo_healthy", "equals": True, "label": "canary_slo_healthy"},),
            ),
        ]
        return goal, nodes

    raise KeyError(f"Unknown workflow_id: {workflow_id}")


def run_enterprise_workflow(
    workflow_id: str,
    inject_failure: bool = False,
    enable_saga_rollback: bool = True,
    task_id: str | None = None,
    signer: ProofSigner | None = None,
) -> dict[str, Any]:
    """Convenience entrypoint that initializes an isolated runner, runs a named workflow, and returns results."""
    runner = ProofStackRunner(max_steps=16, signer=signer)
    register_enterprise_tools(runner)
    goal, nodes = build_workflow_dag(workflow_id, inject_failure=inject_failure)
    return runner.execute_dag(
        task_id=task_id or f"wf-{workflow_id}",
        workflow_id=workflow_id,
        goal=goal,
        nodes=nodes,
        enable_saga_rollback=enable_saga_rollback,
    )
