# ProofStack 48

**Capability-Sliced, Zero-Copy, Saga-Guarded, Cryptographically Verifiable Execution Kernel for MCP & AI Tool Agents**

![ProofStack 48 Overview](demo/proofstack_48_cover.png)

# Quick Links

- **Live Zero-Login Browser Sandbox**: [https://inception-engine-systems.github.io/proofstack-48/](https://inception-engine-systems.github.io/proofstack-48/) (`web/index.html` / `index.html`)
- **1080p Narrated Demo Walkthrough**: [`demo/proofstack_48_demo.mp4`](demo/proofstack_48_demo.mp4)
- **7-Slide Judge Pitch Deck (PDF)**: [`demo/proofstack_48_pitch_deck.pdf`](demo/proofstack_48_pitch_deck.pdf)
- **Empirical Benchmark Harness**: [`benchmarks/run_benchmarks.py`](benchmarks/run_benchmarks.py) & [`benchmarks/benchmark_results.json`](benchmarks/benchmark_results.json)
- **Standalone Proof Verifier CLI**: [`crypto_proofs.py`](crypto_proofs.py) (`python3 crypto_proofs.py --verify <bundle.proof.json>`)
- **LabLab AGENT STACK 48 Packet**: [`DEVPOST_SUBMISSION_PACKET.md`](DEVPOST_SUBMISSION_PACKET.md)

---

## Benchmark Results at a Glance

Evaluated live across **5 multi-step enterprise workflows** spanning **48 MCP tools** across **8 operational domains** (`cloud_iam`, `healthcare_phi`, `finops_ledger`, `git_ci`, `secops`, `database`, `messaging`, `storage`):

| Metric | Flat 48-Tool MCP Baseline | ProofStack 48 v2.0 | Measured Delta |
| :--- | :--- | :--- | :--- |
| **Schema Context Overhead (avg)** | `11,466` tokens (48 tools) | `1,765.8` tokens (`7-8` tools) | **84.6% schema tokens saved** |
| **LLM Intermediate Payload Round-Trip** | `22,775` raw tokens (5 workflows) | `0` tokens (`$node` + `proofstack://handle/...`) | **100.0% payload tokens saved** |
| **Tamper Detection Recall (50 attacks)** | `0%` (unverified chat logs) | `50 / 50` caught (`step[k]` localized) | **100.0% recall (RFC-8785 + Ed25519)** |
| **Mid-Flight Policy Failure Cleanliness** | `0.0%` (`0 / 5` clean, orphaned state) | `100.0%` (`5 / 5` clean via reverse Saga) | **Zero orphaned mutations** |
| **Capsule + Merkle + Ed25519 Overhead** | N/A | `0.55 ms` p50 / `0.619 ms` p95 / `0.714 ms` p99 | **Sub-millisecond sealing** |
| **Offline Bundle Verification Latency** | N/A | `0.562 ms` p50 / `0.657 ms` p95 | **Instant CLI & browser verify** |

### Per-Workflow Empirical Breakdown

| Enterprise Workflow | Domain | Capsule Tools | Schema Tokens Saved | Zero-Copy Offloaded | Saga Cleanliness |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Cloud IAM Least-Privilege Remediation** | `cloud_iam` | `7 / 48` | `84.62%` (`1,763` vs `11,466`) | `5,114` tokens -> `0` | `100%` (`apply -> stage` rolled back) |
| **Healthcare PHI Export Redaction Guard** | `healthcare_phi` | `8 / 48` | `83.62%` (`1,878` vs `11,466`) | `4,746` tokens -> `0` | `100%` (`stage -> redact` purged) |
| **FinOps Multi-Ledger Settlement** | `finops_ledger` | `7 / 48` | `84.13%` (`1,820` vs `11,466`) | `4,313` tokens -> `0` | `100%` (`journal -> escrow` released) |
| **SecOps Incident Containment** | `secops` | `8 / 48` | `86.29%` (`1,572` vs `11,466`) | `4,251` tokens -> `0` | `100%` (`kms -> quarantine` lifted) |
| **CI Signed Release & Canary Gate** | `git_ci` | `8 / 48` | `84.34%` (`1,796` vs `11,466`) | `4,351` tokens -> `0` | `100%` (`artifact -> branch` deleted) |

---

## Why ProofStack 48 Exists

Production AI agents break in four predictable ways when connecting to large enterprise MCP tool catalogs:

1. **Context Bloat & Tool Confusion**: Injecting 48+ JSON tool schemas (`11,466` tokens) into every prompt inflates cost, latency, and wrong-tool selection.
2. **Intermediate Payload Round-Trips**: Passing 10 KB CloudTrail logs, FHIR clinical bundles, or General Ledger batches through the LLM between tool calls wastes thousands of tokens and risks hallucinated truncation.
3. **Orphaned Mid-Flight Side Effects**: When Step 3 fails a policy check after Steps 1 and 2 already mutated cloud IAM policies, staged PHI exports, or reserved accounting escrow, standard agent loops leave production half-mutated.
4. **Unverifiable Chat Logs**: Transcript logs cannot prove *which* arguments entered a tool, *which* post-conditions passed, or whether an entry was silently modified after execution.

**ProofStack 48** fixes all four at the protocol and runtime layer.

---

## System Architecture

```mermaid
flowchart LR
    U[Task Goal / Prompt] --> P[Gemini 2.5 Flash or Deterministic Planner]
    C48[48-Tool Enterprise MCP Catalog<br/>11,466 schema tokens] --> CC[CapabilityCapsuleCompiler<br/>Bipartite AST Slicer &lt;0.4ms]
    P --> CC
    CC -->|~84.6% fewer tokens<br/>7-8 bound tools + guardrails| DAG[Kahn Parallel-Wave DAG Executor]
    DAG <-->|$node.step.path + >4KB<br/>proofstack://handle/sha256| V[Claim-Check Zero-Copy RAM Vault<br/>0 LLM Payload Tokens]
    DAG --> PC{Post-Condition<br/>Assertions}
    PC -->|Pass| MK[RFC-8785 JCS + SHA-256 Merkle Tree<br/>0x00 Leaves / 0x01 Branches]
    PC -->|Policy Failure| SAGA[Reverse-Topological Saga Rollback<br/>Compensate N -> 1]
    SAGA --> MK
    MK --> SIG[Ed25519 Signed Proof Bundle v2.0]
    SIG --> CLI[CLI: python3 crypto_proofs.py --verify]
    SIG --> WEB[Browser Web Crypto Interactive Verifier]
```

---

## 30-Second Quickstart

### 1. Run the Live Interactive Cockpit + MCP JSON-RPC Server (Zero API Key Required)

```bash
python3 server.py --port 8765
# Open http://127.0.0.1:8765 in any browser (auto-connects to POST /rpc)
```

Or open the standalone zero-login browser sandbox directly on GitHub Pages (uses identical Web Crypto RFC-8785 JCS, SHA-256 Merkle tree, and Ed25519 verification with zero server required).

### 2. Verify Any `.proof.json` Bundle Offline via CLI

```bash
# Generate and verify workflows directly from Python or browser export
python3 crypto_proofs.py --verify sample.proof.json
# Valid exit code 0:   VERIFIED: task=... status=VERIFIED_COMMITTED algo=Ed25519 leaves=5/5 merkle_root=...
# Tampered exit code 1: TAMPER_DETECTED: corrupted step 1 (step_id=diff_policy, reason=leaf_digest_mismatch)
```

### 3. Run Unit Tests & Live Empirical Benchmarks

```bash
# Run full unittest suite (capsule slicing, Kahn waves, Claim-Check, Merkle, Ed25519, Saga, JSON-RPC)
python3 -m unittest discover -s tests -v

# Recompute all 5-workflow benchmarks & 50 adversarial tamper attacks
python3 benchmarks/run_benchmarks.py

# Quick server protocol smoke check
python3 server.py --selftest
```

### 4. Optional Gemini 2.5 Flash Planning

If `GEMINI_API_KEY` is exported, [`gemini_bridge.py`](gemini_bridge.py) uses `google-genai` (`gemini-2.5-flash`) with `response_mime_type="application/json"` to synthesize bounded DAG plans, falling back automatically to the deterministic offline planner when unset.

---

## Cryptographic & Safety Guarantees

1. **RFC-8785 JSON Canonicalization Scheme (JCS)**: Both Python (`crypto_proofs.py`) and browser JavaScript (`web/index.html`) sort object keys by UTF-16 code units and normalize ES6 numbers and strings identically so bundles cross-verify byte-for-byte across runtimes.
2. **Domain-Separated Binary SHA-256 Merkle Trees**:
   - Leaf nodes hash `SHA256(0x00 || JCS(leaf))`
   - Internal branch nodes hash `SHA256(0x01 || left_32B || right_32B)`
   - Prevents second-preimage confusion between leaf payloads and internal branch digests.
3. **Asymmetric Ed25519 Envelope Attestations**: Binds `bundle_version`, `task_id`, `workflow_id`, `capsule_digest`, `execution_status`, `leaf_count`, `merkle_root`, `assertions_passed`, `saga_status`, and `created_utc` to an Ed25519 signature (`envelope_sha256` + 64-byte signature).
4. **Reverse-Topological Compensating Sagas**: Mutating tools declare paired compensating handlers (e.g., `iam_apply_policy_revision` -> `iam_rollback_policy_revision`, `phi_stage_encrypted_export` -> `phi_purge_staged_export`, `finops_reserve_escrow_hold` -> `finops_release_escrow_hold`). On downstream assertion failure, executed mutations rewind in exact reverse order and seal a signed `SAGA_ROLLED_BACK` receipt.
5. **Bounded Capsule Enforcement**: `ProofStackRunner.execute_dag(..., strict_capsule=True)` blocks any tool call outside the AST-sliced capability capsule compiled for that goal.

---

## MCP JSON-RPC 2.0 & REST API (`server.py`)

`server.py` exposes both standard MCP JSON-RPC 2.0 over `POST /rpc` and convenience REST routes on `http://127.0.0.1:8765`, while serving the interactive cockpit at `/`:

- **`initialize`**: Returns protocol version `2025-03-26`, catalog size (`48`), Merkle/RFC-8785/Ed25519 capabilities, and Saga support.
- **`tools/list`**: Lists all registered enterprise tools (optionally filtered by `domain`).
- **`tools/call`**: Executes a single tool call and returns output + signed Merkle proof bundle.
- **`capsule/compile`**: Runs the sub-5ms bipartite AST slicer (`goal`, `max_tools`, `domain_hint`, `strict_read_only`).
- **`dag/execute`**: Runs any named enterprise workflow (`cloud_iam_remediation`, `healthcare_phi_export_guard`, `finops_multi_ledger_reconcile`, `secops_incident_containment`, `ci_signed_release_gate`) or custom `DagNode` list with Kahn parallel waves, zero-copy `$node` handles, and optional `inject_failure` Saga simulation.
- **`proofs/verify`**: Independently audits any `.proof.json` bundle and pinpoints exact corrupted step indices.
- **`workflow/plan`**: Invokes `gemini-2.5-flash` (when `GEMINI_API_KEY` is set) or the deterministic offline DAG planner.
- **REST Helpers**: `GET /healthz`, `GET /api/benchmarks`, `GET /api/catalog`, `GET /api/workflows`, `POST /api/capsule/compile`, `POST /api/dag/execute`, `POST /api/proofs/verify`, `POST /api/plan`.

### 8-Domain Enterprise Catalog (48 Tools)

| Domain | Read Tools | Mutating Tools | Compensating Rollback Handler |
| :--- | :--- | :--- | :--- |
| `cloud_iam` | `iam_inspect_principal`, `iam_diff_policy_graph` | `iam_stage_least_privilege_policy`, `iam_apply_policy_revision`, `iam_revoke_session_tokens` | `iam_rollback_policy_revision` |
| `healthcare_phi` | `phi_scan_fhir_bundle`, `phi_classify_hipaa_fields`, `phi_validate_baa_consent` | `phi_redact_export_payload`, `phi_stage_encrypted_export` | `phi_purge_staged_export` |
| `finops_ledger` | `finops_fetch_gl_entries`, `finops_match_settlement_batch` | `finops_reserve_escrow_hold`, `finops_post_journal_adjustment`, `finops_close_reconciliation_window` | `finops_release_escrow_hold` |
| `git_ci` | `ci_fetch_commit_diff`, `ci_verify_sbom_attestation` | `ci_create_release_branch`, `ci_publish_signed_artifact`, `ci_promote_canary_stage` | `ci_delete_release_branch` |
| `secops` | `sec_query_siem_alerts`, `sec_correlate_ioc_graph`, `sec_verify_cve_reachability` | `sec_quarantine_workload_pod`, `sec_rotate_kms_key_alias` | `sec_lift_workload_quarantine` |
| `database` | `db_explain_query_plan`, `db_snapshot_schema_state`, `db_verify_row_checksums` | `db_acquire_advisory_lock`, `db_execute_idempotent_upsert` | `db_release_advisory_lock` |
| `messaging` | `msg_resolve_oncall_roster`, `msg_format_executive_digest` | `msg_dispatch_slack_approval`, `msg_send_signed_webhook`, `msg_ack_pager_incident` | `msg_retract_notification` |
| `storage` | `obj_head_bucket_manifest`, `obj_verify_etag_tree` | `obj_stage_immutable_bundle`, `obj_put_worm_archive`, `obj_rotate_presigned_grant` | `obj_prune_ephemeral_staging` |

---

## Repository Layout

| File | Purpose |
| :--- | :--- |
| [`capsule_router.py`](capsule_router.py) | 48-tool enterprise MCP catalog (8 domains) and sub-5ms bipartite AST capability capsule compiler |
| [`crypto_proofs.py`](crypto_proofs.py) | RFC-8785 JCS serializer, `0x00`/`0x01` Merkle tree, Ed25519 signer/verifier, and `--verify` CLI |
| [`agent_pipeline.py`](agent_pipeline.py) | Kahn parallel-wave DAG runner, `$node` + Claim-Check Vault (`>4096B`), and compensating Saga rollback |
| [`gemini_bridge.py`](gemini_bridge.py) | `gemini-2.5-flash` structured DAG planner with zero-key deterministic fallback |
| [`server.py`](server.py) | Thread-safe MCP JSON-RPC 2.0 (`POST /rpc`), REST API, and static cockpit server |
| [`web/index.html`](web/index.html) / [`index.html`](index.html) | Zero-login interactive judge cockpit with Web Crypto Ed25519 verification & byte tamper editor |
| [`benchmarks/run_benchmarks.py`](benchmarks/run_benchmarks.py) | Empirical benchmark suite generating [`benchmarks/benchmark_results.json`](benchmarks/benchmark_results.json) |
| [`tests/test_agent_stack.py`](tests/test_agent_stack.py) | Comprehensive unit and adversarial test suite |
| [`demo/generate_demo.py`](demo/generate_demo.py) | Reproducible Playwright + FFmpeg 1080p narrated demo generator |

## License

MIT License. See [`LICENSE`](LICENSE).
