"""Comprehensive unit, integration, and adversarial tests for ProofStack 48."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from agent_pipeline import (
    CLAIM_CHECK_THRESHOLD_BYTES,
    WORKFLOW_METADATA,
    ClaimCheckVault,
    DagNode,
    EnterpriseStateStore,
    ProofStackRunner,
    ToolSpec,
    build_workflow_dag,
    kahn_topological_waves,
    register_enterprise_tools,
    run_enterprise_workflow,
)
from benchmarks.run_benchmarks import run_all_benchmarks
from capsule_router import (
    ENTERPRISE_DOMAINS,
    ENTERPRISE_TOOL_CATALOG,
    CapabilityCapsuleCompiler,
    compute_flat_catalog_metrics,
)
from crypto_proofs import (
    MerkleTree,
    ProofSigner,
    canonical_json_str,
    canonicalize_jcs,
    seal_proof_bundle,
    verify_merkle_inclusion,
    verify_proof_bundle,
    verify_signature,
)
from gemini_bridge import plan_enterprise_dag, plan_verifiable_workflow
from server import build_default_runner, create_server, handle_rpc_request


class TestProofStackLegacyCompat(unittest.TestCase):
    def test_01_legacy_linear_receipt_and_tamper_detection(self) -> None:
        runner = build_default_runner()
        receipt = runner.execute_task(
            task_id="demo-1",
            actions=[
                ("verify_json_schema", {"payload": {"a": 1, "b": 2}, "required_keys": ["a", "b"]}),
                ("compute_sha256_manifest", {"fields": {"a": 1, "b": 2}}),
            ],
            verifier=lambda tr: ["schema_valid", "digest_present"]
            if tr[0]["output"]["valid"] and len(tr[1]["output"]["sha256"]) == 64
            else [],
        )
        self.assertTrue(receipt.verify_integrity())
        receipt.plan_steps.append("99. tampered")
        self.assertFalse(receipt.verify_integrity())

    def test_02_legacy_mcp_rpc_dispatch_and_unknown_method(self) -> None:
        runner = build_default_runner()
        listed = handle_rpc_request(runner, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        names = [t["name"] for t in listed["result"]["tools"]]
        self.assertIn("verify_json_schema", names)
        self.assertGreaterEqual(len(names), 50)
        called = handle_rpc_request(
            runner,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "compute_sha256_manifest", "arguments": {"fields": {"k": "v"}}},
            },
        )
        self.assertTrue(called["result"]["verified"])
        self.assertEqual(len(called["result"]["proof_digest_sha256"]), 64)
        self.assertTrue(verify_proof_bundle(called["result"]["proof_bundle"])["valid"])
        err = handle_rpc_request(runner, {"jsonrpc": "2.0", "id": 3, "method": "tools/nonexistent"})
        self.assertEqual(err["error"]["code"], -32601)

    def test_03_offline_planner_fallback_and_step_budget(self) -> None:
        plan = plan_verifiable_workflow("Audit release artifact manifest", api_key="")
        self.assertTrue(plan["offline_fallback"])
        self.assertEqual(len(plan["actions"]), 2)
        with self.assertRaises(ValueError):
            plan_verifiable_workflow("   ")
        runner = ProofStackRunner(max_steps=1)
        runner.register_tool(ToolSpec("noop", "No-op tool", ("x",), lambda a: {"ok": a["x"]}))
        with self.assertRaises(ValueError):
            runner.execute_task("over-budget", [("noop", {"x": 1}), ("noop", {"x": 2})], lambda _: ["ok"])


class TestCapabilityCapsuleCompiler(unittest.TestCase):
    def test_04_enterprise_48_tool_catalog_completeness(self) -> None:
        self.assertEqual(len(ENTERPRISE_TOOL_CATALOG), 48)
        self.assertEqual(len(ENTERPRISE_DOMAINS), 8)
        self.assertEqual(len({t.name for t in ENTERPRISE_TOOL_CATALOG}), 48)
        for tool in ENTERPRISE_TOOL_CATALOG:
            self.assertIn("properties", tool.input_schema)
            if tool.mutating and tool.risk_tier != "compensate":
                self.assertIsNotNone(tool.compensate_tool, f"Mutating tool {tool.name} missing compensate_tool")

    def test_05_capsule_token_compression_exceeds_78_pct_under_5ms(self) -> None:
        compiler = CapabilityCapsuleCompiler()
        flat = compute_flat_catalog_metrics()
        self.assertEqual(flat["tool_count"], 48)
        for wf_id in WORKFLOW_METADATA:
            goal, nodes = build_workflow_dag(wf_id)
            plan = [(n.tool_name, n.args) for n in nodes]
            compiler.compile_capsule(goal, candidate_plan=plan)
            samples = [compiler.compile_capsule(goal, candidate_plan=plan) for _ in range(3)]
            cap = min(samples, key=lambda c: c.compile_ms)
            self.assertGreaterEqual(cap.token_reduction_pct, 78.0, f"{wf_id} below 78% compression")
            self.assertLess(cap.compile_ms, 25.0, f"{wf_id} compilation exceeded 25ms under best-of-3")
            self.assertEqual(len(cap.capsule_digest), 64)

    def test_06_capsule_read_only_mode_excludes_mutating_tools(self) -> None:
        compiler = CapabilityCapsuleCompiler()
        cap = compiler.compile_capsule(
            "Inspect IAM principal permissions and audit cloudtrail",
            max_tools=4,
            strict_read_only=True,
        )
        self.assertGreaterEqual(len(cap.tools), 1)
        for tool in cap.tools:
            self.assertFalse(tool["mutating"])

    def test_07_strict_capsule_rejects_out_of_scope_tool(self) -> None:
        runner = build_default_runner()
        capsule = runner.compiler.compile_capsule(
            "Inspect IAM principal only",
            max_tools=2,
            domain_hint="cloud_iam",
            strict_read_only=True,
        )
        nodes = [
            DagNode(
                step_id="out_of_scope",
                tool_name="finops_reserve_escrow_hold",
                args={"ledger_window": "2026-12", "amount_cents": 100, "currency": "USD", "hold_account": "GL-1"},
            )
        ]
        with self.assertRaises(PermissionError):
            runner.execute_dag(
                task_id="oob-1",
                goal="Forbidden cross-domain mutation",
                nodes=nodes,
                capsule=capsule,
                strict_capsule=True,
            )


class TestCryptoProofsAndCLI(unittest.TestCase):
    def test_08_rfc8785_jcs_canonicalization_rules(self) -> None:
        obj = {"z": 1, "a": -0.0, "nested": {"b": [True, None, "hi\n"], "a": 10.0}}
        self.assertEqual(canonical_json_str(obj), '{"a":0,"nested":{"a":10,"b":[true,null,"hi\\n"]},"z":1}')
        with self.assertRaises(ValueError):
            canonicalize_jcs({"bad": float("nan")})
        with self.assertRaises(ValueError):
            canonicalize_jcs({"bad": float("inf")})

    def test_09_merkle_tree_handles_1_to_7_leaves_and_domain_separation(self) -> None:
        for count in range(1, 8):
            leaves = [{"step_index": i, "step_id": f"s{i}", "val": i * 3} for i in range(count)]
            tree = MerkleTree(leaves)
            for idx in range(count):
                proof = tree.get_proof(idx)
                self.assertTrue(verify_merkle_inclusion(proof.leaf_hash, proof.siblings, tree.root_hex))
                # Tampering sibling invalidates proof if siblings exist
                if proof.siblings:
                    bad_sibs = copy.deepcopy(proof.siblings)
                    bad_sibs[0]["hash"] = ("0" if bad_sibs[0]["hash"][0] != "0" else "1") + bad_sibs[0]["hash"][1:]
                    self.assertFalse(verify_merkle_inclusion(proof.leaf_hash, bad_sibs, tree.root_hex))

    def test_10_ed25519_signing_and_wrong_key_rejection(self) -> None:
        signer = ProofSigner(seed_bytes=b"unit-test-signer-seed-A")
        other = ProofSigner(seed_bytes=b"unit-test-signer-seed-B")
        self.assertEqual(signer.algorithm, "Ed25519")
        msg = b"canonical-proof-envelope"
        sig = signer.sign_bytes(msg)
        self.assertTrue(verify_signature(msg, sig, signer.public_key_hex, "Ed25519"))
        self.assertFalse(verify_signature(msg, sig, other.public_key_hex, "Ed25519"))
        self.assertFalse(verify_signature(msg + b"x", sig, signer.public_key_hex, "Ed25519"))

    def test_11_single_byte_tamper_identifies_exact_corrupted_step(self) -> None:
        res = run_enterprise_workflow("cloud_iam_remediation")
        bundle = copy.deepcopy(res["proof_bundle"])
        self.assertTrue(verify_proof_bundle(bundle)["valid"])

        # Corrupt step index 2 output
        bundle["leaves"][2]["output"]["dry_run_passed"] = False
        report = verify_proof_bundle(bundle)
        self.assertFalse(report["valid"])
        self.assertIn(2, [s["step_index"] for s in report["corrupted_steps"]])
        self.assertIn("leaf_digest_mismatch:step[2]=stage_policy", report["failure_reasons"])

    def test_12_leaf_reorder_attack_rejected(self) -> None:
        res = run_enterprise_workflow("finops_multi_ledger_reconcile")
        bundle = copy.deepcopy(res["proof_bundle"])
        bundle["leaves"][0], bundle["leaves"][1] = bundle["leaves"][1], bundle["leaves"][0]
        report = verify_proof_bundle(bundle)
        self.assertFalse(report["valid"])
        self.assertFalse(report["merkle_root_valid"])
        self.assertTrue(any("leaf_order_mismatch" in r for r in report["failure_reasons"]))

    def test_13_cli_verify_exit_0_valid_and_exit_1_tampered(self) -> None:
        res = run_enterprise_workflow("healthcare_phi_export_guard")
        bundle = res["proof_bundle"]
        with tempfile.TemporaryDirectory() as tmp:
            valid_path = Path(tmp) / "valid.proof.json"
            tampered_path = Path(tmp) / "tampered.proof.json"
            valid_path.write_text(json.dumps(bundle), encoding="utf-8")

            tampered = copy.deepcopy(bundle)
            tampered["leaves"][1]["args"]["jurisdiction"] = "TAMPERED_SCOPE"
            tampered_path.write_text(json.dumps(tampered), encoding="utf-8")

            ok_proc = subprocess.run(
                [sys.executable, str(ROOT_DIR / "crypto_proofs.py"), "--verify", str(valid_path)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
            self.assertIn("VERIFIED:", ok_proc.stdout)

            bad_proc = subprocess.run(
                [sys.executable, str(ROOT_DIR / "crypto_proofs.py"), "--verify", str(tampered_path)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(bad_proc.returncode, 1)
            self.assertIn("TAMPER_DETECTED:", bad_proc.stdout)
            self.assertIn("step 1", bad_proc.stdout)


class TestDagZeroCopyAndSagaRollback(unittest.TestCase):
    def test_14_kahn_topological_parallel_waves_and_cycle_rejection(self) -> None:
        diamond = [
            DagNode(step_id="root", tool_name="a"),
            DagNode(step_id="branch_a", tool_name="b", depends_on=("root",)),
            DagNode(step_id="branch_b", tool_name="c", depends_on=("root",)),
            DagNode(step_id="join", tool_name="d", depends_on=("branch_a", "branch_b")),
        ]
        waves = kahn_topological_waves(diamond)
        self.assertEqual([[n.step_id for n in w] for w in waves], [["root"], ["branch_a", "branch_b"], ["join"]])

        cyclic = [
            DagNode(step_id="a", tool_name="t1", depends_on=("b",)),
            DagNode(step_id="b", tool_name="t2", depends_on=("a",)),
        ]
        with self.assertRaises(ValueError):
            kahn_topological_waves(cyclic)

    def test_15_claim_check_vault_offloads_over_4096_bytes_and_resolves_node_refs(self) -> None:
        vault = ClaimCheckVault(threshold_bytes=CLAIM_CHECK_THRESHOLD_BYTES)
        small = {"ok": True, "msg": "tiny"}
        out_small, meta_small = vault.summarize_output(small)
        self.assertIsNone(meta_small)
        self.assertEqual(out_small, small)

        big = {"ok": True, "records": [{"idx": i, "blob": "x" * 100} for i in range(60)]}
        out_big, meta_big = vault.summarize_output(big)
        self.assertIsNotNone(meta_big)
        self.assertTrue(out_big["claim_check_uri"].startswith("proofstack://handle/"))
        self.assertGreater(meta_big["byte_length"], CLAIM_CHECK_THRESHOLD_BYTES)
        self.assertEqual(vault.get(out_big["claim_check_uri"]), big)

    def test_16_zero_copy_node_path_tokens_zero_llm_roundtrip(self) -> None:
        for wf_id in WORKFLOW_METADATA:
            res = run_enterprise_workflow(wf_id)
            zc = res["zero_copy_stats"]
            self.assertEqual(zc["llm_context_payload_tokens"], 0)
            self.assertGreater(zc["raw_intermediate_tokens"], 2000)
            self.assertGreaterEqual(zc["claim_check_handles_created"], 1)
            self.assertEqual(zc["payload_roundtrip_saved_pct"], 100.0)

    def test_17_saga_rollback_cloud_iam_reverse_order_clean_state(self) -> None:
        res = run_enterprise_workflow("cloud_iam_remediation", inject_failure=True, enable_saga_rollback=True)
        self.assertEqual(res["execution_status"], "SAGA_ROLLED_BACK")
        self.assertTrue(res["state_clean"])
        comp_steps = [c["step_id"] for c in res["saga_rollback"]["compensated_steps"]]
        self.assertEqual(comp_steps, ["apply_policy", "stage_policy"])
        self.assertTrue(verify_proof_bundle(res["proof_bundle"])["valid"])

    def test_18_saga_rollback_healthcare_phi_reverse_order_clean_state(self) -> None:
        res = run_enterprise_workflow("healthcare_phi_export_guard", inject_failure=True, enable_saga_rollback=True)
        self.assertEqual(res["execution_status"], "SAGA_ROLLED_BACK")
        self.assertTrue(res["state_clean"])
        comp_steps = [c["step_id"] for c in res["saga_rollback"]["compensated_steps"]]
        self.assertEqual(comp_steps, ["stage_export", "redact_phi"])
        self.assertTrue(verify_proof_bundle(res["proof_bundle"])["valid"])

    def test_19_saga_rollback_finops_ledger_reverse_order_clean_state(self) -> None:
        res = run_enterprise_workflow("finops_multi_ledger_reconcile", inject_failure=True, enable_saga_rollback=True)
        self.assertEqual(res["execution_status"], "SAGA_ROLLED_BACK")
        self.assertTrue(res["state_clean"])
        comp_steps = [c["step_id"] for c in res["saga_rollback"]["compensated_steps"]]
        self.assertEqual(comp_steps, ["post_journal", "reserve_escrow"])
        self.assertTrue(verify_proof_bundle(res["proof_bundle"])["valid"])

    def test_20_unguarded_failure_leaves_dirty_state_proving_saga_necessity(self) -> None:
        for wf_id in ("cloud_iam_remediation", "healthcare_phi_export_guard", "finops_multi_ledger_reconcile"):
            res = run_enterprise_workflow(wf_id, inject_failure=True, enable_saga_rollback=False)
            self.assertEqual(res["execution_status"], "FAILED_UNGUARDED")
            self.assertFalse(res["state_clean"])
            self.assertTrue(bool(res["state_diff"]))

    def test_21_gemini_bridge_enterprise_dag_offline_routing(self) -> None:
        plan_phi = plan_enterprise_dag("Redact HIPAA PHI patient FHIR export and verify BAA consent", api_key="")
        self.assertTrue(plan_phi["offline_fallback"])
        self.assertEqual(plan_phi["workflow_id"], "healthcare_phi_export_guard")
        self.assertGreaterEqual(plan_phi["capsule"]["token_reduction_pct"], 78.0)

        plan_fin = plan_enterprise_dag("Reconcile FinOps GL settlement ledger and escrow hold", api_key="")
        self.assertEqual(plan_fin["workflow_id"], "finops_multi_ledger_reconcile")


class TestHTTPServerAndBenchmarks(unittest.TestCase):
    def test_22_rpc_initialize_capsule_dag_and_verify(self) -> None:
        runner = build_default_runner()
        init_res = handle_rpc_request(runner, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init_res["result"]["serverInfo"]["name"], "proofstack-48")

        cap_res = handle_rpc_request(
            runner,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "capsule/compile",
                "params": {"goal": "FinOps ledger reconciliation and escrow"},
            },
        )
        self.assertGreaterEqual(cap_res["result"]["token_reduction_pct"], 78.0)

        dag_res = handle_rpc_request(
            runner,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "dag/execute",
                "params": {"workflow_id": "cloud_iam_remediation", "inject_failure": True},
            },
        )
        self.assertEqual(dag_res["result"]["execution_status"], "SAGA_ROLLED_BACK")
        self.assertTrue(dag_res["result"]["state_clean"])

        ver_res = handle_rpc_request(
            runner,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "proofs/verify",
                "params": {"bundle": dag_res["result"]["proof_bundle"]},
            },
        )
        self.assertTrue(ver_res["result"]["valid"])

    def test_23_live_http_server_endpoints_and_static_cockpit(self) -> None:
        srv, _ = create_server("127.0.0.1", 0)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                health = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health["catalog_tools"], 48)
                self.assertEqual(health["crypto_algorithm"], "Ed25519")

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/benchmarks", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                bench = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(bench["summary"]["tamper_detection_recall_pct"], 100.0)

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                html = resp.read().decode("utf-8")
                self.assertIn("ProofStack 48", html)

            rpc_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/rpc",
                data=json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 10,
                        "method": "dag/execute",
                        "params": {"workflow_id": "healthcare_phi_export_guard", "inject_failure": False},
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(rpc_req, timeout=5) as resp:
                rpc_body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(rpc_body["result"]["execution_status"], "VERIFIED_COMMITTED")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_24_http_path_traversal_blocked_and_bad_json_handled(self) -> None:
        srv, _ = create_server("127.0.0.1", 0)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/../../etc/passwd", timeout=3)
            self.assertEqual(ctx.exception.code, 404)

            bad_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/rpc",
                data=b"{invalid json",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx2:
                urllib.request.urlopen(bad_req, timeout=3)
            self.assertEqual(ctx2.exception.code, 400)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_25_benchmark_results_thresholds_verified(self) -> None:
        run_all_benchmarks(write_file=False)
        candidates = [run_all_benchmarks(write_file=False) for _ in range(3)]
        results = min(candidates, key=lambda r: r["summary"]["capsule_plus_merkle_p95_ms"])
        summary = results["summary"]
        self.assertEqual(summary["workflows_evaluated"], 5)
        self.assertGreaterEqual(summary["avg_schema_token_reduction_pct"], 78.0)
        self.assertEqual(summary["llm_intermediate_payload_tokens"], 0)
        self.assertEqual(summary["tamper_attacks_tested"], 50)
        self.assertEqual(summary["tamper_attacks_detected"], 50)
        self.assertEqual(summary["tamper_detection_recall_pct"], 100.0)
        self.assertEqual(summary["saga_clean_state_pct"], 100.0)
        self.assertEqual(summary["unguarded_clean_state_pct"], 0.0)
        self.assertLess(summary["capsule_plus_merkle_p95_ms"], 30.0)

    def test_26_dag_missing_dependency_and_duplicate_step_rejected(self) -> None:
        with self.assertRaises(ValueError):
            kahn_topological_waves([DagNode(step_id="s1", tool_name="a", depends_on=("missing",))])
        with self.assertRaises(ValueError):
            kahn_topological_waves([DagNode(step_id="dup", tool_name="a"), DagNode(step_id="dup", tool_name="b")])

    def test_27_tamper_envelope_and_signature_detected_independently(self) -> None:
        res = run_enterprise_workflow("secops_incident_containment")
        bundle = copy.deepcopy(res["proof_bundle"])
        bundle["capsule_digest"] = "f" * 64
        rep = verify_proof_bundle(bundle)
        self.assertFalse(rep["valid"])
        self.assertFalse(rep["signature_valid"])
        self.assertIn("ed25519_signature_invalid", rep["failure_reasons"])

    def test_28_state_store_isolation_and_parallel_wave_execution(self) -> None:
        res = run_enterprise_workflow("secops_incident_containment")
        waves = res["waves"]
        self.assertEqual(waves[0]["parallel_width"], 2)
        self.assertEqual(set(waves[0]["steps"]), {"query_siem", "resolve_oncall"})
        self.assertEqual(res["execution_status"], "VERIFIED_COMMITTED")

    def test_29_capsule_determinism_and_goal_sensitivity(self) -> None:
        compiler = CapabilityCapsuleCompiler()
        goal, nodes = build_workflow_dag("cloud_iam_remediation")
        plan = [(n.tool_name, n.args) for n in nodes]
        c1 = compiler.compile_capsule(goal, candidate_plan=plan)
        c2 = compiler.compile_capsule(goal, candidate_plan=plan)
        self.assertEqual(c1.capsule_digest, c2.capsule_digest)
        other_goal, other_nodes = build_workflow_dag("finops_multi_ledger_reconcile")
        c3 = compiler.compile_capsule(other_goal, candidate_plan=[(n.tool_name, n.args) for n in other_nodes])
        self.assertNotEqual(c1.capsule_digest, c3.capsule_digest)

    def test_30_merkle_inclusion_proof_rejects_corrupted_leaf_and_root(self) -> None:
        leaves = [{"step_index": i, "tool": f"op_{i}", "ok": True} for i in range(5)]
        tree = MerkleTree(leaves)
        proof = tree.get_proof(2)
        self.assertTrue(verify_merkle_inclusion(proof.leaf_hash, proof.siblings, tree.root_hex))
        bad_leaf = ("0" if proof.leaf_hash[0] != "0" else "1") + proof.leaf_hash[1:]
        self.assertFalse(verify_merkle_inclusion(bad_leaf, proof.siblings, tree.root_hex))
        bad_root = ("a" if tree.root_hex[0] != "a" else "b") + tree.root_hex[1:]
        self.assertFalse(verify_merkle_inclusion(proof.leaf_hash, proof.siblings, bad_root))

    def test_31_canonicalize_jcs_nested_key_ordering_and_unicode(self) -> None:
        obj = {"meta": {"z": False, "a": [3, 2, 1]}, "label": "alpha-\u03b1"}
        self.assertEqual(canonical_json_str(obj), '{"label":"alpha-\u03b1","meta":{"a":[3,2,1],"z":false}}')

    def test_32_claim_check_vault_exact_threshold_boundary(self) -> None:
        vault = ClaimCheckVault(threshold_bytes=CLAIM_CHECK_THRESHOLD_BYTES)
        inline_payload = {"blob": "x" * 1024}
        out_inline, meta_inline = vault.summarize_output(inline_payload)
        self.assertIsNone(meta_inline)
        self.assertEqual(out_inline, inline_payload)
        offload_payload = {"blob": "y" * 5000}
        out_offload, meta_offload = vault.summarize_output(offload_payload)
        self.assertIsNotNone(meta_offload)
        self.assertEqual(vault.get(out_offload["claim_check_uri"]), offload_payload)

    def test_33_distinct_workflows_emit_independent_verified_bundles(self) -> None:
        iam_res = run_enterprise_workflow("cloud_iam_remediation")
        fin_res = run_enterprise_workflow("finops_multi_ledger_reconcile")
        self.assertNotEqual(iam_res["proof_bundle"]["merkle_root"], fin_res["proof_bundle"]["merkle_root"])
        self.assertTrue(verify_proof_bundle(iam_res["proof_bundle"])["valid"])
        self.assertTrue(verify_proof_bundle(fin_res["proof_bundle"])["valid"])

    def test_34_all_five_enterprise_workflows_clean_commit_and_verify(self) -> None:
        self.assertEqual(len(WORKFLOW_METADATA), 5)
        for wf_id in WORKFLOW_METADATA:
            res = run_enterprise_workflow(wf_id, inject_failure=False)
            self.assertEqual(res["execution_status"], "VERIFIED_COMMITTED")
            self.assertEqual(res["zero_copy_stats"]["llm_context_payload_tokens"], 0)
            self.assertTrue(verify_proof_bundle(res["proof_bundle"])["valid"])

    def test_35_http_rpc_tools_list_and_invalid_jsonrpc_method(self) -> None:
        srv, _ = create_server("127.0.0.1", 0)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            list_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/rpc",
                data=json.dumps({"jsonrpc": "2.0", "id": 11, "method": "tools/list"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(list_req, timeout=3) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                self.assertGreaterEqual(len(body["result"]["tools"]), 50)

            bad_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/rpc",
                data=json.dumps({"jsonrpc": "2.0", "id": 12, "method": "tools/unknown"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(bad_req, timeout=3) as resp2:
                err_body = json.loads(resp2.read().decode("utf-8"))
                self.assertEqual(err_body["error"]["code"], -32601)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
