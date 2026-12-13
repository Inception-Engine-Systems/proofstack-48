"""Standalone MCP JSON-RPC 2.0, REST API, and Static Cockpit Server for ProofStack 48."""

from __future__ import annotations

import argparse
import hashlib
import json
import mimetypes
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from agent_pipeline import (
    WORKFLOW_METADATA,
    DagNode,
    ProofStackRunner,
    ToolSpec,
    build_workflow_dag,
    register_enterprise_tools,
)
from capsule_router import (
    ENTERPRISE_DOMAINS,
    ENTERPRISE_TOOL_CATALOG,
    CapabilityCapsuleCompiler,
    compute_flat_catalog_metrics,
)
from crypto_proofs import ProofSigner, canonicalize_jcs, seal_proof_bundle, sha256_hex, verify_proof_bundle
from gemini_bridge import plan_enterprise_dag

REPO_ROOT = Path(__file__).resolve().parent
BENCHMARKS_PATH = REPO_ROOT / "benchmarks" / "benchmark_results.json"


def build_default_runner(signer: ProofSigner | None = None) -> ProofStackRunner:
    """Create a ProofStackRunner populated with legacy helpers + all 48 enterprise tools."""
    runner = ProofStackRunner(max_steps=16, signer=signer)
    runner.register_tool(
        ToolSpec(
            name="verify_json_schema",
            description="Validate required keys in a structured JSON payload.",
            required_args=("payload", "required_keys"),
            handler=lambda a: {
                "valid": all(k in a["payload"] for k in a["required_keys"]),
                "missing": [k for k in a["required_keys"] if k not in a["payload"]],
            },
            domain="core",
        )
    )
    runner.register_tool(
        ToolSpec(
            name="compute_sha256_manifest",
            description="Compute deterministic SHA-256 digest of structured fields.",
            required_args=("fields",),
            handler=lambda a: {
                "sha256": hashlib.sha256(
                    json.dumps(a["fields"], sort_keys=True, separators=(",", ":")).encode("utf-8")
                ).hexdigest()
            },
            domain="core",
        )
    )
    register_enterprise_tools(runner)
    return runner


def _rpc_error(rpc_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}}


def _parse_custom_nodes(raw_nodes: list[dict[str, Any]]) -> list[DagNode]:
    parsed: list[DagNode] = []
    for item in raw_nodes:
        parsed.append(
            DagNode(
                step_id=str(item["step_id"]),
                tool_name=str(item["tool_name"]),
                args=dict(item.get("args") or {}),
                depends_on=tuple(item.get("depends_on") or ()),
                post_conditions=tuple(item.get("post_conditions") or ()),
            )
        )
    return parsed


def handle_rpc_request(runner: ProofStackRunner, req: dict[str, Any]) -> dict[str, Any]:
    """Dispatch JSON-RPC 2.0 MCP and ProofStack 48 protocol requests."""
    if not isinstance(req, dict):
        return _rpc_error(None, -32600, "Invalid Request: expected JSON object")

    rpc_id = req.get("id")
    method = str(req.get("method", ""))
    params = req.get("params") or {}
    if not isinstance(params, dict):
        return _rpc_error(rpc_id, -32602, "Invalid params: expected JSON object")

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "protocolVersion": "2025-03-26",
                "serverInfo": {"name": "proofstack-48", "version": "2.0.0"},
                "capabilities": {
                    "tools": {"listChanged": False},
                    "capsules": {"bipartiteAstSlicing": True, "catalogSize": len(ENTERPRISE_TOOL_CATALOG)},
                    "proofs": {"merkle": "SHA-256", "canonicalization": "RFC-8785", "signature": runner.signer.algorithm},
                    "saga": {"reverseTopologicalCompensation": True},
                },
            },
        }

    if method == "tools/list":
        domain_filter = params.get("domain")
        tools = runner.list_tools()
        if domain_filter:
            tools = [t for t in tools if t.get("domain") == domain_filter]
        return {"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": tools, "count": len(tools)}}

    if method == "tools/call":
        name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        if not name:
            return _rpc_error(rpc_id, -32602, "Missing required param: name")
        try:
            receipt = runner.execute_task(
                task_id=f"rpc-{name}",
                actions=[(name, arguments)],
                verifier=lambda tr: [f"{name}_executed"] if tr and tr[0].get("output") is not None else [],
            )
            leaf = {
                "step_index": 0,
                "step_id": "rpc_call_0",
                "wave": 0,
                "phase": "forward",
                "tool": name,
                "args": arguments,
                "output": receipt.tool_trace[0]["output"],
                "args_sha256": sha256_hex(canonicalize_jcs(arguments)),
                "output_sha256": sha256_hex(canonicalize_jcs(receipt.tool_trace[0]["output"])),
                "status": "EXECUTED",
            }
            bundle = seal_proof_bundle(
                task_id=f"rpc-{name}",
                workflow_id="single_tool_rpc",
                capsule_digest=sha256_hex(name.encode("utf-8")),
                execution_status="VERIFIED_COMMITTED",
                leaves=[leaf],
                assertions_passed=receipt.assertions_passed,
                signer=runner.signer,
            )
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "output": receipt.tool_trace[0]["output"],
                    "proof_digest_sha256": receipt.digest_sha256,
                    "verified": receipt.verify_integrity(),
                    "proof_bundle": bundle,
                },
            }
        except KeyError as exc:
            return _rpc_error(rpc_id, -32602, str(exc))
        except ValueError as exc:
            return _rpc_error(rpc_id, -32602, str(exc))
        except Exception as exc:
            return _rpc_error(rpc_id, -32000, str(exc))

    if method == "capsule/compile":
        goal = str(params.get("goal", ""))
        if not goal.strip():
            return _rpc_error(rpc_id, -32602, "Missing required param: goal")
        try:
            max_tools = int(params.get("max_tools", 6))
            domain_hint = params.get("domain_hint")
            strict_ro = bool(params.get("strict_read_only", False))
            cap = runner.compiler.compile_capsule(
                goal,
                max_tools=max_tools,
                domain_hint=domain_hint,
                strict_read_only=strict_ro,
            )
            return {"jsonrpc": "2.0", "id": rpc_id, "result": cap.to_dict()}
        except Exception as exc:
            return _rpc_error(rpc_id, -32602, str(exc))

    if method == "dag/execute":
        workflow_id = params.get("workflow_id")
        inject_failure = bool(params.get("inject_failure", False))
        enable_saga = bool(params.get("enable_saga_rollback", True))
        strict_capsule = bool(params.get("strict_capsule", True))
        task_id = str(params.get("task_id") or f"dag-{workflow_id or 'custom'}")
        try:
            # Execute against a clean isolated runner sharing the server's signer key so state baseline is fresh
            isolated_runner = build_default_runner(signer=runner.signer)
            if workflow_id:
                goal, nodes = build_workflow_dag(str(workflow_id), inject_failure=inject_failure)
            elif "nodes" in params:
                goal = str(params.get("goal") or "Custom ProofStack DAG execution")
                nodes = _parse_custom_nodes(params["nodes"])
                workflow_id = "custom_dag"
            else:
                return _rpc_error(rpc_id, -32602, "Provide either workflow_id or nodes")

            res = isolated_runner.execute_dag(
                task_id=task_id,
                workflow_id=str(workflow_id),
                goal=goal,
                nodes=nodes,
                strict_capsule=strict_capsule,
                enable_saga_rollback=enable_saga,
            )
            return {"jsonrpc": "2.0", "id": rpc_id, "result": res}
        except KeyError as exc:
            return _rpc_error(rpc_id, -32602, str(exc))
        except Exception as exc:
            return _rpc_error(rpc_id, -32000, str(exc))

    if method == "proofs/verify":
        bundle = params.get("bundle") or params.get("proof_bundle")
        if not isinstance(bundle, dict):
            return _rpc_error(rpc_id, -32602, "Missing required object param: bundle")
        return {"jsonrpc": "2.0", "id": rpc_id, "result": verify_proof_bundle(bundle)}

    if method == "workflow/plan":
        goal = str(params.get("goal", ""))
        if not goal.strip():
            return _rpc_error(rpc_id, -32602, "Missing required param: goal")
        try:
            plan = plan_enterprise_dag(
                goal,
                workflow_hint=params.get("workflow_hint"),
                inject_failure=bool(params.get("inject_failure", False)),
            )
            return {"jsonrpc": "2.0", "id": rpc_id, "result": plan}
        except Exception as exc:
            return _rpc_error(rpc_id, -32602, str(exc))

    return _rpc_error(rpc_id, -32601, f"Method not found: {method}")


def load_or_build_benchmarks() -> dict[str, Any]:
    """Load persisted benchmark_results.json or compute live if missing."""
    if BENCHMARKS_PATH.is_file():
        return json.loads(BENCHMARKS_PATH.read_text(encoding="utf-8"))
    from benchmarks.run_benchmarks import run_all_benchmarks

    return run_all_benchmarks(write_file=False)


def _safe_static_path(request_path: str) -> Path | None:
    clean = urlparse(request_path).path
    if clean in ("", "/"):
        candidate = REPO_ROOT / "web" / "index.html"
        return candidate if candidate.is_file() else (REPO_ROOT / "index.html")
    rel = clean.lstrip("/")
    if any(part.startswith(".") for part in Path(rel).parts):
        return None
    # Direct route convenience for /index.html -> prefer web/index.html if root redirects
    candidate = (REPO_ROOT / rel).resolve()
    try:
        candidate.relative_to(REPO_ROOT.resolve())
    except ValueError:
        return None
    if candidate.is_file():
        return candidate
    web_candidate = (REPO_ROOT / "web" / rel).resolve()
    try:
        web_candidate.relative_to(REPO_ROOT.resolve())
    except ValueError:
        return None
    return web_candidate if web_candidate.is_file() else None


def make_http_handler(runner: ProofStackRunner) -> type[BaseHTTPRequestHandler]:
    """Create a thread-safe HTTPRequestHandler bound to a ProofStackRunner instance."""

    class ProofStackHandler(BaseHTTPRequestHandler):
        def _send_cors_headers(self) -> None:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")

        def _send_json(self, status_code: int, payload: Any) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status_code)
            self._send_cors_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self._send_cors_headers()
            self.end_headers()

        def do_GET(self) -> None:
            parsed = urlparse(self.path).path
            if parsed == "/healthz":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "service": "proofstack-48",
                        "version": "2.0.0",
                        "catalog_tools": len(ENTERPRISE_TOOL_CATALOG),
                        "domains": list(ENTERPRISE_DOMAINS),
                        "crypto_algorithm": runner.signer.algorithm,
                    },
                )
                return

            if parsed == "/api/benchmarks":
                self._send_json(200, load_or_build_benchmarks())
                return

            if parsed == "/api/catalog":
                self._send_json(
                    200,
                    {
                        "flat_metrics": compute_flat_catalog_metrics(),
                        "domains": list(ENTERPRISE_DOMAINS),
                        "tools": [t.to_mcp_schema() for t in ENTERPRISE_TOOL_CATALOG],
                    },
                )
                return

            if parsed == "/api/workflows":
                workflows = []
                for wf_id, meta in WORKFLOW_METADATA.items():
                    goal, nodes = build_workflow_dag(wf_id, inject_failure=False)
                    workflows.append(
                        {
                            "workflow_id": wf_id,
                            "title": meta["title"],
                            "domain": meta["domain"],
                            "goal": goal,
                            "step_count": len(nodes),
                            "steps": [
                                {"step_id": n.step_id, "tool_name": n.tool_name, "depends_on": list(n.depends_on)}
                                for n in nodes
                            ],
                        }
                    )
                self._send_json(200, {"workflows": workflows})
                return

            static_file = _safe_static_path(self.path)
            if static_file is not None:
                self._serve_static_file(static_file, head_only=False)
                return

            self._send_json(404, {"error": f"Not found: {parsed}"})

        def do_HEAD(self) -> None:
            parsed = urlparse(self.path).path
            if parsed in ("/healthz", "/api/benchmarks", "/api/catalog", "/api/workflows"):
                self.send_response(200)
                self._send_cors_headers()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                return
            static_file = _safe_static_path(self.path)
            if static_file is not None:
                self._serve_static_file(static_file, head_only=True)
                return
            self.send_response(404)
            self.end_headers()

        def _serve_static_file(self, static_file: Path, *, head_only: bool) -> None:
            mime, _ = mimetypes.guess_type(str(static_file))
            total = static_file.stat().st_size
            range_hdr = self.headers.get("Range", "")
            start, end, status = 0, total - 1, 200
            if range_hdr.startswith("bytes=") and total > 0:
                spec = range_hdr[6:].split(",", 1)[0].strip()
                if "-" in spec:
                    s_part, e_part = spec.split("-", 1)
                    try:
                        if s_part == "":
                            suffix = int(e_part)
                            start = max(0, total - suffix)
                        else:
                            start = int(s_part)
                            if e_part:
                                end = min(total - 1, int(e_part))
                        if 0 <= start <= end < total:
                            status = 206
                        else:
                            start, end = 0, total - 1
                    except ValueError:
                        start, end = 0, total - 1
            length = (end - start + 1) if total > 0 else 0
            self.send_response(status)
            self._send_cors_headers()
            self.send_header("Content-Type", mime or "application/octet-stream")
            self.send_header("Accept-Ranges", "bytes")
            if status == 206:
                self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Content-Length", str(length))
            self.end_headers()
            if not head_only and length > 0:
                with static_file.open("rb") as fh:
                    fh.seek(start)
                    self.wfile.write(fh.read(length))

        def do_POST(self) -> None:
            parsed = urlparse(self.path).path
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            try:
                body = json.loads(raw_body)
            except json.JSONDecodeError as exc:
                self._send_json(400, _rpc_error(None, -32700, f"Parse error: {exc}"))
                return

            rest_to_rpc = {
                "/api/capsule/compile": "capsule/compile",
                "/api/dag/execute": "dag/execute",
                "/api/proofs/verify": "proofs/verify",
                "/api/plan": "workflow/plan",
            }
            if parsed in rest_to_rpc:
                rpc_req = {"jsonrpc": "2.0", "id": 1, "method": rest_to_rpc[parsed], "params": body}
                out = handle_rpc_request(runner, rpc_req)
                status = 200 if "result" in out else 400
                self._send_json(status, out.get("result", out))
                return

            if parsed in ("/rpc", "/"):
                out = handle_rpc_request(runner, body)
                self._send_json(200, out)
                return

            self._send_json(404, {"error": f"Unsupported POST route: {parsed}"})

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    return ProofStackHandler


def create_server(host: str = "127.0.0.1", port: int = 8765) -> tuple[ThreadingHTTPServer, ProofStackRunner]:
    """Instantiate a ProofStack 48 HTTP + JSON-RPC server."""
    runner = build_default_runner()
    server = ThreadingHTTPServer((host, port), make_http_handler(runner))
    return server, runner


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ProofStack 48 MCP JSON-RPC & Interactive Cockpit Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8765")), help="Port (default 8765)")
    parser.add_argument("--selftest", action="store_true", help="Run JSON-RPC initialize + tools/list smoke check")
    args = parser.parse_args()

    if args.selftest:
        default_runner = build_default_runner()
        init_resp = handle_rpc_request(default_runner, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        list_resp = handle_rpc_request(default_runner, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        print(
            json.dumps(
                {
                    "server": init_resp["result"]["serverInfo"],
                    "tool_count": list_resp["result"]["count"],
                    "crypto_algorithm": default_runner.signer.algorithm,
                }
            )
        )
        sys.exit(0)

    srv, _ = create_server(host=args.host, port=args.port)
    print(f"ProofStack 48 serving cockpit & MCP JSON-RPC at http://{args.host}:{args.port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()
