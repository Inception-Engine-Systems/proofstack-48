"""Clean-room Gemini (`google-genai` / REST) & Offline Deterministic DAG Planner for ProofStack 48."""

from __future__ import annotations

import json
import os
import urllib.request
from typing import Any

from agent_pipeline import WORKFLOW_METADATA, build_workflow_dag
from capsule_router import CapabilityCapsuleCompiler

try:
    from google import genai  # type: ignore[import-not-found]
    from google.genai import types as genai_types  # type: ignore[import-not-found]

    _HAS_GOOGLE_GENAI = True
except ImportError:  # pragma: no cover - optional dependency
    genai = None  # type: ignore[assignment]
    genai_types = None  # type: ignore[assignment]
    _HAS_GOOGLE_GENAI = False


SAMPLE_PRESET_PLANS: dict[str, list[tuple[str, dict[str, Any]]]] = {
    "invoice_audit": [
        (
            "verify_json_schema",
            {
                "payload": {"invoice_id": "INV-2026-884", "amount_usd": 1420.0, "currency": "USD"},
                "required_keys": ["invoice_id", "amount_usd", "currency"],
            },
        ),
        (
            "compute_sha256_manifest",
            {
                "fields": {"invoice_id": "INV-2026-884", "amount_usd": 1420.0, "approved": True},
            },
        ),
    ],
    "release_manifest": [
        (
            "verify_json_schema",
            {
                "payload": {"release_tag": "v1.4.0", "artifact_sha": "9f86d081884c7d65", "sbom_ready": True},
                "required_keys": ["release_tag", "artifact_sha", "sbom_ready"],
            },
        ),
        (
            "compute_sha256_manifest",
            {
                "fields": {"release_tag": "v1.4.0", "artifact_sha": "9f86d081884c7d65"},
            },
        ),
    ],
}

_WORKFLOW_KEYWORDS: dict[str, tuple[str, ...]] = {
    "cloud_iam_remediation": ("iam", "role", "privilege", "policy", "cloudtrail", "session", "sts"),
    "healthcare_phi_export_guard": ("phi", "hipaa", "fhir", "patient", "clinical", "baa", "redact", "export"),
    "finops_multi_ledger_reconcile": ("finops", "ledger", "gl", "escrow", "reconcile", "settlement", "sox", "journal"),
    "secops_incident_containment": ("secops", "siem", "ioc", "quarantine", "pod", "kms", "incident", "containment"),
    "ci_signed_release_gate": ("ci", "git", "sbom", "release", "canary", "artifact", "commit", "deploy"),
}


def _match_workflow_id(goal: str, workflow_hint: str | None = None) -> str:
    if workflow_hint and workflow_hint in WORKFLOW_METADATA:
        return workflow_hint
    low = goal.lower()
    best_wf = "cloud_iam_remediation"
    best_score = -1
    for wf_id, kws in _WORKFLOW_KEYWORDS.items():
        score = sum(1 for kw in kws if kw in low)
        if score > best_score:
            best_score = score
            best_wf = wf_id
    return best_wf


def _call_gemini_json(prompt: str, api_key: str) -> str | None:
    """Call Gemini 2.5 Flash via google-genai SDK when present, else clean REST HTTPS."""
    if _HAS_GOOGLE_GENAI and genai is not None:
        try:
            client = genai.Client(api_key=api_key)
            resp = client.models.generate_content(
                model="gemini-2.5-flash",
                contents=prompt,
                config=genai_types.GenerateContentConfig(
                    response_mime_type="application/json",
                    temperature=0.0,
                ),
            )
            return getattr(resp, "text", None)
        except Exception:
            return None

    url = (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        f"gemini-2.5-flash:generateContent?key={api_key}"
    )
    req = urllib.request.Request(
        url,
        data=json.dumps(
            {
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"responseMimeType": "application/json", "temperature": 0.0},
            }
        ).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return (
                body.get("candidates", [{}])[0]
                .get("content", {})
                .get("parts", [{}])[0]
                .get("text", "")
            )
    except Exception:
        return None


def plan_verifiable_workflow(goal: str, preset: str = "invoice_audit", api_key: str | None = None) -> dict[str, Any]:
    """Synthesize a bounded Reason -> Connect -> Act -> Prove plan with deterministic fallback."""
    clean_goal = (goal or "").strip()
    if not clean_goal:
        raise ValueError("Workflow goal must be non-empty")

    resolved_key = (api_key or os.environ.get("GEMINI_API_KEY", "")).strip()
    if resolved_key:
        prompt = (
            "Return JSON with key 'preset' set to 'invoice_audit' or 'release_manifest' "
            f"for this workflow goal: {clean_goal}"
        )
        txt = _call_gemini_json(prompt, resolved_key)
        if txt:
            if "release_manifest" in txt:
                preset = "release_manifest"
            return {
                "engine": "gemini-2.5-flash",
                "offline_fallback": False,
                "goal": clean_goal,
                "actions": SAMPLE_PRESET_PLANS.get(preset, SAMPLE_PRESET_PLANS["invoice_audit"]),
            }

    chosen = "release_manifest" if "release" in clean_goal.lower() or preset == "release_manifest" else "invoice_audit"
    return {
        "engine": "deterministic-local-planner (Gemini / Web LanguageModel compatible, no API key required)",
        "offline_fallback": True,
        "goal": clean_goal,
        "actions": SAMPLE_PRESET_PLANS[chosen],
    }


def plan_enterprise_dag(
    goal: str,
    workflow_hint: str | None = None,
    api_key: str | None = None,
    compiler: CapabilityCapsuleCompiler | None = None,
    inject_failure: bool = False,
) -> dict[str, Any]:
    """Compile a <5ms Capability Capsule and synthesize a multi-wave enterprise DAG plan."""
    clean_goal = (goal or "").strip()
    if not clean_goal:
        raise ValueError("Workflow goal must be non-empty")

    active_compiler = compiler or CapabilityCapsuleCompiler()
    resolved_key = (api_key or os.environ.get("GEMINI_API_KEY", "")).strip()
    engine = "deterministic-local-dag-planner (no API key required)"
    offline_fallback = True
    chosen_wf = _match_workflow_id(clean_goal, workflow_hint=workflow_hint)

    if resolved_key:
        wf_list = ", ".join(sorted(WORKFLOW_METADATA))
        prompt = (
            f"Select the best workflow_id from [{wf_list}] for goal: {clean_goal!r}. "
            'Return JSON {"workflow_id": "..."}'
        )
        txt = _call_gemini_json(prompt, resolved_key)
        if txt:
            try:
                parsed = json.loads(txt)
                candidate = parsed.get("workflow_id")
                if candidate in WORKFLOW_METADATA:
                    chosen_wf = candidate
                    engine = "gemini-2.5-flash"
                    offline_fallback = False
            except Exception:
                pass

    wf_goal, nodes = build_workflow_dag(chosen_wf, inject_failure=inject_failure)
    candidate_plan = [(n.tool_name, n.args) for n in nodes]
    capsule = active_compiler.compile_capsule(clean_goal, candidate_plan=candidate_plan)

    return {
        "engine": engine,
        "offline_fallback": offline_fallback,
        "goal": clean_goal,
        "workflow_id": chosen_wf,
        "workflow_title": WORKFLOW_METADATA[chosen_wf]["title"],
        "canonical_goal": wf_goal,
        "capsule": capsule.to_dict(),
        "nodes": [
            {
                "step_id": n.step_id,
                "tool_name": n.tool_name,
                "depends_on": list(n.depends_on),
                "args": n.args,
                "post_conditions": list(n.post_conditions),
            }
            for n in nodes
        ],
    }
