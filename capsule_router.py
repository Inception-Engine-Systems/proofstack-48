"""Bipartite Skill-Tool Capability Capsule Compiler for ProofStack 48.

Indexes a 48-tool enterprise MCP catalog across 8 operational domains and
compiles sub-5ms AST-sliced capability capsules containing only the minimal
bound tool schemas and deterministic guardrails required for a task.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any

_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]")
_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "for",
        "from",
        "in",
        "into",
        "is",
        "of",
        "on",
        "or",
        "the",
        "to",
        "with",
        "via",
    }
)


def estimate_schema_tokens(payload: Any) -> int:
    """Estimate BPE-equivalent token count for structured JSON schemas deterministically."""
    if isinstance(payload, str):
        raw = payload
    else:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    chunks = _TOKEN_RE.findall(raw)
    total = 0
    for chunk in chunks:
        if len(chunk) <= 4:
            total += 1
        else:
            total += (len(chunk) + 3) // 4
    return max(1, total)


@dataclass(frozen=True)
class EnterpriseToolDef:
    """Catalog metadata and JSON Schema for one enterprise MCP tool."""

    name: str
    domain: str
    description: str
    input_schema: dict[str, Any]
    capabilities: tuple[str, ...]
    keywords: tuple[str, ...]
    guardrails: tuple[str, ...] = ()
    mutating: bool = False
    risk_tier: str = "read"
    compensate_tool: str | None = None
    requires_tools: tuple[str, ...] = ()

    def to_mcp_schema(self, sliced_fields: tuple[str, ...] | None = None) -> dict[str, Any]:
        """Return full or AST-sliced MCP JSON Schema for context injection."""
        schema = self.input_schema
        if sliced_fields is not None:
            props = schema.get("properties", {})
            required = list(schema.get("required", []))
            keep = set(required) | set(sliced_fields)
            sliced_props = {k: v for k, v in props.items() if k in keep}
            schema = {
                "type": "object",
                "properties": sliced_props,
                "required": required,
                "additionalProperties": False,
            }
        return {
            "name": self.name,
            "domain": self.domain,
            "description": self.description,
            "mutating": self.mutating,
            "risk_tier": self.risk_tier,
            "inputSchema": schema,
        }


def _schema(
    props: dict[str, dict[str, Any]],
    required: list[str],
) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": props,
        "required": required,
        "additionalProperties": False,
    }


def _prop(ptype: str, desc: str, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"type": ptype, "description": desc}
    out.update(extra)
    return out


def _build_enterprise_catalog() -> tuple[EnterpriseToolDef, ...]:
    """Construct the canonical 48-tool enterprise MCP catalog (8 domains x 6 tools)."""
    tools: list[EnterpriseToolDef] = [
        # 1. Cloud IAM (6 tools)
        EnterpriseToolDef(
            name="iam_inspect_principal",
            domain="cloud_iam",
            description="Inspect cloud IAM principal permissions, trust policies, and effective blast radius.",
            input_schema=_schema(
                {
                    "account_id": _prop("string", "Target cloud account identifier", pattern="^[0-9]{12}$"),
                    "principal_arn": _prop("string", "IAM role or user ARN under audit"),
                    "include_cloudtrail_days": _prop("integer", "Lookback window in days", default=30),
                    "expand_inherited_groups": _prop("boolean", "Include transitive group bindings", default=True),
                    "region_scope": _prop("string", "Control plane partition", default="global"),
                },
                ["account_id", "principal_arn"],
            ),
            capabilities=("iam_read", "blast_radius_audit", "principal_inspection"),
            keywords=("iam", "role", "principal", "permissions", "privilege", "cloud", "access"),
            guardrails=("read_only_discovery", "emit_large_events_via_claim_check"),
        ),
        EnterpriseToolDef(
            name="iam_diff_policy_graph",
            domain="cloud_iam",
            description="Compute minimal least-privilege IAM policy AST diff from observed CloudTrail usage.",
            input_schema=_schema(
                {
                    "principal_arn": _prop("string", "Target IAM principal ARN"),
                    "observed_events_ref": _prop("string", "Zero-copy reference or claim-check handle to events"),
                    "retain_breakglass": _prop("boolean", "Preserve emergency breakglass actions", default=False),
                    "max_wildcard_depth": _prop("integer", "Maximum permitted action prefix depth", default=0),
                },
                ["principal_arn", "observed_events_ref"],
            ),
            capabilities=("iam_analysis", "least_privilege_diff"),
            keywords=("iam", "policy", "least", "privilege", "diff", "cloudtrail", "remediation"),
            guardrails=("zero_wildcard_admin", "zero_copy_input_ref"),
            requires_tools=("iam_inspect_principal",),
        ),
        EnterpriseToolDef(
            name="iam_stage_least_privilege_policy",
            domain="cloud_iam",
            description="Stage a versioned least-privilege IAM policy draft with automated dry-run simulation.",
            input_schema=_schema(
                {
                    "account_id": _prop("string", "Cloud account identifier"),
                    "policy_name": _prop("string", "Managed policy identifier"),
                    "policy_document": _prop("object", "Synthesized least-privilege IAM JSON document"),
                    "dry_run_mode": _prop("string", "Simulation mode", enum=["strict", "permissive"]),
                },
                ["account_id", "policy_name", "policy_document"],
            ),
            capabilities=("iam_stage", "policy_simulation"),
            keywords=("iam", "stage", "policy", "least", "privilege", "remediation"),
            guardrails=("reversible_staging", "deny_star_resource_mutation"),
            mutating=True,
            risk_tier="staged",
            compensate_tool="iam_rollback_policy_revision",
        ),
        EnterpriseToolDef(
            name="iam_apply_policy_revision",
            domain="cloud_iam",
            description="Attach or promote a staged least-privilege IAM policy revision to target principal.",
            input_schema=_schema(
                {
                    "account_id": _prop("string", "Cloud account identifier"),
                    "principal_arn": _prop("string", "Target principal ARN"),
                    "staged_revision_id": _prop("string", "Revision handle from staged draft"),
                    "require_zero_admin_escalation": _prop("boolean", "Enforce non-escalation invariant", default=True),
                    "change_ticket_id": _prop("string", "Audit change control reference", default="AUTO-PROOF"),
                },
                ["account_id", "principal_arn", "staged_revision_id"],
            ),
            capabilities=("iam_write", "policy_attachment", "remediation"),
            keywords=("iam", "apply", "attach", "policy", "remediation", "least", "privilege"),
            guardrails=("requires_compensate_handler", "non_escalation_assertion"),
            mutating=True,
            risk_tier="mutating",
            compensate_tool="iam_rollback_policy_revision",
            requires_tools=("iam_stage_least_privilege_policy",),
        ),
        EnterpriseToolDef(
            name="iam_rollback_policy_revision",
            domain="cloud_iam",
            description="Restore previous IAM policy revision and detach staged remediation version.",
            input_schema=_schema(
                {
                    "account_id": _prop("string", "Cloud account identifier"),
                    "principal_arn": _prop("string", "Target principal ARN"),
                    "previous_revision_id": _prop("string", "Prior policy version to restore"),
                    "reason": _prop("string", "Compensation audit reason"),
                },
                ["account_id", "principal_arn", "previous_revision_id"],
            ),
            capabilities=("iam_compensate", "policy_rollback"),
            keywords=("iam", "rollback", "compensate", "restore", "revert"),
            guardrails=("idempotent_compensation",),
            mutating=True,
            risk_tier="compensate",
        ),
        EnterpriseToolDef(
            name="iam_revoke_session_tokens",
            domain="cloud_iam",
            description="Revoke active STS temporary credentials issued prior to policy tightening.",
            input_schema=_schema(
                {
                    "account_id": _prop("string", "Cloud account identifier"),
                    "principal_arn": _prop("string", "Principal whose prior sessions must expire"),
                    "revoke_before_iso": _prop("string", "ISO-8601 cutoff timestamp"),
                    "notify_owner": _prop("boolean", "Emit owner notice", default=False),
                },
                ["account_id", "principal_arn", "revoke_before_iso"],
            ),
            capabilities=("iam_session_control", "token_revocation"),
            keywords=("iam", "revoke", "session", "sts", "token", "remediation"),
            guardrails=("requires_prior_policy_apply",),
            mutating=True,
            risk_tier="mutating",
            compensate_tool="iam_rollback_policy_revision",
        ),
        # 2. Healthcare PHI (6 tools)
        EnterpriseToolDef(
            name="phi_scan_fhir_bundle",
            domain="healthcare_phi",
            description="Scan an exported FHIR R4 clinical bundle and index HIPAA Safe Harbor identifiers.",
            input_schema=_schema(
                {
                    "bundle_id": _prop("string", "FHIR export batch identifier"),
                    "facility_code": _prop("string", "Origin clinical facility ID"),
                    "include_raw_records": _prop("boolean", "Return full batch via claim-check handle", default=True),
                    "fhir_version": _prop("string", "FHIR specification release", default="R4"),
                },
                ["bundle_id", "facility_code"],
            ),
            capabilities=("phi_discovery", "fhir_inspection"),
            keywords=("phi", "hipaa", "fhir", "patient", "healthcare", "clinical", "export"),
            guardrails=("claim_check_over_4kb", "no_raw_phi_in_prompt"),
        ),
        EnterpriseToolDef(
            name="phi_classify_hipaa_fields",
            domain="healthcare_phi",
            description="Classify detected clinical attributes into HIPAA 18 Safe Harbor sensitivity classes.",
            input_schema=_schema(
                {
                    "bundle_ref": _prop("string", "Zero-copy handle to scanned FHIR bundle"),
                    "jurisdiction": _prop("string", "Compliance framework", enum=["HIPAA_SAFE_HARBOR", "GDPR_HEALTH"]),
                    "strict_ssn_check": _prop("boolean", "Fail export if unmasked SSN pattern survives", default=True),
                },
                ["bundle_ref", "jurisdiction"],
            ),
            capabilities=("phi_classification", "hipaa_policy"),
            keywords=("phi", "hipaa", "classify", "ssn", "redaction", "healthcare", "guard"),
            guardrails=("zero_copy_input_ref", "enforce_safe_harbor_18"),
            requires_tools=("phi_scan_fhir_bundle",),
        ),
        EnterpriseToolDef(
            name="phi_validate_baa_consent",
            domain="healthcare_phi",
            description="Verify recipient Business Associate Agreement (BAA) and patient consent scope.",
            input_schema=_schema(
                {
                    "recipient_org": _prop("string", "Downstream analytics partner identifier"),
                    "purpose_of_use": _prop("string", "Authorized HIPAA purpose", enum=["RESEARCH", "QUALITY", "PAYMENT"]),
                    "bundle_id": _prop("string", "Export batch ID"),
                },
                ["recipient_org", "purpose_of_use", "bundle_id"],
            ),
            capabilities=("phi_governance", "baa_verification"),
            keywords=("phi", "baa", "consent", "hipaa", "healthcare", "export", "compliance"),
            guardrails=("deny_unverified_recipient",),
        ),
        EnterpriseToolDef(
            name="phi_redact_export_payload",
            domain="healthcare_phi",
            description="Apply deterministic HMAC tokenization and Safe Harbor redaction to FHIR records.",
            input_schema=_schema(
                {
                    "bundle_ref": _prop("string", "Zero-copy reference to scanned FHIR payload"),
                    "classification_ref": _prop("string", "Reference to HIPAA classification manifest"),
                    "redaction_profile": _prop("string", "Masking level", enum=["SAFE_HARBOR", "LIMITED_DATASET"]),
                    "retain_deid_link": _prop("boolean", "Generate reversible vault key", default=False),
                },
                ["bundle_ref", "classification_ref", "redaction_profile"],
            ),
            capabilities=("phi_redaction", "deidentification"),
            keywords=("phi", "redact", "mask", "tokenize", "hipaa", "export", "healthcare"),
            guardrails=("requires_compensate_handler", "zero_unmasked_identifiers"),
            mutating=True,
            risk_tier="mutating",
            compensate_tool="phi_purge_staged_export",
        ),
        EnterpriseToolDef(
            name="phi_stage_encrypted_export",
            domain="healthcare_phi",
            description="Write redacted clinical dataset into isolated recipient transfer staging zone.",
            input_schema=_schema(
                {
                    "redacted_ref": _prop("string", "Zero-copy handle to redacted payload"),
                    "recipient_org": _prop("string", "Verified recipient organization"),
                    "kms_key_alias": _prop("string", "Customer-managed encryption key alias"),
                    "ttl_hours": _prop("integer", "Staging retention window", default=24),
                },
                ["redacted_ref", "recipient_org", "kms_key_alias"],
            ),
            capabilities=("phi_export_stage", "encrypted_transfer"),
            keywords=("phi", "export", "stage", "encrypted", "healthcare", "guard"),
            guardrails=("require_redaction_pass", "requires_compensate_handler"),
            mutating=True,
            risk_tier="mutating",
            compensate_tool="phi_purge_staged_export",
            requires_tools=("phi_redact_export_payload",),
        ),
        EnterpriseToolDef(
            name="phi_purge_staged_export",
            domain="healthcare_phi",
            description="Cryptographically shred staged PHI export artifact and revoke transfer grant.",
            input_schema=_schema(
                {
                    "staging_id": _prop("string", "Staged export identifier to purge"),
                    "reason": _prop("string", "Policy violation or rollback reason"),
                },
                ["staging_id"],
            ),
            capabilities=("phi_compensate", "export_purge"),
            keywords=("phi", "purge", "rollback", "delete", "compensate"),
            guardrails=("idempotent_compensation",),
            mutating=True,
            risk_tier="compensate",
        ),
        # 3. FinOps Ledger (6 tools)
        EnterpriseToolDef(
            name="finops_fetch_gl_entries",
            domain="finops_ledger",
            description="Extract multi-currency General Ledger and payment processor postings for a settlement window.",
            input_schema=_schema(
                {
                    "ledger_window": _prop("string", "Fiscal reconciliation period e.g. 2026-12-W2"),
                    "entity_codes": _prop("array", "Legal entity codes", items={"type": "string"}),
                    "currency": _prop("string", "Functional reporting currency", default="USD"),
                    "include_subledger_lines": _prop("boolean", "Emit full batch via claim-check", default=True),
                },
                ["ledger_window", "entity_codes"],
            ),
            capabilities=("finops_read", "gl_extraction"),
            keywords=("finops", "ledger", "gl", "reconcile", "settlement", "invoice", "accounting"),
            guardrails=("claim_check_over_4kb", "read_only_extraction"),
        ),
        EnterpriseToolDef(
            name="finops_match_settlement_batch",
            domain="finops_ledger",
            description="Run deterministic three-way match across GL entries, bank clearing, and invoice schedule.",
            input_schema=_schema(
                {
                    "gl_batch_ref": _prop("string", "Zero-copy handle to extracted GL lines"),
                    "tolerance_cents": _prop("integer", "Maximum allowable rounding delta in cents", default=50),
                    "fx_rate_source": _prop("string", "Reference FX rate table", default="ECB-DAILY"),
                },
                ["gl_batch_ref"],
            ),
            capabilities=("finops_matching", "variance_detection"),
            keywords=("finops", "match", "settlement", "ledger", "variance", "reconcile"),
            guardrails=("zero_copy_input_ref", "deterministic_decimal_math"),
            requires_tools=("finops_fetch_gl_entries",),
        ),
        EnterpriseToolDef(
            name="finops_reserve_escrow_hold",
            domain="finops_ledger",
            description="Place bounded clearing escrow hold for unmatched or disputed multi-ledger variances.",
            input_schema=_schema(
                {
                    "ledger_window": _prop("string", "Fiscal period"),
                    "amount_cents": _prop("integer", "Escrow hold amount in minor units"),
                    "currency": _prop("string", "ISO-4217 currency code"),
                    "hold_account": _prop("string", "Target clearing escrow account"),
                },
                ["ledger_window", "amount_cents", "currency", "hold_account"],
            ),
            capabilities=("finops_escrow", "funds_hold"),
            keywords=("finops", "escrow", "hold", "reserve", "settlement", "ledger"),
            guardrails=("requires_compensate_handler", "positive_minor_units"),
            mutating=True,
            risk_tier="mutating",
            compensate_tool="finops_release_escrow_hold",
        ),
        EnterpriseToolDef(
            name="finops_post_journal_adjustment",
            domain="finops_ledger",
            description="Post balanced double-entry reconciliation adjustment to target subsidiary ledger.",
            input_schema=_schema(
                {
                    "ledger_window": _prop("string", "Fiscal period"),
                    "debit_account": _prop("string", "Debit GL account code"),
                    "credit_account": _prop("string", "Credit GL account code"),
                    "amount_cents": _prop("integer", "Balanced posting amount in minor units"),
                    "batch_ref": _prop("string", "Zero-copy settlement match reference"),
                },
                ["ledger_window", "debit_account", "credit_account", "amount_cents"],
            ),
            capabilities=("finops_write", "journal_posting"),
            keywords=("finops", "journal", "post", "ledger", "adjustment", "reconcile", "settlement"),
            guardrails=("double_entry_balance_check", "requires_compensate_handler"),
            mutating=True,
            risk_tier="mutating",
            compensate_tool="finops_release_escrow_hold",
        ),
        EnterpriseToolDef(
            name="finops_close_reconciliation_window",
            domain="finops_ledger",
            description="Seal period reconciliation status and verify net variance remains inside SOX threshold.",
            input_schema=_schema(
                {
                    "ledger_window": _prop("string", "Fiscal period to close"),
                    "max_variance_cents": _prop("integer", "SOX materiality ceiling in cents", default=100),
                    "observed_variance_cents": _prop("integer", "Actual residual variance"),
                },
                ["ledger_window", "observed_variance_cents"],
            ),
            capabilities=("finops_close", "sox_gate"),
            keywords=("finops", "close", "reconcile", "sox", "settlement", "ledger"),
            guardrails=("sox_materiality_assertion",),
            mutating=True,
            risk_tier="mutating",
            compensate_tool="finops_release_escrow_hold",
        ),
        EnterpriseToolDef(
            name="finops_release_escrow_hold",
            domain="finops_ledger",
            description="Release escrow hold and emit counter-journal reversal when settlement gate fails.",
            input_schema=_schema(
                {
                    "hold_id": _prop("string", "Escrow or journal batch ID to reverse"),
                    "reason": _prop("string", "Rollback audit note"),
                },
                ["hold_id"],
            ),
            capabilities=("finops_compensate", "ledger_reversal"),
            keywords=("finops", "release", "reverse", "rollback", "compensate"),
            guardrails=("idempotent_compensation",),
            mutating=True,
            risk_tier="compensate",
        ),
        # 4. Git / CI (6 tools)
        EnterpriseToolDef(
            name="ci_fetch_commit_diff",
            domain="git_ci",
            description="Fetch commit diff, changed paths, and signed git tag metadata for release gate.",
            input_schema=_schema(
                {
                    "repo": _prop("string", "Repository slug"),
                    "base_ref": _prop("string", "Base commit or tag"),
                    "head_ref": _prop("string", "Candidate release commit"),
                    "include_patch": _prop("boolean", "Emit full patch via claim-check", default=True),
                },
                ["repo", "base_ref", "head_ref"],
            ),
            capabilities=("ci_read", "diff_inspection"),
            keywords=("git", "ci", "commit", "diff", "release", "build", "manifest"),
            guardrails=("claim_check_over_4kb",),
        ),
        EnterpriseToolDef(
            name="ci_verify_sbom_attestation",
            domain="git_ci",
            description="Verify CycloneDX/SPDX SBOM provenance and vulnerability SLA thresholds.",
            input_schema=_schema(
                {
                    "repo": _prop("string", "Repository slug"),
                    "head_ref": _prop("string", "Candidate release SHA"),
                    "diff_ref": _prop("string", "Zero-copy commit diff handle"),
                    "block_critical_cves": _prop("boolean", "Block on critical unpatched CVEs", default=True),
                },
                ["repo", "head_ref"],
            ),
            capabilities=("ci_sbom", "supply_chain_verify"),
            keywords=("ci", "sbom", "attestation", "release", "vulnerability", "supply"),
            guardrails=("block_unattested_artifacts",),
        ),
        EnterpriseToolDef(
            name="ci_create_release_branch",
            domain="git_ci",
            description="Create protected release staging branch from verified candidate commit.",
            input_schema=_schema(
                {
                    "repo": _prop("string", "Repository slug"),
                    "branch_name": _prop("string", "Release branch name"),
                    "source_sha": _prop("string", "Verified commit SHA"),
                },
                ["repo", "branch_name", "source_sha"],
            ),
            capabilities=("ci_branch", "release_staging"),
            keywords=("git", "ci", "branch", "release", "stage"),
            guardrails=("requires_compensate_handler",),
            mutating=True,
            risk_tier="mutating",
            compensate_tool="ci_delete_release_branch",
        ),
        EnterpriseToolDef(
            name="ci_publish_signed_artifact",
            domain="git_ci",
            description="Sign and publish release container/package artifact to immutable staging registry.",
            input_schema=_schema(
                {
                    "repo": _prop("string", "Repository slug"),
                    "artifact_tag": _prop("string", "Semver release tag"),
                    "sbom_digest": _prop("string", "Verified SBOM SHA-256"),
                },
                ["repo", "artifact_tag", "sbom_digest"],
            ),
            capabilities=("ci_publish", "artifact_signing"),
            keywords=("ci", "publish", "artifact", "signed", "release", "tag"),
            guardrails=("require_sbom_pass", "requires_compensate_handler"),
            mutating=True,
            risk_tier="mutating",
            compensate_tool="ci_delete_release_branch",
        ),
        EnterpriseToolDef(
            name="ci_promote_canary_stage",
            domain="git_ci",
            description="Promote signed release artifact to canary traffic ring and verify SLO health.",
            input_schema=_schema(
                {
                    "service": _prop("string", "Target microservice name"),
                    "artifact_tag": _prop("string", "Signed release tag"),
                    "canary_percent": _prop("integer", "Initial canary percentage", default=10),
                },
                ["service", "artifact_tag"],
            ),
            capabilities=("ci_deploy", "canary_promotion"),
            keywords=("ci", "promote", "canary", "deploy", "release"),
            guardrails=("requires_compensate_handler", "slo_health_assertion"),
            mutating=True,
            risk_tier="mutating",
            compensate_tool="ci_delete_release_branch",
        ),
        EnterpriseToolDef(
            name="ci_delete_release_branch",
            domain="git_ci",
            description="Delete failed release branch and demote unverified canary deployment.",
            input_schema=_schema(
                {
                    "repo": _prop("string", "Repository slug"),
                    "branch_name": _prop("string", "Release branch or tag to roll back"),
                },
                ["repo", "branch_name"],
            ),
            capabilities=("ci_compensate", "release_rollback"),
            keywords=("ci", "rollback", "delete", "branch", "compensate"),
            guardrails=("idempotent_compensation",),
            mutating=True,
            risk_tier="compensate",
        ),
        # 5. SecOps (6 tools)
        EnterpriseToolDef(
            name="sec_query_siem_alerts",
            domain="secops",
            description="Query high-severity SIEM detections and lateral movement indicators.",
            input_schema=_schema(
                {
                    "cluster_id": _prop("string", "Production cluster identifier"),
                    "severity_min": _prop("string", "Minimum severity", enum=["MEDIUM", "HIGH", "CRITICAL"]),
                    "window_minutes": _prop("integer", "Lookback minutes", default=60),
                },
                ["cluster_id", "severity_min"],
            ),
            capabilities=("sec_read", "siem_query"),
            keywords=("secops", "siem", "alert", "security", "incident", "threat"),
            guardrails=("claim_check_over_4kb",),
        ),
        EnterpriseToolDef(
            name="sec_correlate_ioc_graph",
            domain="secops",
            description="Correlate indicator-of-compromise graph across container workloads and KMS keys.",
            input_schema=_schema(
                {
                    "alerts_ref": _prop("string", "Zero-copy handle to SIEM alert payload"),
                    "include_process_tree": _prop("boolean", "Analyze process lineage", default=True),
                },
                ["alerts_ref"],
            ),
            capabilities=("sec_analysis", "ioc_correlation"),
            keywords=("secops", "ioc", "correlate", "security", "incident", "containment"),
            guardrails=("zero_copy_input_ref",),
            requires_tools=("sec_query_siem_alerts",),
        ),
        EnterpriseToolDef(
            name="sec_quarantine_workload_pod",
            domain="secops",
            description="Apply zero-egress network quarantine policy to compromised workload pod.",
            input_schema=_schema(
                {
                    "cluster_id": _prop("string", "Kubernetes cluster ID"),
                    "namespace": _prop("string", "Workload namespace"),
                    "pod_name": _prop("string", "Compromised pod name"),
                    "preserve_memory_dump": _prop("boolean", "Retain forensic state", default=True),
                },
                ["cluster_id", "namespace", "pod_name"],
            ),
            capabilities=("sec_contain", "pod_quarantine"),
            keywords=("secops", "quarantine", "pod", "contain", "incident", "security"),
            guardrails=("requires_compensate_handler",),
            mutating=True,
            risk_tier="mutating",
            compensate_tool="sec_lift_workload_quarantine",
        ),
        EnterpriseToolDef(
            name="sec_rotate_kms_key_alias",
            domain="secops",
            description="Rotate compromised workload KMS encryption key alias to fresh hardware-backed key.",
            input_schema=_schema(
                {
                    "key_alias": _prop("string", "KMS alias to rotate"),
                    "incident_id": _prop("string", "Security incident ticket ID"),
                    "grace_seconds": _prop("integer", "Dual-verify grace period", default=300),
                },
                ["key_alias", "incident_id"],
            ),
            capabilities=("sec_key_rotation", "kms_containment"),
            keywords=("secops", "rotate", "kms", "key", "incident", "security"),
            guardrails=("requires_compensate_handler",),
            mutating=True,
            risk_tier="mutating",
            compensate_tool="sec_lift_workload_quarantine",
        ),
        EnterpriseToolDef(
            name="sec_verify_cve_reachability",
            domain="secops",
            description="Verify call-graph reachability for flagged CVE inside containerized runtime.",
            input_schema=_schema(
                {
                    "image_digest": _prop("string", "OCI image SHA-256"),
                    "cve_id": _prop("string", "CVE identifier"),
                },
                ["image_digest", "cve_id"],
            ),
            capabilities=("sec_vuln", "reachability_analysis"),
            keywords=("secops", "cve", "reachability", "vulnerability", "security"),
            guardrails=("read_only_static_analysis",),
        ),
        EnterpriseToolDef(
            name="sec_lift_workload_quarantine",
            domain="secops",
            description="Remove quarantine network policy and restore prior pod/key binding on rollback.",
            input_schema=_schema(
                {
                    "quarantine_id": _prop("string", "Quarantine action ID to revert"),
                    "reason": _prop("string", "Rollback audit note"),
                },
                ["quarantine_id"],
            ),
            capabilities=("sec_compensate", "quarantine_revert"),
            keywords=("secops", "lift", "quarantine", "rollback", "compensate"),
            guardrails=("idempotent_compensation",),
            mutating=True,
            risk_tier="compensate",
        ),
        # 6. Database (6 tools)
        EnterpriseToolDef(
            name="db_explain_query_plan",
            domain="database",
            description="Inspect read-only query execution plan and index cardinality statistics.",
            input_schema=_schema(
                {
                    "cluster": _prop("string", "Database cluster alias"),
                    "sql_hash": _prop("string", "Normalized query template digest"),
                },
                ["cluster", "sql_hash"],
            ),
            capabilities=("db_read", "query_plan"),
            keywords=("database", "sql", "explain", "query", "index"),
            guardrails=("read_only_explain",),
        ),
        EnterpriseToolDef(
            name="db_snapshot_schema_state",
            domain="database",
            description="Capture immutable table schema and row-count baseline prior to migration.",
            input_schema=_schema(
                {
                    "cluster": _prop("string", "Database cluster alias"),
                    "schema_name": _prop("string", "Target database schema"),
                },
                ["cluster", "schema_name"],
            ),
            capabilities=("db_snapshot", "schema_baseline"),
            keywords=("database", "snapshot", "schema", "migration", "backup"),
            guardrails=("read_only_snapshot",),
        ),
        EnterpriseToolDef(
            name="db_acquire_advisory_lock",
            domain="database",
            description="Acquire bounded distributed advisory lock before transactional state updates.",
            input_schema=_schema(
                {
                    "cluster": _prop("string", "Database cluster alias"),
                    "lock_key": _prop("string", "Deterministic lock namespace key"),
                    "ttl_seconds": _prop("integer", "Auto-expiry safeguard", default=60),
                },
                ["cluster", "lock_key"],
            ),
            capabilities=("db_lock", "concurrency_control"),
            keywords=("database", "lock", "advisory", "transaction"),
            guardrails=("requires_compensate_handler", "bounded_lock_ttl"),
            mutating=True,
            risk_tier="mutating",
            compensate_tool="db_release_advisory_lock",
        ),
        EnterpriseToolDef(
            name="db_execute_idempotent_upsert",
            domain="database",
            description="Execute parameterized idempotent upsert batch with strict row-count bounds.",
            input_schema=_schema(
                {
                    "cluster": _prop("string", "Database cluster alias"),
                    "table": _prop("string", "Target table name"),
                    "records_ref": _prop("string", "Zero-copy handle to batch rows"),
                },
                ["cluster", "table", "records_ref"],
            ),
            capabilities=("db_write", "idempotent_upsert"),
            keywords=("database", "upsert", "write", "sql", "batch"),
            guardrails=("zero_copy_input_ref", "requires_compensate_handler"),
            mutating=True,
            risk_tier="mutating",
            compensate_tool="db_release_advisory_lock",
        ),
        EnterpriseToolDef(
            name="db_verify_row_checksums",
            domain="database",
            description="Verify Merkle row checksums between primary ledger table and replica.",
            input_schema=_schema(
                {
                    "cluster": _prop("string", "Database cluster alias"),
                    "table": _prop("string", "Table name"),
                },
                ["cluster", "table"],
            ),
            capabilities=("db_verify", "checksum_audit"),
            keywords=("database", "checksum", "verify", "integrity"),
            guardrails=("read_only_verification",),
        ),
        EnterpriseToolDef(
            name="db_release_advisory_lock",
            domain="database",
            description="Release distributed advisory lock and restore pre-transaction row state.",
            input_schema=_schema(
                {
                    "lock_id": _prop("string", "Acquired lock token"),
                },
                ["lock_id"],
            ),
            capabilities=("db_compensate", "lock_release"),
            keywords=("database", "release", "unlock", "rollback"),
            guardrails=("idempotent_compensation",),
            mutating=True,
            risk_tier="compensate",
        ),
        # 7. Messaging (6 tools)
        EnterpriseToolDef(
            name="msg_resolve_oncall_roster",
            domain="messaging",
            description="Resolve current primary and secondary on-call responders for service escalation.",
            input_schema=_schema(
                {
                    "service": _prop("string", "Owning service name"),
                    "severity": _prop("string", "Escalation tier", enum=["SEV1", "SEV2", "SEV3"]),
                },
                ["service", "severity"],
            ),
            capabilities=("msg_read", "oncall_lookup"),
            keywords=("messaging", "oncall", "roster", "escalation", "incident"),
            guardrails=("read_only_directory",),
        ),
        EnterpriseToolDef(
            name="msg_format_executive_digest",
            domain="messaging",
            description="Synthesize structured compliance/incident digest referencing cryptographic receipt IDs.",
            input_schema=_schema(
                {
                    "receipt_id": _prop("string", "Proof bundle identifier"),
                    "summary": _prop("string", "Plain-language action summary"),
                },
                ["receipt_id", "summary"],
            ),
            capabilities=("msg_format", "digest_builder"),
            keywords=("messaging", "digest", "summary", "report", "audit"),
            guardrails=("no_raw_secrets_or_phi",),
        ),
        EnterpriseToolDef(
            name="msg_dispatch_slack_approval",
            domain="messaging",
            description="Dispatch signed approval card to designated security or finance channel.",
            input_schema=_schema(
                {
                    "channel": _prop("string", "Channel handle"),
                    "digest_ref": _prop("string", "Reference to formatted digest"),
                },
                ["channel", "digest_ref"],
            ),
            capabilities=("msg_send", "approval_dispatch"),
            keywords=("messaging", "slack", "approval", "notify", "channel"),
            guardrails=("requires_compensate_handler",),
            mutating=True,
            risk_tier="mutating",
            compensate_tool="msg_retract_notification",
        ),
        EnterpriseToolDef(
            name="msg_send_signed_webhook",
            domain="messaging",
            description="Deliver HMAC-signed webhook notification to external governance endpoint.",
            input_schema=_schema(
                {
                    "endpoint_id": _prop("string", "Registered webhook target ID"),
                    "payload_ref": _prop("string", "Zero-copy reference to event payload"),
                },
                ["endpoint_id", "payload_ref"],
            ),
            capabilities=("msg_webhook", "signed_delivery"),
            keywords=("messaging", "webhook", "notify", "audit", "signed"),
            guardrails=("hmac_signed_payload",),
            mutating=True,
            risk_tier="staged",
            compensate_tool="msg_retract_notification",
        ),
        EnterpriseToolDef(
            name="msg_ack_pager_incident",
            domain="messaging",
            description="Acknowledge active incident page and attach cryptographic containment proof.",
            input_schema=_schema(
                {
                    "incident_id": _prop("string", "Pager incident ID"),
                    "responder": _prop("string", "Resolved on-call handle"),
                },
                ["incident_id", "responder"],
            ),
            capabilities=("msg_ack", "incident_ack"),
            keywords=("messaging", "pager", "ack", "incident", "secops"),
            guardrails=("requires_compensate_handler",),
            mutating=True,
            risk_tier="mutating",
            compensate_tool="msg_retract_notification",
        ),
        EnterpriseToolDef(
            name="msg_retract_notification",
            domain="messaging",
            description="Post retraction addendum for rolled-back workflow notification.",
            input_schema=_schema(
                {
                    "message_id": _prop("string", "Dispatched notification ID"),
                    "reason": _prop("string", "Rollback notification text"),
                },
                ["message_id"],
            ),
            capabilities=("msg_compensate", "notice_retraction"),
            keywords=("messaging", "retract", "rollback", "compensate"),
            guardrails=("idempotent_compensation",),
            mutating=True,
            risk_tier="compensate",
        ),
        # 8. Storage (6 tools)
        EnterpriseToolDef(
            name="obj_head_bucket_manifest",
            domain="storage",
            description="Inspect object bucket versioning, Object Lock WORM mode, and KMS policy.",
            input_schema=_schema(
                {
                    "bucket": _prop("string", "Object storage bucket name"),
                    "prefix": _prop("string", "Key prefix", default=""),
                },
                ["bucket"],
            ),
            capabilities=("storage_read", "bucket_inspection"),
            keywords=("storage", "bucket", "s3", "manifest", "worm", "object"),
            guardrails=("read_only_head",),
        ),
        EnterpriseToolDef(
            name="obj_stage_immutable_bundle",
            domain="storage",
            description="Stage signed proof bundle or redacted export to encrypted ephemeral prefix.",
            input_schema=_schema(
                {
                    "bucket": _prop("string", "Target bucket"),
                    "key": _prop("string", "Object key path"),
                    "payload_ref": _prop("string", "Zero-copy claim-check handle"),
                },
                ["bucket", "key", "payload_ref"],
            ),
            capabilities=("storage_stage", "bundle_staging"),
            keywords=("storage", "stage", "bundle", "object", "archive"),
            guardrails=("requires_compensate_handler", "zero_copy_input_ref"),
            mutating=True,
            risk_tier="mutating",
            compensate_tool="obj_prune_ephemeral_staging",
        ),
        EnterpriseToolDef(
            name="obj_put_worm_archive",
            domain="storage",
            description="Commit cryptographic audit receipt into WORM compliance object lock archive.",
            input_schema=_schema(
                {
                    "bucket": _prop("string", "WORM compliance bucket"),
                    "key": _prop("string", "Immutable key path"),
                    "receipt_digest": _prop("string", "Merkle root SHA-256"),
                },
                ["bucket", "key", "receipt_digest"],
            ),
            capabilities=("storage_worm", "compliance_archive"),
            keywords=("storage", "worm", "archive", "receipt", "compliance"),
            guardrails=("append_only_worm",),
            mutating=True,
            risk_tier="staged",
            compensate_tool="obj_prune_ephemeral_staging",
        ),
        EnterpriseToolDef(
            name="obj_verify_etag_tree",
            domain="storage",
            description="Verify multipart SHA-256 ETag tree integrity on staged archive objects.",
            input_schema=_schema(
                {
                    "bucket": _prop("string", "Target bucket"),
                    "key": _prop("string", "Object key path"),
                    "expected_sha256": _prop("string", "Expected SHA-256 hex digest"),
                },
                ["bucket", "key", "expected_sha256"],
            ),
            capabilities=("storage_verify", "etag_verification"),
            keywords=("storage", "verify", "etag", "checksum", "integrity"),
            guardrails=("read_only_checksum",),
        ),
        EnterpriseToolDef(
            name="obj_rotate_presigned_grant",
            domain="storage",
            description="Mint short-lived presigned download grant scoped to verified recipient IP.",
            input_schema=_schema(
                {
                    "bucket": _prop("string", "Target bucket"),
                    "key": _prop("string", "Object key"),
                    "ttl_seconds": _prop("integer", "Maximum TTL seconds", default=900),
                },
                ["bucket", "key"],
            ),
            capabilities=("storage_grant", "presigned_access"),
            keywords=("storage", "presigned", "grant", "export", "access"),
            guardrails=("bounded_ttl_15m", "requires_compensate_handler"),
            mutating=True,
            risk_tier="mutating",
            compensate_tool="obj_prune_ephemeral_staging",
        ),
        EnterpriseToolDef(
            name="obj_prune_ephemeral_staging",
            domain="storage",
            description="Delete staged ephemeral object keys and revoke presigned grants on rollback.",
            input_schema=_schema(
                {
                    "bucket": _prop("string", "Target bucket"),
                    "key": _prop("string", "Staged key to remove"),
                },
                ["bucket", "key"],
            ),
            capabilities=("storage_compensate", "staging_cleanup"),
            keywords=("storage", "prune", "delete", "rollback", "compensate"),
            guardrails=("idempotent_compensation",),
            mutating=True,
            risk_tier="compensate",
        ),
    ]
    assert len(tools) == 48, f"Expected exactly 48 enterprise tools, got {len(tools)}"
    return tuple(tools)


ENTERPRISE_TOOL_CATALOG: tuple[EnterpriseToolDef, ...] = _build_enterprise_catalog()
ENTERPRISE_TOOL_INDEX: dict[str, EnterpriseToolDef] = {t.name: t for t in ENTERPRISE_TOOL_CATALOG}
ENTERPRISE_DOMAINS: tuple[str, ...] = tuple(dict.fromkeys(t.domain for t in ENTERPRISE_TOOL_CATALOG))


def compute_flat_catalog_metrics() -> dict[str, Any]:
    """Return raw byte and token footprint of injecting all 48 MCP tools flat into context."""
    flat_schemas = [t.to_mcp_schema(sliced_fields=None) for t in ENTERPRISE_TOOL_CATALOG]
    raw_bytes = len(json.dumps(flat_schemas, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    tokens = estimate_schema_tokens(flat_schemas)
    return {
        "tool_count": len(flat_schemas),
        "domain_count": len(ENTERPRISE_DOMAINS),
        "raw_bytes": raw_bytes,
        "estimated_tokens": tokens,
    }


@dataclass(frozen=True)
class CompiledCapsule:
    """Minimal, AST-sliced capability capsule bound to a task execution."""

    capsule_id: str
    goal: str
    selected_domains: tuple[str, ...]
    tools: tuple[dict[str, Any], ...]
    guardrails: tuple[str, ...]
    flat_catalog_tokens: int
    capsule_tokens: int
    tokens_saved: int
    token_reduction_pct: float
    compile_ms: float
    capsule_digest: str
    bipartite_edges: list[dict[str, Any]] = field(default_factory=list)

    @property
    def tool_names(self) -> tuple[str, ...]:
        return tuple(t["name"] for t in self.tools)

    def to_dict(self) -> dict[str, Any]:
        return {
            "capsule_id": self.capsule_id,
            "goal": self.goal,
            "selected_domains": list(self.selected_domains),
            "tool_count": len(self.tools),
            "tool_names": list(self.tool_names),
            "tools": list(self.tools),
            "guardrails": list(self.guardrails),
            "flat_catalog_tokens": self.flat_catalog_tokens,
            "capsule_tokens": self.capsule_tokens,
            "tokens_saved": self.tokens_saved,
            "token_reduction_pct": self.token_reduction_pct,
            "compile_ms": self.compile_ms,
            "capsule_digest": self.capsule_digest,
            "bipartite_edges": list(self.bipartite_edges),
        }


class CapabilityCapsuleCompiler:
    """Compile minimal AST-sliced capability capsules from a 48-tool bipartite graph."""

    def __init__(self, catalog: tuple[EnterpriseToolDef, ...] = ENTERPRISE_TOOL_CATALOG) -> None:
        self.catalog = catalog
        self._by_name: dict[str, EnterpriseToolDef] = {t.name: t for t in catalog}
        self._flat_schemas = [t.to_mcp_schema(sliced_fields=None) for t in catalog]
        self.flat_catalog_tokens = estimate_schema_tokens(self._flat_schemas)
        # Bipartite adjacency indices: skill/keyword -> tool names, domain -> tool names
        self._kw_to_tools: dict[str, set[str]] = {}
        self._desc_to_tools: dict[str, set[str]] = {}
        self._cap_to_tools: dict[str, set[str]] = {}
        self._domain_to_tools: dict[str, list[str]] = {}
        for tool in catalog:
            self._domain_to_tools.setdefault(tool.domain, []).append(tool.name)
            for kw in tool.keywords:
                self._kw_to_tools.setdefault(kw.lower(), set()).add(tool.name)
            for cap in tool.capabilities:
                self._cap_to_tools.setdefault(cap.lower(), set()).add(tool.name)
            for word in re.findall(r"[a-z0-9]+", tool.description.lower()):
                if len(word) >= 3 and word not in _STOPWORDS:
                    self._desc_to_tools.setdefault(word, set()).add(tool.name)

    def _tokenize_goal(self, goal: str) -> list[str]:
        return [
            tok
            for tok in re.findall(r"[a-z0-9_]+", goal.lower())
            if len(tok) >= 2 and tok not in _STOPWORDS
        ]

    def compile_capsule(
        self,
        goal: str,
        candidate_plan: list[tuple[str, dict[str, Any]]] | None = None,
        max_tools: int = 6,
        domain_hint: str | None = None,
        strict_read_only: bool = False,
    ) -> CompiledCapsule:
        """Slice the 48-tool catalog into a minimal capability capsule in <5ms."""
        clean_goal = (goal or "").strip()
        if not clean_goal:
            raise ValueError("Capability capsule compilation requires a non-empty goal")
        t0 = time.perf_counter()

        goal_tokens = self._tokenize_goal(clean_goal)
        scores: dict[str, float] = {t.name: 0.0 for t in self.catalog}
        edges: list[dict[str, Any]] = []

        # 1. Explicit AST plan slice bindings get top priority
        plan_tool_fields: dict[str, set[str]] = {}
        if candidate_plan:
            for tool_name, args in candidate_plan:
                if tool_name in self._by_name:
                    scores[tool_name] += 100.0
                    fields = plan_tool_fields.setdefault(tool_name, set())
                    fields.update(args.keys())
                    edges.append({"skill": "ast_plan", "tool": tool_name, "weight": 100.0})

        # 2. Bipartite Skill/Domain -> Tool activation scoring
        domain_scores: dict[str, float] = {d: 0.0 for d in ENTERPRISE_DOMAINS}
        for tok in goal_tokens:
            for tool_name in self._kw_to_tools.get(tok, ()):
                scores[tool_name] += 6.0
                domain_scores[self._by_name[tool_name].domain] += 3.0
                edges.append({"skill": tok, "tool": tool_name, "weight": 6.0})
            for tool_name in self._desc_to_tools.get(tok, ()):
                scores[tool_name] += 2.0
                domain_scores[self._by_name[tool_name].domain] += 0.75
            for cap, tool_names in self._cap_to_tools.items():
                if tok in cap:
                    for tn in tool_names:
                        scores[tn] += 3.0
                        domain_scores[self._by_name[tn].domain] += 1.5

        if domain_hint and domain_hint in domain_scores:
            domain_scores[domain_hint] += 20.0
            for tn in self._domain_to_tools.get(domain_hint, ()):
                scores[tn] += 6.0

        for tool in self.catalog:
            if domain_scores[tool.domain] > 0:
                scores[tool.name] += min(domain_scores[tool.domain] * 0.35, 10.0)
            if strict_read_only and tool.mutating:
                scores[tool.name] = -1000.0

        # 3. Select primary tools up to budget and pull prerequisite/compensate closure
        ranked = sorted(
            (name for name, sc in scores.items() if sc > 0),
            key=lambda n: (-scores[n], n),
        )
        if not ranked:
            # Default safe discovery fallback
            top_domain = domain_hint if domain_hint in self._domain_to_tools else ENTERPRISE_DOMAINS[0]
            ranked = list(self._domain_to_tools[top_domain])

        selected_names: list[str] = []
        seen: set[str] = set()

        def _add_tool(name: str) -> None:
            if name in self._by_name and name not in seen:
                if strict_read_only and self._by_name[name].mutating:
                    return
                seen.add(name)
                selected_names.append(name)

        # Always keep AST-pinned tools first
        if candidate_plan:
            for tname, _ in candidate_plan:
                _add_tool(tname)

        for tname in ranked:
            if len(selected_names) >= max_tools:
                break
            tool_def = self._by_name[tname]
            if tool_def.risk_tier == "compensate" and tname not in plan_tool_fields:
                continue
            _add_tool(tname)

        # Transitive closure for required upstream tools & compensating handlers (bounded)
        closure_queue = list(selected_names)
        for tname in closure_queue:
            tdef = self._by_name[tname]
            for req in tdef.requires_tools:
                if len(selected_names) < max_tools + 2:
                    _add_tool(req)
            if tdef.mutating and tdef.compensate_tool and not strict_read_only:
                if len(selected_names) < max_tools + 2:
                    _add_tool(tdef.compensate_tool)

        # 4. AST-slice individual tool schemas and aggregate guardrails
        sliced_tools: list[dict[str, Any]] = []
        guardrail_set: list[str] = []
        seen_guardrails: set[str] = set()
        selected_domains: list[str] = []
        seen_domains: set[str] = set()

        for tname in selected_names:
            tdef = self._by_name[tname]
            if tdef.domain not in seen_domains:
                seen_domains.add(tdef.domain)
                selected_domains.append(tdef.domain)
            # Slice schema properties to required args + AST-bound args (or required-only when pruned)
            sliced_fields = tuple(sorted(plan_tool_fields.get(tname, set()))) if candidate_plan else ()
            sliced_tools.append(tdef.to_mcp_schema(sliced_fields=sliced_fields))
            for g in tdef.guardrails:
                if g not in seen_guardrails:
                    seen_guardrails.add(g)
                    guardrail_set.append(g)

        capsule_payload = {
            "tools": sliced_tools,
            "guardrails": guardrail_set,
        }
        capsule_tokens = estimate_schema_tokens(capsule_payload)
        tokens_saved = max(0, self.flat_catalog_tokens - capsule_tokens)
        reduction_pct = round((tokens_saved / self.flat_catalog_tokens) * 100.0, 2)
        compile_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        digest_source = json.dumps(
            {
                "goal": clean_goal,
                "tools": sliced_tools,
                "guardrails": guardrail_set,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        capsule_digest = hashlib.sha256(digest_source).hexdigest()
        capsule_id = f"cap_{capsule_digest[:12]}"

        # Keep concise top bipartite edges for visualization/audit
        top_edges = sorted(edges, key=lambda e: (-float(e["weight"]), e["tool"]))[:12]

        return CompiledCapsule(
            capsule_id=capsule_id,
            goal=clean_goal,
            selected_domains=tuple(selected_domains),
            tools=tuple(sliced_tools),
            guardrails=tuple(guardrail_set),
            flat_catalog_tokens=self.flat_catalog_tokens,
            capsule_tokens=capsule_tokens,
            tokens_saved=tokens_saved,
            token_reduction_pct=reduction_pct,
            compile_ms=compile_ms,
            capsule_digest=capsule_digest,
            bipartite_edges=top_edges,
        )
