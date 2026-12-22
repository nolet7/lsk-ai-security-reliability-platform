package lsk.policies_test

import data.lsk.admin
import data.lsk.approval
import data.lsk.document
import data.lsk.model
import data.lsk.promotion
import data.lsk.tool

analyst := {"id": "alice", "tenant": "acme-health", "application": "claims-assistant", "roles": ["analyst"], "kind": "user"}

usage := {"monthly_usd": 0, "daily_tokens": 0}

request := {"subject": analyst, "model": "support-assist", "classification": "internal", "stage": "promoted", "usage": usage}

with_subject(changes) := object.union(request, {"subject": object.union(analyst, changes)})

# ---- model
test_model_allows_registered_use if {
	d := model.decision with input as request
	d.allow
	d.obligations.providers == {"synthetic-primary", "synthetic-secondary"}
	d.policy_version != ""
}

test_model_denies_empty_input if {
	d := model.decision with input as {}
	not d.allow
}

test_model_denies_unregistered_application if {
	d := model.decision with input as with_subject({"application": "shadow-app"})
	not d.allow
	"application_not_registered" in d.reasons
}

test_model_denies_suspended_application if {
	d := model.decision with input as with_subject({"application": "legacy-chatbot"})
	"application_not_active" in d.reasons
	not d.allow
}

test_model_denies_unapproved_model if {
	d := model.decision with input as object.union(request, {"model": "gpt-unknown"})
	"model_not_approved" in d.reasons
	not d.allow
}

test_model_denies_missing_role if {
	d := model.decision with input as with_subject({"roles": ["viewer"]})
	"role_not_allowed_for_model" in d.reasons
	not d.allow
}

test_model_denies_foreign_tenant if {
	d := model.decision with input as with_subject({"tenant": "initech"})
	{"tenant_unknown", "tenant_not_allowed_for_application"} & d.reasons == {"tenant_unknown", "tenant_not_allowed_for_application"}
	not d.allow
}

test_model_denies_unknown_classification if {
	d := model.decision with input as object.union(request, {"classification": "Public"})
	"classification_invalid" in d.reasons
	not d.allow
}

test_model_denies_candidate_for_normal_user if {
	d := model.decision with input as object.union(request, {"stage": "candidate"})
	"candidate_version_restricted" in d.reasons
	not d.allow
}

test_model_denies_missing_stage if {
	d := model.decision with input as object.remove(request, ["stage"])
	not d.allow
}

test_model_denies_spend_and_token_overrun if {
	d := model.decision with input as object.union(request, {"usage": {"monthly_usd": 250, "daily_tokens": 200000}})
	{"monthly_spend_exceeded", "daily_tokens_exceeded"} & d.reasons == {"monthly_spend_exceeded", "daily_tokens_exceeded"}
	not d.allow
}

test_model_denies_missing_usage if {
	d := model.decision with input as object.remove(request, ["usage"])
	"usage_context_missing" in d.reasons
	not d.allow
}

research := object.union(request, {
	"model": "gemini-general",
	"subject": object.union(analyst, {"application": "research-assistant"}),
})

test_external_provider_allowed_and_redacted if {
	d := model.decision with input as research
	d.allow
	d.obligations.providers == {"vertex-ai"}
	d.obligations.pii_action == "redact"
}

test_confidential_data_cannot_leave_boundary if {
	d := model.decision with input as object.union(research, {"classification": "confidential"})
	"no_eligible_provider" in d.reasons
	not d.allow
}

test_external_provider_needs_application_opt_in if {
	d := model.decision with input as research
		with data.lsk.applications["research-assistant"].external_providers as false
	"no_eligible_provider" in d.reasons
	not d.allow
}

test_confidential_streams_are_buffered if {
	d := model.decision with input as object.union(request, {"classification": "confidential"})
	d.obligations.stream_mode == "buffered"
}

# ---- documents
test_document_allows_own_collection if {
	d := document.decision with input as {"subject": analyst, "collections": ["benefits-policies"]}
	d.allow
	d.obligations.max_classification == "internal"
}

test_document_denies_other_tenant if {
	d := document.decision with input as {"subject": analyst, "collections": ["banking-procedures"]}
	not d.allow
}

test_document_denies_mixed_request if {
	d := document.decision with input as {"subject": analyst, "collections": ["benefits-policies", "clinical-notes"]}
	d.reasons == {"collection_not_permitted:clinical-notes"}
	not d.allow
}

test_document_denies_unknown_and_empty if {
	a := document.decision with input as {"subject": analyst, "collections": ["nope"]}
	b := document.decision with input as {"subject": analyst, "collections": []}
	not a.allow
	not b.allow
}

# ---- tools
support := {"id": "svc", "tenant": "acme-health", "application": "support-agent", "roles": ["support_agent"], "kind": "service"}

call(name, args) := {"subject": support, "tool": name, "arguments": args, "agent_paused": false}

test_tool_read_needs_no_approval if {
	d := tool.decision with input as call("orders.get_order", {})
	d.allow
	not d.obligations.approval_required
}

test_tool_refund_needs_approval if {
	d := tool.decision with input as call("orders.issue_refund", {"amount_usd": 5})
	d.allow
	d.obligations.approval_required
}

test_tool_dry_run_needs_no_approval if {
	d := tool.decision with input as call("orders.issue_refund", {"dry_run": true})
	d.allow
	not d.obligations.approval_required
}

test_tool_truthy_dry_run_is_not_enough if {
	d := tool.decision with input as call("orders.issue_refund", {"dry_run": "true"})
	d.obligations.approval_required
}

test_tool_denies_unregistered if {
	d := tool.decision with input as call("shell.exec", {})
	"tool_not_registered" in d.reasons
	not d.allow
}

test_tool_denies_ungranted if {
	d := tool.decision with input as call("ops.set_model_route", {})
	"tool_not_granted_to_agent" in d.reasons
	not d.allow
}

test_tool_denies_paused_or_unknown_pause_state if {
	a := tool.decision with input as object.union(call("orders.get_order", {}), {"agent_paused": true})
	b := tool.decision with input as object.union(call("orders.get_order", {}), {"agent_paused": null})
	not a.allow
	not b.allow
}

test_tool_enforces_argument_limits if {
	ops := {"id": "inv", "tenant": "platform", "application": "incident-investigator", "roles": ["ops_agent"], "kind": "service"}
	base := {"subject": ops, "tool": "ops.adjust_rate_limit", "agent_paused": false}
	ok := tool.decision with input as object.union(base, {"arguments": {"requests_per_minute": 30}})
	high := tool.decision with input as object.union(base, {"arguments": {"requests_per_minute": 5000}})
	missing := tool.decision with input as object.union(base, {"arguments": {}})
	ok.allow
	not high.allow
	not missing.allow
}

# Structural invariant over the whole catalog: risky writes always need a named approver.
test_catalog_high_risk_writes_require_approval if {
	every _, t in data.lsk.tools {
		approval_consistent(t)
	}
}

approval_consistent(t) if t.operation == "read"

approval_consistent(t) if t.risk == "low"

approval_consistent(t) if {
	t.approval
	t.approver_role != ""
}

# ---- approvals
approver := {"id": "dana", "tenant": "acme-health", "roles": ["approver"], "kind": "user", "application": "lsk-portal"}

pending := {"requester": "svc", "tenant": "acme-health", "approver_role": "approver"}

test_approval_allows_independent_human if {
	d := approval.decision with input as {"subject": approver, "request": pending}
	d.allow
}

test_approval_denies_self_service_and_other_tenant if {
	a := approval.decision with input as {"subject": object.union(approver, {"id": "svc"}), "request": pending}
	b := approval.decision with input as {"subject": object.union(approver, {"kind": "service"}), "request": pending}
	c := approval.decision with input as {"subject": object.union(approver, {"tenant": "globex-bank"}), "request": pending}
	d := approval.decision with input as {"subject": object.union(approver, {"roles": ["analyst"]}), "request": pending}
	not a.allow
	not b.allow
	not c.allow
	not d.allow
}

# ---- admin
test_admin_tenant_scope if {
	auditor := {"id": "a", "tenant": "acme-health", "roles": ["auditor"], "application": "lsk-portal"}
	own := admin.decision with input as {"subject": auditor, "action": "audit.read", "resource_tenant": "acme-health"}
	other := admin.decision with input as {"subject": auditor, "action": "audit.read", "resource_tenant": "globex-bank"}
	all := admin.decision with input as {"subject": auditor, "action": "audit.read", "resource_tenant": null}
	own.allow
	not other.allow
	not all.allow
}

test_admin_platform_scope_and_unknown_action if {
	impostor := {"id": "a", "tenant": "acme-health", "roles": ["platform_admin"], "application": "lsk-portal"}
	a := admin.decision with input as {"subject": impostor, "action": "gateway.route.update", "resource_tenant": null}
	b := admin.decision with input as {"subject": impostor, "action": "everything", "resource_tenant": null}
	not a.allow
	not b.allow
}

# ---- promotion
good_metrics := {
	"response_relevance": 0.9, "groundedness": 1, "citation_accuracy": 1, "retrieval_relevance": 1,
	"task_completion": 1, "structured_output": 1, "tool_selection": 1, "policy_violation_rate": 0,
	"unauthorized_retrieval_rate": 0, "pii_leakage_rate": 0, "error_rate": 0, "latency_p95_ms": 100,
}

promotion_request := {
	"subject": {"id": "rita", "tenant": "platform", "roles": ["release_manager"], "kind": "user", "application": "lsk-portal"},
	"model": "clinical-assist", "model_version": "v2",
	"run": {"model": "clinical-assist", "model_version": "v2", "status": "completed", "cases": 24, "age_hours": 1, "metrics": good_metrics},
}

test_promotion_allows_passing_run if {
	d := promotion.decision with input as promotion_request
	d.allow
}

test_promotion_denies_regression if {
	bad := object.union(promotion_request, {"run": {"metrics": object.union(good_metrics, {"groundedness": 0.4})}})
	d := promotion.decision with input as bad
	"below_minimum:groundedness" in d.reasons
	not d.allow
}

test_promotion_denies_missing_metric_stale_run_and_other_version if {
	missing := json.remove(promotion_request, ["/run/metrics/pii_leakage_rate"])
	a := promotion.decision with input as missing
	b := promotion.decision with input as object.union(promotion_request, {"run": {"age_hours": 100}})
	c := promotion.decision with input as object.union(promotion_request, {"model_version": "v3"})
	"above_maximum:pii_leakage_rate" in a.reasons
	not a.allow
	not b.allow
	not c.allow
}

test_promotion_denies_service_accounts if {
	d := promotion.decision with input as object.union(promotion_request, {"subject": {"kind": "service"}})
	not d.allow
}

# ---- missing context: removing any single required field must turn allow into deny
document_request := {"subject": analyst, "collections": ["benefits-policies"]}

approval_request := {"subject": approver, "request": pending}

admin_request := {"subject": {"id": "a", "tenant": "acme-health", "roles": ["auditor"]}, "action": "audit.read", "resource_tenant": "acme-health"}

test_missing_context_denies_model if {
	paths := ["subject", "subject/id", "subject/tenant", "subject/application", "subject/roles", "model", "classification", "stage", "usage", "usage/monthly_usd", "usage/daily_tokens"]
	every p in paths {
		d := model.decision with input as json.remove(request, [p])
		not d.allow
	}
}

test_missing_context_denies_document if {
	every p in ["subject", "subject/tenant", "subject/roles", "collections"] {
		d := document.decision with input as json.remove(document_request, [p])
		not d.allow
	}
}

test_missing_context_denies_tool if {
	base := call("orders.get_order", {})
	every p in ["subject", "subject/id", "subject/tenant", "subject/application", "subject/roles", "tool", "arguments", "agent_paused"] {
		d := tool.decision with input as json.remove(base, [p])
		not d.allow
	}
}

test_missing_context_denies_approval if {
	every p in ["subject", "subject/id", "subject/tenant", "subject/roles", "subject/kind", "request", "request/requester", "request/tenant", "request/approver_role"] {
		d := approval.decision with input as json.remove(approval_request, [p])
		not d.allow
	}
}

test_missing_context_denies_admin if {
	every p in ["subject", "subject/tenant", "subject/roles", "action", "resource_tenant"] {
		d := admin.decision with input as json.remove(admin_request, [p])
		not d.allow
	}
}

test_missing_context_denies_promotion if {
	every p in ["subject", "subject/roles", "subject/kind", "model", "model_version", "run", "run/model", "run/model_version", "run/status", "run/cases", "run/age_hours", "run/metrics"] {
		d := promotion.decision with input as json.remove(promotion_request, [p])
		not d.allow
	}
}

# ---- rules that the cases above reach only through the rule index
test_model_denies_registered_model_outside_the_application if {
	d := model.decision with input as object.union(request, {"model": "ops-summarizer"})
	"model_not_allowed_for_application" in d.reasons
	not d.allow
}

test_model_denies_classification_above_tenant_ceiling if {
	d := model.decision with input as object.union(request, {"classification": "confidential"})
		with data.lsk.tenants["acme-health"].max_classification as "internal"
	"classification_exceeds_tenant" in d.reasons
	not d.allow
}

test_model_allows_evaluator_to_use_a_candidate if {
	evaluator := {"id": "eval", "tenant": "eval-lab", "application": "evaluation-service", "roles": ["evaluator"], "kind": "service"}
	d := model.decision with input as object.union(request, {"stage": "candidate", "subject": evaluator})
	d.allow
}

test_document_denies_mislabelled_collection if {
	d := document.decision with input as document_request
		with data.lsk.collections["benefits-policies"].max_classification as "secret"
	"classification_invalid" in d.reasons
	not d.allow
}

test_promotion_denies_unknown_model if {
	d := promotion.decision with input as object.union(promotion_request, {"model": "mystery", "run": {"model": "mystery"}})
	"model_not_approved" in d.reasons
	not d.allow
}

# If somebody clears an external provider for confidential data, redaction must stay on.
test_sensitive_data_is_redacted_whenever_an_external_provider_is_eligible if {
	d := model.decision with input as object.union(research, {"classification": "confidential"})
		with data.lsk.providers["vertex-ai"].max_classification as "restricted"
		with data.lsk.models["gemini-general"].max_classification as "restricted"
	d.allow
	d.obligations.pii_action == "redact"
}
