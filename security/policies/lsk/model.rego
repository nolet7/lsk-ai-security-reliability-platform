# May this subject use this model, on which routes, and under what obligations?
# metadata
# title: Model access
package lsk.model

import data.lsk.common

default allow := false

application := data.lsk.applications[input.subject.application]

model := data.lsk.models[input.model]

tenant := data.lsk.tenants[input.subject.tenant]

deny contains "application_not_registered" if not application

deny contains "application_not_active" if not application.status == "active"

deny contains "tenant_unknown" if not tenant

deny contains "tenant_not_allowed_for_application" if {
	application
	not input.subject.tenant in application.tenants
}

deny contains "model_not_approved" if not model

deny contains "model_not_allowed_for_application" if {
	application
	model
	not input.model in application.models
}

deny contains "role_not_allowed_for_model" if {
	model
	not common.has_any_role(input.subject, model.roles)
}

deny contains "classification_invalid" if not classification_known

deny contains "classification_exceeds_model" if {
	model
	common.rank(input.classification) > common.rank(model.max_classification)
}

deny contains "classification_exceeds_tenant" if {
	tenant
	common.rank(input.classification) > common.rank(tenant.max_classification)
}

# Only the evaluator may address an unpromoted version.
deny contains "candidate_version_restricted" if {
	not input.stage == "promoted"
	not evaluator
}

deny contains "subject_missing" if not subject_identified

# In Rego a comparison with a missing field is undefined, not false. Conditions
# that must hold are therefore written as positive rules and negated, so absent
# context denies instead of silently skipping the check.
subject_identified if {
	is_string(input.subject.id)
	input.subject.id != ""
}

classification_known if common.rank(input.classification) >= 0

evaluator if "evaluator" in input.subject.roles

usage_known if {
	is_number(input.usage.monthly_usd)
	is_number(input.usage.daily_tokens)
}

deny contains "monthly_spend_exceeded" if input.usage.monthly_usd >= tenant.monthly_usd

deny contains "daily_tokens_exceeded" if input.usage.daily_tokens >= tenant.daily_tokens

deny contains "usage_context_missing" if not usage_known

deny contains "no_eligible_provider" if count(eligible_providers) == 0

# A provider is eligible when approved, listed for the model, and permitted to
# receive this classification. Leaving the boundary needs the application's opt-in.
eligible_providers contains name if {
	some name in model.providers
	provider := data.lsk.providers[name]
	provider.approved
	common.at_most(input.classification, provider.max_classification)
	boundary_ok(provider)
}

boundary_ok(provider) if provider.boundary == "internal"

boundary_ok(provider) if {
	provider.boundary == "external"
	application.external_providers
}

external_eligible if {
	some name in eligible_providers
	data.lsk.providers[name].boundary == "external"
}

sensitive if common.rank(input.classification) >= common.rank("confidential")

# Confidential content may reach only internal providers cleared for it, where
# redaction would destroy the task. Everything else is redacted.
default pii_action := "redact"

pii_action := "allow" if {
	sensitive
	not external_eligible
}

# Confidential content is always buffered so the whole answer is checked before release.
default stream_mode := "buffered"

stream_mode := tenant.stream_mode if not sensitive

allow if count(deny) == 0

obligations := {
	"providers": eligible_providers,
	"pii_action": pii_action,
	"stream_mode": stream_mode,
	"max_output_tokens": model.max_output_tokens,
	"requests_per_minute": application.requests_per_minute,
	"daily_tokens": tenant.daily_tokens,
} if {
	allow
}

else := {}

decision := {
	"allow": allow,
	"reasons": deny,
	"obligations": obligations,
	"policy_version": common.version,
}
