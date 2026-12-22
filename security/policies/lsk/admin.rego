# Administrative and read APIs of the platform itself.
package lsk.admin

import data.lsk.common

default allow := false

action := data.lsk.admin_actions[input.action]

deny contains "unknown_action" if not action

deny contains "role_missing" if {
	action
	not common.has_any_role(input.subject, action.roles)
}

deny contains "platform_tenant_required" if {
	not action.scope == "tenant"
	not input.subject.tenant == "platform"
}

# Tenant-scoped reads: platform staff may see every tenant, others only their own.
deny contains "different_tenant" if {
	action.scope == "tenant"
	not input.subject.tenant == "platform"
	not input.resource_tenant == input.subject.tenant
}

allow if count(deny) == 0

decision := {
	"allow": allow,
	"reasons": deny,
	"obligations": {},
	"policy_version": common.version,
}
