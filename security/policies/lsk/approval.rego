# May this person decide this approval request?
package lsk.approval

import data.lsk.common

default allow := false

deny contains "human_required" if not input.subject.kind == "user"

# Separation of duties.
deny contains "self_approval_forbidden" if not independent

independent if input.subject.id != input.request.requester

deny contains "approver_role_missing" if not holds_role

holds_role if input.request.approver_role in input.subject.roles

deny contains "different_tenant" if not input.subject.tenant == input.request.tenant

allow if count(deny) == 0

decision := {
	"allow": allow,
	"reasons": deny,
	"obligations": {},
	"policy_version": common.version,
}
