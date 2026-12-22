# May this agent invoke this tool with these arguments, and does it need a human?
package lsk.tool

import data.lsk.common

default allow := false

tool := data.lsk.tools[input.tool]

agent := data.lsk.agents[input.subject.application]

deny contains "tool_not_registered" if not tool

deny contains "agent_not_registered" if not agent

deny contains "tool_not_granted_to_agent" if {
	agent
	tool
	not input.tool in agent.tools
}

deny contains "role_not_allowed_for_tool" if {
	tool
	not common.has_any_role(input.subject, tool.roles)
}

deny contains "subject_or_tenant_missing" if not subject_identified

subject_identified if {
	is_string(input.subject.id)
	input.subject.id != ""
	is_string(input.subject.tenant)
	input.subject.tenant != ""
}

# The approval rule reads the arguments, so they must be present.
deny contains "arguments_missing" if not is_object(object.get(input, "arguments", null))

deny contains "agent_paused" if not input.agent_paused == false

deny contains sprintf("argument_out_of_range:%s", [name]) if {
	some name, limit in tool.limits
	not within(object.get(object.get(input, "arguments", {}), name, null), limit)
}

within(value, limit) if {
	is_number(value)
	value >= limit.min
	value <= limit.max
}

# A dry run changes nothing, so it does not consume a human decision.
default approval_required := false

approval_required if {
	tool.approval
	not input.arguments.dry_run == true
}

allow if count(deny) == 0

obligations := {
	"approval_required": approval_required,
	"approver_role": tool.approver_role,
	"operation": tool.operation,
	"risk": tool.risk,
	"timeout_seconds": tool.timeout_seconds,
	"max_calls": agent.max_calls,
	"max_writes": agent.max_writes,
	"max_seconds": agent.max_seconds,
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
