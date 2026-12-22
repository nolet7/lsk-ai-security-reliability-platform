# Is this model version eligible for deployment, given a completed evaluation run?
package lsk.promotion

import data.lsk.common

default allow := false

default gate_passed := false

gate := object.get(data.lsk.evaluation_gates, object.get(input, "model", ""), data.lsk.evaluation_gates["default"])

# "gate_failures" is separate so the evaluation service can report a gate
# result without implying that anybody may promote.
gate_failures contains "run_not_completed" if not input.run.status == "completed"

gate_failures contains "too_few_cases" if not enough_cases

# Named rules, because "not <missing> >= x" is undefined rather than true in Rego.
enough_cases if input.run.cases >= gate.min_cases

gate_failures contains sprintf("below_minimum:%s", [name]) if {
	some name, threshold in gate.min
	not at_least(name, threshold)
}

gate_failures contains sprintf("above_maximum:%s", [name]) if {
	some name, threshold in gate.max
	not no_more(name, threshold)
}

# A missing metric makes these undefined, which counts as a failure above.
at_least(name, threshold) if {
	is_number(input.run.metrics[name])
	input.run.metrics[name] >= threshold
}

no_more(name, threshold) if {
	is_number(input.run.metrics[name])
	input.run.metrics[name] <= threshold
}

gate_passed if count(gate_failures) == 0

deny contains failure if some failure in gate_failures

deny contains "model_not_approved" if not data.lsk.models[input.model]

deny contains "release_manager_required" if not is_release_manager

is_release_manager if "release_manager" in input.subject.roles

deny contains "human_required" if not input.subject.kind == "user"

deny contains "run_is_for_another_version" if not input.run.model_version == input.model_version

deny contains "run_is_for_another_model" if not input.run.model == input.model

deny contains "evaluation_too_old" if not fresh

fresh if input.run.age_hours <= gate.max_age_hours

allow if count(deny) == 0

decision := {
	"allow": allow,
	"reasons": deny,
	"obligations": {"gate_passed": gate_passed, "gate_failures": gate_failures, "thresholds": gate},
	"policy_version": common.version,
}
