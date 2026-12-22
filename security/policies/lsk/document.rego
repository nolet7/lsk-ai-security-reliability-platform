# Which of the requested collections may this subject retrieve from?
package lsk.document

import data.lsk.common

default allow := false

permitted contains name if {
	some name in input.collections
	collection := data.lsk.collections[name]
	input.subject.tenant in collection.tenants
	common.has_any_role(input.subject, collection.roles)
}

deny contains "no_collection_requested" if not any_requested

any_requested if count(input.collections) > 0

deny contains sprintf("collection_not_permitted:%s", [name]) if {
	some name in input.collections
	not name in permitted
}

deny contains "classification_invalid" if {
	some name in permitted
	not common.rank(data.lsk.collections[name].max_classification)
}

# All-or-nothing: silently dropping a collection would hide the denial from the caller.
allow if count(deny) == 0

max_rank := max({common.rank(data.lsk.collections[name].max_classification) | some name in permitted})

obligations := {"collections": permitted, "max_classification": common.levels[max_rank]} if allow

else := {}

decision := {
	"allow": allow,
	"reasons": deny,
	"obligations": obligations,
	"policy_version": common.version,
}
