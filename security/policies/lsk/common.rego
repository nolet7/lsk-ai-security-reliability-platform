# Helpers shared by every decision package.
package lsk.common

# Ordered low to high. Position is the comparison key.
levels := ["public", "internal", "confidential", "restricted"]

rank(level) := index if {
	some index
	levels[index] == level
}

# Undefined (therefore not true) for unknown labels, so typos deny.
at_most(level, ceiling) if rank(level) <= rank(ceiling)

has_any_role(subject, roles) if {
	some role in subject.roles
	role in roles
}

version := data.lsk.meta.version
