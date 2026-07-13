package rules

import (
	"claude-security/internal/decision"
)

// allowD is the Allow decision returned by rules that have no
// opinion on this call.
var allowD = decision.AllowDecision

// denyD builds a Deny decision with the rule's name, a human-readable
// reason, and an optional suggestion that the model will see.
func denyD(ruleName, reason, suggestion string) decision.Decision {
	return decision.Decision{
		Verdict:    decision.Deny,
		Rule:       ruleName,
		Reason:     reason,
		Suggestion: suggestion,
	}
}

// askD builds an Ask decision (used when we want a human in the loop
// instead of a hard deny).
func askD(ruleName, reason, suggestion string) decision.Decision {
	return decision.Decision{
		Verdict:    decision.Ask,
		Rule:       ruleName,
		Reason:     reason,
		Suggestion: suggestion,
	}
}