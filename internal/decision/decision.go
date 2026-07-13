// Package decision defines the verdict and decision types shared
// between the rule engine (policy) and the rule implementations
// (rules). It is a leaf package — imports nothing from this project
// — to avoid the cycle that would arise if rules imported policy
// and policy imported rules.
package decision

// Verdict is the result of a policy evaluation.
type Verdict int

const (
	// Allow lets the tool call proceed.
	Allow Verdict = iota
	// Ask escalates to the user for confirmation.
	Ask
	// Deny blocks the tool call. Stderr from the gate is fed back
	// to the model as the reason.
	Deny
)

// String renders the verdict for logging and JSON output.
func (v Verdict) String() string {
	switch v {
	case Allow:
		return "allow"
	case Ask:
		return "ask"
	case Deny:
		return "deny"
	default:
		return "unknown"
	}
}

// Decision is the final verdict for one invocation, plus the rule
// that fired (for logging) and an optional suggestion shown to the
// model when the verdict is Deny.
type Decision struct {
	Verdict    Verdict
	Reason     string
	Rule       string
	Suggestion string
}

// IsAllow is a convenience predicate.
func (d Decision) IsAllow() bool { return d.Verdict == Allow }

// IsDeny is a convenience predicate.
func (d Decision) IsDeny() bool { return d.Verdict == Deny }

// AllowDecision is the zero-value Allow response — used as the
// default fallback when no rule produces a denial.
var AllowDecision = Decision{Verdict: Allow}