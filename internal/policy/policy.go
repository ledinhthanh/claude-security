// Package policy wires the parsed Calls from the parser package
// through the ordered rule registry and produces a single Decision
// per hook invocation.
//
// The Decision and Context types live in package decision to break
// the import cycle that would otherwise form (policy → rules,
// rules → policy). Rules import decision directly.
package policy

import (
	"claude-security/internal/decision"
	"claude-security/internal/rules"
)

// Engine is the entry point of the policy package. It owns the
// ordered rule registry and runs Apply for each hook invocation.
type Engine struct {
	Rules []rules.Rule
}

// NewEngine constructs an Engine with the standard ordered rule
// registry. The order matters: deny rules run first, allowlist last
// as a fallback — so a deny rule always wins over the allowlist.
func NewEngine() *Engine {
	return &Engine{Rules: rules.NewRegistry()}
}

// Apply evaluates every Call against every rule and returns the
// strongest Decision. Verdict precedence is Deny > Ask > Allow.
func (e *Engine) Apply(ctx *decision.Context) decision.Decision {
	best := decision.AllowDecision
	for _, call := range ctx.Calls {
		for _, r := range e.Rules {
			d := r.Check(ctx, &call)
			if d.Verdict == decision.Allow {
				continue
			}
			if beats(d, best) {
				best = d
			}
		}
		if best.IsDeny() {
			return best // short-circuit: any deny wins
		}
	}
	return best
}

func beats(d, cur decision.Decision) bool {
	if cur.IsDeny() {
		return false
	}
	if cur.Verdict == decision.Ask && d.IsDeny() {
		return true
	}
	if cur.IsAllow() {
		return d.Verdict != decision.Allow
	}
	return false
}