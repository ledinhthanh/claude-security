package rules

import (
	"claude-security/internal/parser"
	"claude-security/internal/decision"
	"strings"
)

// AllowlistRule is the final fallback. After every deny rule has run:
//   - If DefaultDeny is set on the profile, any command not in the
//     allowlist is denied.
//   - Otherwise, the rule is a no-op (everything else is allowed).
//
// Allowlist matching supports two forms:
//   - Bare command name: "git", "go"
//   - Command + subcommand: "docker build", "git status"
type AllowlistRule struct{}

func (AllowlistRule) Name() string { return "Allowlist" }

func (AllowlistRule) Check(ctx *decision.Context, call *parser.Call) decision.Decision {
	if !ctx.Profile.DefaultDeny {
		return allowD
	}
	if call.Name == "" {
		// Dynamic command name — deny by default unless the profile
		// explicitly opts into a wildcard (not in v1).
		return denyD("Allowlist",
			"dynamic command name (from a variable) is not allowed",
			"expand the variable inline so the gate can see the actual command")
	}
	for _, entry := range ctx.Profile.Allowlist {
		if matches(entry, call) {
			return allowD
		}
	}
	return denyD("Allowlist",
		"command "+call.Name+" is not in the profile's allowlist",
		"add "+call.Name+" to the profile's allowlist or run it outside the gate")
}

// matches reports whether the allowlist entry matches the call. A
// bare entry like "git" matches any `git ...`; an entry with a
// subcommand like "git status" matches only that exact pair.
func matches(entry string, call *parser.Call) bool {
	parts := strings.Fields(entry)
	if len(parts) == 0 {
		return false
	}
	if parts[0] != call.Name {
		return false
	}
	if len(parts) == 1 {
		return true
	}
	if len(call.Args) < 2 {
		return false
	}
	return parts[1] == call.Args[1]
}