package rules

import (
	"claude-security/internal/parser"
	"claude-security/internal/decision"
)

// SudoRule denies any call to sudo or doas. Both are privilege
// escalation entry points — the gate is not in a position to evaluate
// what the elevated context will do.
type SudoRule struct{}

func (SudoRule) Name() string { return "Sudo" }

func (SudoRule) Check(_ *decision.Context, call *parser.Call) decision.Decision {
	switch call.Name {
	case "sudo", "doas":
		return denyD("Sudo",
			"privilege escalation is not allowed",
			"run without sudo; if you need root, ask the user to run it manually")
	}
	return allowD
}