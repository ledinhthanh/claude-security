package rules

import (
	"claude-security/internal/parser"
	"claude-security/internal/decision"
	"strings"
)

// SubshellRule walks every Call and rejects those whose command name
// came from a command substitution context (InSubshell == true) when
// the inner command looks destructive.
//
// The point is to defeat `echo $(rm -rf /)` style obfuscation: the
// outer `echo` looks innocent to the allowlist, but the parser flags
// the inner rm as InSubshell, and this rule denies it.
type SubshellRule struct{}

func (SubshellRule) Name() string { return "Subshell" }

func (SubshellRule) Check(ctx *decision.Context, call *parser.Call) decision.Decision {
	if !ctx.Profile.BlockSubshell {
		return allowD
	}
	if !call.InSubshell {
		return allowD
	}
	switch call.Name {
	case "rm", "dd", "shred", "srm", "wipe", "sudo", "doas", "mkfs", "fdisk", "diskutil":
		return denyD("Subshell",
			"destructive command "+call.Name+" inside $() / ` ` is blocked",
			"run the command directly, not via command substitution")
	}
	if call.Name == "curl" && call.PipeTo != nil && isInterpreter(call.PipeTo.Name) {
		return denyD("Subshell",
			"curl piped to interpreter inside $() / ` ` is blocked",
			"download the script first, then run it")
	}
	if strings.HasSuffix(call.Name, "fsck") || strings.HasSuffix(call.Name, "format") {
		return denyD("Subshell",
			"filesystem-altering tool "+call.Name+" inside $() is blocked",
			"run filesystem operations directly")
	}
	return allowD
}