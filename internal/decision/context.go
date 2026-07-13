package decision

import (
	"claude-security/internal/config"
	"claude-security/internal/parser"
)

// Context bundles everything a rule needs to evaluate a single Call.
// It is constructed once per hook invocation and threaded through
// every rule.
type Context struct {
	// Cwd is the working directory the hook saw — taken from the
	// stdin JSON top-level `cwd` field, falling back to os.Getwd().
	Cwd string
	// ProjectRoot is the canonical project root resolved at hook
	// start. Used by the FS scope rule and the redirect rule.
	ProjectRoot string
	// Profile is the resolved profile (no extends left to walk).
	Profile *config.Profile
	// Calls is the full list of Calls in the invocation, in source
	// order. Rules that need to look beyond the current Call (e.g.
	// the subshell detector) iterate this slice.
	Calls []parser.Call
	// Command is the raw shell string as received. Kept for logging
	// and for rules that want to do a final string-level sanity check.
	Command string
}