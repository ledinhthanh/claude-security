// Package rules contains the per-rule logic for the security gate.
// Each rule is one file with a single type implementing the Rule
// interface, plus a shared registry that enforces execution order.
//
// New rules are added by:
//  1. Writing a new file in this package with a type implementing
//     the Rule interface.
//  2. Adding a constructor call to NewRegistry in the right position
//     (deny rules early, allowlist last).
package rules

import (
	"claude-security/internal/parser"
	"claude-security/internal/decision"
)

// Rule is the unit of policy enforcement. Check is called once per
// Call in source order. Returning a Decision with Verdict == Allow
// means "no opinion" — the engine keeps evaluating other rules.
//
// Special rules (subshell, redirect, allowlist) accept the full
// Context and inspect ctx.Calls themselves. Most rules only need the
// individual Call.
type Rule interface {
	Name() string
	Check(ctx *decision.Context, call *parser.Call) decision.Decision
}

// NewRegistry returns the ordered list of rules evaluated for every
// hook invocation. The order is significant:
//
//  1. Always-deny commands (sudo, shred, dd → device).
//  2. Destructive command variants (rm -rf, git push -f, etc.).
//  3. Obfuscation patterns (curl|bash, $(rm ...)).
//  4. Filesystem scope checks.
//  5. Allowlist (default-deny fallback).
//
// Deny rules always win — the allowlist never overrides them.
func NewRegistry() []Rule {
	return []Rule{
		&SudoRule{},
		&ShredRule{},
		&DdRule{},
		&DestructiveRmRule{},
		&GitRule{},
		&PipeToInterpRule{},
		&SubshellRule{},
		&RedirectRule{},
		&FilesystemRule{},
		&AllowlistRule{},
	}
}