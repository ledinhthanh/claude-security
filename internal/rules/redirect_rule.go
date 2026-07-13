package rules

import (
	"claude-security/internal/parser"
	"claude-security/internal/decision"
	"mvdan.cc/sh/v3/syntax"
)

// RedirectRule is the registry-compatible rule that delegates to
// CheckRedirects (which lives in redirect.go for the actual logic).
// Kept in a separate file so the rule.go registry stays clean.
type RedirectRule struct{}

func (RedirectRule) Name() string { return "Redirect" }

func (RedirectRule) Check(ctx *decision.Context, call *parser.Call) decision.Decision {
	if !ctx.Profile.BlockRedirectOOB {
		return allowD
	}
	if call.Stmt == nil {
		return allowD
	}
	for _, r := range call.Stmt.Redirs {
		if !isFileRedirectOp(r.Op) {
			continue
		}
		target := r.Word.Lit()
		if target == "" {
			continue
		}
		// Skip device paths — /dev/null, /dev/stdin, /dev/stdout,
		// /dev/stderr are always safe redirect targets.
		if isDevicePath(target) {
			continue
		}
		canon, err := canonicalizeArg(target, ctx)
		if err != nil {
			continue
		}
		if forbidden(canon, ctx.Profile.Filesystem.ForbiddenWritePrefix) {
			return denyD("Redirect",
				"redirect target "+target+" is in a forbidden prefix",
				"remove the redirect or pick a path under the project")
		}
		if !pathAllowed(canon, ctx) {
			return denyD("Redirect",
				"redirect target "+target+" is outside project scope",
				"redirect to a path listed in allowed_write_dirs")
		}
	}
	return allowD
}

// isDevicePath returns true for /dev/null, /dev/stdin, /dev/stdout,
// /dev/stderr — safe redirect targets that bypass the scope check.
func isDevicePath(p string) bool {
	switch p {
	case "/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/tty":
		return true
	}
	return false
}

// isFileRedirectOp returns true for redirects whose target is a file
// path we need to scope-check. Heredocs (`<<EOF`) and fd-only
// redirects (`2>&1`) are excluded because they don't write to a
// named file in the filesystem.
func isFileRedirectOp(op syntax.RedirOperator) bool {
	switch op {
	case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.RdrAllClob:
		return true
	}
	return false
}