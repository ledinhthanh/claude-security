package rules

import (
	"claude-security/internal/parser"
	"claude-security/internal/decision"
)

// FilesystemRule scope-checks the path arguments of common
// filesystem-mutating commands. It only runs when the call's command
// name is in fsCommands — every other command is left to other rules.
//
// The check is per-path: each non-flag arg is canonicalised against
// CWD and verified against allowed_write_dirs and forbidden_write_prefix.
type FilesystemRule struct{}

func (FilesystemRule) Name() string { return "Filesystem" }

// fsCommands is the set of commands whose path arguments are
// subject to scope checks. Composing > / >> is covered by RedirectRule.
var fsCommands = map[string]bool{
	"rm":      true,
	"mv":      true,
	"cp":      true,
	"mkdir":   true,
	"touch":   true,
	"tee":     true,
	"install": true,
	"rsync":   true,
	"ln":      true,
}

func (FilesystemRule) Check(ctx *decision.Context, call *parser.Call) decision.Decision {
	if !fsCommands[call.Name] {
		return allowD
	}
	for _, p := range call.PathArgs() {
		canon, err := canonicalizeArg(p, ctx)
		if err != nil {
			return denyD("Filesystem",
				"cannot resolve path "+p,
				"use an absolute path inside the project root")
		}
		if forbidden(canon, ctx.Profile.Filesystem.ForbiddenWritePrefix) {
			return denyD("Filesystem",
				"path "+p+" is in a forbidden prefix",
				"do not write under /etc, /System, /usr, /bin, /sbin")
		}
		if !pathAllowed(canon, ctx) {
			return denyD("Filesystem",
				"path "+p+" is outside project scope",
				"restrict the operation to allowed_write_dirs")
		}
	}
	return allowD
}

// pathAllowed is the common scope check: a path is allowed if it is
// under the project root and matches an allowed_write_dirs pattern,
// or if it matches an absolute pattern in allowed_write_dirs.
func pathAllowed(canon string, ctx *decision.Context) bool {
	if ctx.ProjectRoot != "" && isUnder(canon, ctx.ProjectRoot) {
		if len(ctx.Profile.Filesystem.AllowedWriteDirs) == 0 {
			return false
		}
		return allowedMatches(canon, ctx.ProjectRoot, ctx.Profile.Filesystem.AllowedWriteDirs)
	}
	return allowedMatches(canon, "", ctx.Profile.Filesystem.AllowedWriteDirs)
}