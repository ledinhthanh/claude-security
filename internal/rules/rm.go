package rules

import (
	"claude-security/internal/decision"
	"claude-security/internal/fscheck"
	"claude-security/internal/parser"
	"strings"
)

// DestructiveRmRule blocks rm -rf (in any flag order), rm of an
// absolute root path, and rm of system directories like /etc, /usr,
// /var, /System, /bin.
//
// In-scope targets (those under allowed_write_dirs or projectRoot)
// are NOT denied for the rf flag — that's the dev-profile convention:
// `rm -rf src/oldpkg` is fine. The absolute-root and system-path
// checks always fire regardless of scope.
type DestructiveRmRule struct{}

func (DestructiveRmRule) Name() string { return "DestructiveRm" }

func (DestructiveRmRule) Check(ctx *decision.Context, call *parser.Call) decision.Decision {
	if call.Name != "rm" {
		return allowD
	}
	profile := ctx.Profile
	// System paths and absolute root are denied unconditionally.
	for _, a := range call.Args[1:] {
		if isSystemPath(a) {
			return denyD("DestructiveRm",
				"rm of system path "+a+" is blocked",
				"never rm /etc, /usr, /var, /System, /bin, /sbin")
		}
		if a == "/" {
			return denyD("DestructiveRm",
				"rm of / is blocked",
				"specify a concrete path under the project root")
		}
	}
	// block_rm=true: deny every rm with a target (strict mode).
	if profile.Destructive.BlockRm && len(call.Args) > 1 {
		return denyD("DestructiveRm",
			"rm is blocked by this profile",
			"use a more reversible operation or switch to a profile that allows rm")
	}
	// Detect rm -rf / -fr / -Rf / -rRf / etc.
	hasRecursive, hasForce := hasRfFlags(call.Flags)
	if !hasRecursive {
		return allowD
	}
	// Decide per-target: deny if any target is out of scope.
	for _, a := range call.Args[1:] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		canon, err := canonicalizeArg(a, ctx)
		if err != nil {
			if hasForce {
				return denyD("DestructiveRm",
					"rm -rf cannot resolve target "+a,
					"specify a concrete absolute or project-relative path")
			}
			continue
		}
		if !targetAllowed(canon, ctx) {
			return denyD("DestructiveRm",
				"rm -rf target "+a+" is outside project scope",
				"restrict the rm to allowed_write_dirs or remove the -rf flag")
		}
	}
	return allowD
}

// hasRfFlags returns (hasRecursive, hasForce) by walking every
// flag token's chars after the leading dashes.
func hasRfFlags(flags []string) (bool, bool) {
	rec, force := false, false
	for _, f := range flags {
		s := strings.TrimLeft(f, "-")
		if strings.ContainsRune(s, 'r') {
			rec = true
		}
		if strings.ContainsRune(s, 'f') {
			force = true
		}
	}
	return rec, force
}

func isSystemPath(p string) bool {
	for _, sys := range []string{"/etc", "/usr", "/var", "/System", "/bin", "/sbin", "/lib", "/opt"} {
		if p == sys || strings.HasPrefix(p, sys+"/") {
			return true
		}
	}
	return false
}

// targetAllowed checks whether canon (already absolute) is under the
// project root or any of the allowed_write_dirs patterns. Forbidden
// prefixes are always denied.
func targetAllowed(canon string, ctx *decision.Context) bool {
	if fscheck.MatchesForbiddenPrefix(canon, ctx.Profile.Filesystem.ForbiddenWritePrefix) {
		return false
	}
	if ctx.ProjectRoot != "" && fscheck.IsUnder(canon, ctx.ProjectRoot) {
		// Inside project root — check whether it's under an allowed
		// write dir. If allowed_write_dirs is empty, deny (strict).
		if len(ctx.Profile.Filesystem.AllowedWriteDirs) == 0 {
			return false
		}
		return fscheck.MatchesAllowed(canon, ctx.ProjectRoot, ctx.Profile.Filesystem.AllowedWriteDirs)
	}
	// Outside project root: only allowed if explicitly listed as an
	// absolute pattern in allowed_write_dirs.
	return fscheck.MatchesAllowed(canon, "", ctx.Profile.Filesystem.AllowedWriteDirs)
}