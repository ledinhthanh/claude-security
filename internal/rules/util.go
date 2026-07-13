package rules

import (
	"path/filepath"

	"claude-security/internal/decision"
	"claude-security/internal/fscheck"
)

// canonicalizeArg resolves a rule argument against the hook's CWD,
// preferring real (symlink-resolved) paths when the file exists.
func canonicalizeArg(arg string, ctx *decision.Context) (string, error) {
	if filepath.IsAbs(arg) {
		return fscheck.Canonicalize(arg, ctx.Cwd)
	}
	return fscheck.Canonicalize(arg, ctx.Cwd)
}

// isUnder returns true when child is contained within parent.
func isUnder(child, parent string) bool {
	return fscheck.IsUnder(child, parent)
}

// allowedMatches returns true when path matches any of the supplied
// glob/prefix patterns relative to projectRoot.
func allowedMatches(path, projectRoot string, patterns []string) bool {
	return fscheck.MatchesAllowed(path, projectRoot, patterns)
}

// forbidden returns true if path begins with any of the supplied
// forbidden prefixes (e.g. /etc, /System).
func forbidden(path string, prefixes []string) bool {
	return fscheck.MatchesForbiddenPrefix(path, prefixes)
}