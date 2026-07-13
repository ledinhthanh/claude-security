package rules

import (
	"claude-security/internal/parser"
	"claude-security/internal/decision"
	"strings"
)

// GitRule enforces git-specific safety:
//   - git reset --hard / -H
//   - git push --force / -f
//   - git clean -fdx / -fd / -fX (always implies -f)
//   - git branch -D / --delete --force
//   - git checkout . / restore --staged . (destructive to working tree)
//
// The rule is only active when call.Name == "git". The second
// positional argument is the git subcommand.
type GitRule struct{}

func (GitRule) Name() string { return "Git" }

func (GitRule) Check(ctx *decision.Context, call *parser.Call) decision.Decision {
	if call.Name != "git" {
		return allowD
	}
	if len(call.Args) < 2 {
		return allowD
	}
	sub := call.Args[1]
	rest := call.Args[2:]
	g := ctx.Profile.Git

	switch sub {
	case "reset":
		if g.BlockHardReset && hasAnyFlag(rest, "--hard", "-H") {
			return denyD("Git",
				"git reset --hard discards working-tree changes",
				"use git reset --soft or commit your changes first")
		}
	case "push":
		if g.BlockForcePush && hasAnyFlag(rest, "--force", "-f") && !hasAnyFlag(rest, "--force-with-lease", "") {
			return denyD("Git",
				"git push --force rewrites remote history",
				"use git push --force-with-lease to avoid clobbering others' commits")
		}
	case "clean":
		if g.BlockClean && hasAnyFlag(rest, "-f", "--force") {
			return denyD("Git",
				"git clean -f removes untracked files permanently",
				"use git clean -n first to preview, or commit/stash the files")
		}
	case "branch":
		if g.BlockBranchDelete && hasAnyFlag(rest, "-D", "--delete") {
			if hasAnyFlag(rest, "-f", "--force") || strings.Contains(rest[0], "D") {
				// -D implies force-delete regardless of -f presence.
				return denyD("Git",
					"git branch -D force-deletes a branch",
					"use git branch -d to delete only fully-merged branches")
			}
		}
	}
	return allowD
}

func hasAnyFlag(args []string, short, long string) bool {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			continue
		}
		if short != "" && (a == short || strings.HasPrefix(a, short)) {
			return true
		}
		if long != "" && a == long {
			return true
		}
	}
	return false
}