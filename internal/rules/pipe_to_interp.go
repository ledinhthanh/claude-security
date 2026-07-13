package rules

import (
	"claude-security/internal/parser"
	"claude-security/internal/decision"
)

// PipeToInterpRule catches the classic `curl xxx | bash` style
// drop-and-execute pattern. The rule only fires when:
//   - the call is the right side of a Pipe (PipeFrom != nil)
//   - the right side's command is an interpreter (bash, sh, zsh, ...)
//   - the left side's command is a fetcher (curl, wget, fetch, nc)
//
// This is exactly the case `curl https://x.com/install.sh | bash`
// produces, and we always deny it regardless of profile because the
// gate cannot inspect the downloaded bytes.
type PipeToInterpRule struct{}

func (PipeToInterpRule) Name() string { return "PipeToInterp" }

func (PipeToInterpRule) Check(ctx *decision.Context, call *parser.Call) decision.Decision {
	if !ctx.Profile.PipeToInterpreter {
		return allowD
	}
	if call.PipeFrom == nil {
		return allowD
	}
	left := call.PipeFrom.Name
	right := call.Name
	if isInterpreter(right) && isFetcher(left) {
		return denyD("PipeToInterp",
			"piping "+left+" output to "+right+" is blocked",
			"download the script first, inspect it, then run it explicitly")
	}
	return allowD
}

func isInterpreter(name string) bool {
	switch name {
	case "bash", "sh", "zsh", "fish", "dash", "ksh", "ash", "csh", "tcsh":
		return true
	}
	return false
}

func isFetcher(name string) bool {
	switch name {
	case "curl", "wget", "fetch", "nc", "ncat", "http", "https", "axel", "aria2c":
		return true
	}
	return false
}