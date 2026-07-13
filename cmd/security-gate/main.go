// Command security-gate is the Claude Code PreToolUse hook that
// gates Bash tool calls. It reads a JSON Input from stdin, parses
// the shell command, runs the policy engine, and exits:
//
//   0  → allow the call to proceed
//   2  → deny; stderr is fed back to the model as the reason
//   1  → internal error; non-blocking (Claude will treat as allow)
//
// Configuration is read from ~/.claude/security/policy.yaml (or
// $CLAUDE_SECURITY_CONFIG if set). Denials are appended to
// ~/.claude/security/denied.log unless overridden in the config.
//
//go:build go1.25

package main

import (
	"fmt"
	"os"

	"claude-security/internal/config"
	"claude-security/internal/decision"
	"claude-security/internal/fscheck"
	"claude-security/internal/hookio"
	"claude-security/internal/logger"
	"claude-security/internal/parser"
	"claude-security/internal/policy"
	"claude-security/internal/profile"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run is the testable variant of main. It takes explicit I/O handles
// so tests can drive it without a subprocess.
func run(_ []string, stdin *os.File, stdout, stderr *os.File) int {
	_ = stdout
	in, err := hookio.ReadFrom(stdin)
	if err != nil {
		fmt.Fprintf(stderr, "security-gate: %v\n", err)
		return 1
	}
	// Only act on PreToolUse / Bash. Everything else passes through.
	if !in.IsBashPreToolUse() {
		return 0
	}
	cfgPath := os.Getenv("CLAUDE_SECURITY_CONFIG")
	if cfgPath == "" {
		cfgPath = config.DefaultConfigPath()
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "security-gate: load config: %v\n", err)
		return 1
	}
	profileName, err := profile.Select(cfg, in.PermissionMode)
	if err != nil {
		fmt.Fprintf(stderr, "security-gate: select profile: %v\n", err)
		return 1
	}
	prof, err := cfg.ResolveProfile(profileName)
	if err != nil {
		fmt.Fprintf(stderr, "security-gate: resolve profile %q: %v\n", profileName, err)
		return 1
	}
	cwd := in.Cwd
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	projectRoot := cwd
	if prof.Filesystem.AutoDetectProjectRoot {
		projectRoot = fscheck.DetectProjectRoot(cwd)
	} else if prof.Filesystem.ProjectRootFallback != "" {
		projectRoot = prof.Filesystem.ProjectRootFallback
	}
	res, err := parser.Parse(in.ToolInput.Command)
	if err != nil {
		// Hard parse failure — refuse to run unverified.
		d := decision.Decision{
			Verdict:    decision.Deny,
			Rule:       "ParseError",
			Reason:     fmt.Sprintf("cannot parse shell command: %v", err),
			Suggestion: "simplify the command and avoid syntax the parser does not understand",
		}
		emitDecision(d, cfg, in, projectRoot, profileName, stderr)
		return 2
	}
	ctx := &decision.Context{
		Cwd:         cwd,
		ProjectRoot: projectRoot,
		Profile:     prof,
		Calls:       res.Calls,
		Command:     in.ToolInput.Command,
	}
	eng := policy.NewEngine()
	d := eng.Apply(ctx)
	emitDecision(d, cfg, in, projectRoot, profileName, stderr)
	switch d.Verdict {
	case decision.Allow:
		return 0
	case decision.Ask:
		// Ask maps to deny for now — the bypassPermissions mode does
		// not surface prompts, so escalating to the user requires a
		// future settings.json change. v1 behaviour: deny.
		return 2
	case decision.Deny:
		return 2
	default:
		return 1
	}
}

// emitDecision logs denials and prints the human-readable reason to
// stderr so Claude sees it on exit 2.
func emitDecision(d decision.Decision, cfg *config.Config, in *hookio.Input, projectRoot, profileName string, stderr *os.File) {
	if d.Verdict == decision.Deny {
		logPath := expandHome(cfg.Logging.Path)
		if logPath == "" {
			logPath = defaultLogPath()
		}
		logger.New(logPath).Log(logger.LogEntry{
			SessionID:      in.SessionID,
			Cwd:            in.Cwd,
			ProjectRoot:    projectRoot,
			Profile:        profileName,
			PermissionMode: in.PermissionMode,
			ToolName:       in.ToolName,
			Command:        in.ToolInput.Command,
			Decision:       d,
		})
	}
	if d.Verdict != decision.Allow {
		msg := fmt.Sprintf("blocked by %s: %s", d.Rule, d.Reason)
		if d.Suggestion != "" {
			msg += " (" + d.Suggestion + ")"
		}
		fmt.Fprintln(stderr, msg)
	}
}

// expandHome replaces a leading "~" or "~/" with the user's home dir.
// Leaves absolute paths and other inputs untouched.
func expandHome(p string) string {
	if p == "" || p[0] != '~' {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return p
	}
	if p == "~" {
		return home
	}
	if len(p) > 1 && p[1] == '/' {
		return home + p[1:]
	}
	return p
}

func defaultLogPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%s/.claude/security/denied.log", home)
}