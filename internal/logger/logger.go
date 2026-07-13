// Package logger writes a JSONL denial log so users can later audit
// which commands the gate rejected and why. The log is append-only,
// protected by a mutex, and lazily creates the destination directory
// on first write.
package logger

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"claude-security/internal/decision"
)

// Entry is the JSON shape written to the denial log.
type Entry struct {
	Timestamp      string `json:"ts"`
	SessionID      string `json:"session_id"`
	Cwd            string `json:"cwd"`
	ProjectRoot    string `json:"project_root,omitempty"`
	Profile        string `json:"profile,omitempty"`
	PermissionMode string `json:"permission_mode,omitempty"`
	ToolName       string `json:"tool_name"`
	Command        string `json:"command"`
	Verdict        string `json:"verdict"`
	Rule           string `json:"rule"`
	Reason         string `json:"reason"`
	Suggestion     string `json:"suggestion,omitempty"`
}

// Logger appends Entry values to a single file path. The zero value
// is not usable; construct with New.
type Logger struct {
	path string
	mu   sync.Mutex
}

// New returns a Logger writing to path. The path is created lazily
// (mkdir -p on first write) so a non-existent parent directory does
// not break construction.
func New(path string) *Logger {
	if path == "" {
		return &Logger{}
	}
	return &Logger{path: path}
}

// LogEntry captures the inputs needed to record a denial.
type LogEntry struct {
	SessionID      string
	Cwd            string
	ProjectRoot    string
	Profile        string
	PermissionMode string
	ToolName       string
	Command        string
	Decision       decision.Decision
}

// Log records an entry if the logger has a path configured and the
// verdict is a Deny. Errors are swallowed (printed to stderr) but
// never block the verdict — the gate's decision must propagate
// regardless of disk state.
func (l *Logger) Log(in LogEntry) {
	if l == nil || l.path == "" {
		return
	}
	if in.Decision.Verdict != decision.Deny {
		return
	}
	e := Entry{
		Timestamp:      time.Now().UTC().Format(time.RFC3339Nano),
		SessionID:      in.SessionID,
		Cwd:            in.Cwd,
		ProjectRoot:    in.ProjectRoot,
		Profile:        in.Profile,
		PermissionMode: in.PermissionMode,
		ToolName:       in.ToolName,
		Command:        in.Command,
		Verdict:        in.Decision.Verdict.String(),
		Rule:           in.Decision.Rule,
		Reason:         in.Decision.Reason,
		Suggestion:     in.Decision.Suggestion,
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(l.path), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "security-gate: log mkdir: %v\n", err)
		return
	}
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "security-gate: log open: %v\n", err)
		return
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	if err := enc.Encode(e); err != nil {
		fmt.Fprintf(os.Stderr, "security-gate: log encode: %v\n", err)
	}
}