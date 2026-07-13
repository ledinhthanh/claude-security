// Package hookio decodes the JSON payload that Claude Code sends to a
// PreToolUse hook via stdin and encodes the optional hookSpecificOutput
// response on stdout.
package hookio

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// Input is the shape Claude Code sends on stdin for every hook event.
// Only the fields relevant to the security gate are decoded; unknown
// fields are tolerated so the gate stays compatible across Claude Code
// versions that add metadata.
type Input struct {
	SessionID      string `json:"session_id"`
	PromptID       string `json:"prompt_id"`
	TranscriptPath string `json:"transcript_path"`
	Cwd            string `json:"cwd"`
	PermissionMode string `json:"permission_mode"`
	HookEventName  string `json:"hook_event_name"`
	ToolName       string `json:"tool_name"`
	ToolInput      struct {
		Command string `json:"command"`
		Cwd     string `json:"cwd"`
	} `json:"tool_input"`
}

// ReadStdin reads the full stdin into memory and decodes it into an Input.
// It is a fatal-style helper: a malformed payload or a missing required
// event type returns an error that callers should surface to stderr and
// exit non-zero with, because we cannot make a safe decision.
func ReadStdin() (*Input, error) {
	return ReadFrom(os.Stdin)
}

// ReadFrom is the testable variant of ReadStdin.
func ReadFrom(r io.Reader) (*Input, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 4<<20)) // 4 MiB cap on payload
	if err != nil {
		return nil, fmt.Errorf("read stdin: %w", err)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty stdin payload")
	}
	var in Input
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("decode stdin json: %w", err)
	}
	return &in, nil
}

// IsBashPreToolUse returns true if the event targets the Bash tool.
// All non-Bash events are no-ops for the gate so a single hook entry
// in settings.json can be kept simple.
func (in *Input) IsBashPreToolUse() bool {
	return in.HookEventName == "PreToolUse" && in.ToolName == "Bash"
}