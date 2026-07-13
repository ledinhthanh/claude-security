package hookio

import "encoding/json"

// HookSpecificOutput is the optional JSON envelope a hook may emit on
// stdout when it exits 0. We use it sparingly — the gate primarily
// communicates via exit codes (0 = allow, 2 = deny), but JSON mode lets
// us escalate to "ask" so users can still confirm suspicious commands
// when the deny rules did not catch them but the engine wants a human.
//
// Reference: https://code.claude.com/docs/en/hooks
type HookSpecificOutput struct {
	HookEventName            string         `json:"hookEventName"`
	PermissionDecision       string         `json:"permissionDecision,omitempty"` // "allow" | "deny" | "ask" | "defer"
	PermissionDecisionReason string         `json:"permissionDecisionReason,omitempty"`
	UpdatedInput             map[string]any `json:"updatedInput,omitempty"`
}

// Marshal encodes the envelope or returns an empty string for empty
// payloads — callers can pass the result directly to fmt.Println.
func (h *HookSpecificOutput) Marshal() (string, error) {
	if h == nil || h.HookEventName == "" {
		return "", nil
	}
	b, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	return string(b), nil
}