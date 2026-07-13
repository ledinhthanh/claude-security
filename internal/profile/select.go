// Package profile selects which policy profile to apply for a given
// hook invocation. Selection is deterministic and easy to reason
// about — the env override always wins, then permission mode, then
// the configured default.
package profile

import (
	"os"

	"claude-security/internal/config"
)

// EnvProfile is the env var that forces a profile regardless of any
// other signal. Useful for CI runs, debugging, or temporarily
// tightening the policy.
const EnvProfile = "CLAUDE_SECURITY_PROFILE"

// Select returns the profile name to use given a hook input and a
// loaded config. The returned string is always non-empty when err is
// nil — callers can pass it directly to config.ResolveProfile.
func Select(in *config.Config, permissionMode string) (string, error) {
	if v := os.Getenv(EnvProfile); v != "" {
		return v, nil
	}
	switch permissionMode {
	case "bypassPermissions":
		if _, ok := in.Profiles["auto_bypass"]; ok {
			return "auto_bypass", nil
		}
	case "plan":
		if _, ok := in.Profiles["plan"]; ok {
			return "plan", nil
		}
	}
	if in.DefaultProfile != "" {
		return in.DefaultProfile, nil
	}
	return "default", nil
}