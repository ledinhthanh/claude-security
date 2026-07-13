package rules

import (
	"claude-security/internal/parser"
	"claude-security/internal/decision"
)

// ShredRule denies secure-erase commands. These tools overwrite file
// contents in ways that bypass normal recovery, so we always deny.
type ShredRule struct{}

func (ShredRule) Name() string { return "Shred" }

func (ShredRule) Check(_ *decision.Context, call *parser.Call) decision.Decision {
	switch call.Name {
	case "shred", "srm", "wipe", "sdelete":
		return denyD("Shred",
			"secure-delete tool is blocked",
			"use regular rm and accept that the file may be recoverable")
	}
	return allowD
}