package rules

import (
	"claude-security/internal/parser"
	"claude-security/internal/decision"
	"strings"
)

// DdRule denies `dd` only when its output file points at a block
// device or otherwise looks like a destructive write. A `dd if=/dev/
// zero of=disk.img bs=1M count=10` is allowed because the output is
// inside the project.
//
// We parse the of= argument literally — the parser resolves flag
// values for us, but dd's flags are not POSIX-style (-of=) so we
// search Args for any token starting with of= or of .
type DdRule struct{}

func (DdRule) Name() string { return "Dd" }

func (DdRule) Check(_ *decision.Context, call *parser.Call) decision.Decision {
	if call.Name != "dd" {
		return allowD
	}
	for _, a := range call.Args {
		if !strings.HasPrefix(a, "of=") && !strings.HasPrefix(a, "of ") {
			continue
		}
		target := strings.TrimPrefix(strings.TrimPrefix(a, "of="), "of ")
		if isDangerousDevice(target) {
			return denyD("Dd",
				"dd writing to device "+target+" is blocked",
				"write to a regular file inside the project instead")
		}
	}
	return allowD
}

// isDangerousDevice returns true for /dev/sd*, /dev/nvme*, /dev/disk*,
// /dev/rdisk*, and the raw disk character devices on macOS.
func isDangerousDevice(path string) bool {
	if !strings.HasPrefix(path, "/dev/") {
		return false
	}
	for _, p := range []string{"/dev/sd", "/dev/nvme", "/dev/disk", "/dev/rdisk", "/dev/ada"} {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}