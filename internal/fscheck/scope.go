package fscheck

import (
	"path/filepath"
	"strings"
)

// IsUnder reports whether child is contained within parent. Both
// arguments should already be canonicalised. The check uses
// filepath.Rel and rejects results that escape with .. — this is
// the safest form because it handles trailing separators and case
// correctly across platforms.
func IsUnder(child, parent string) bool {
	if child == "" || parent == "" {
		return false
	}
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

// IsUnderAny returns true if child is contained within any of the
// supplied parents. Used to check against the list of allowed write
// directories in a profile.
func IsUnderAny(child string, parents []string) bool {
	for _, p := range parents {
		if IsUnder(child, p) {
			return true
		}
	}
	return false
}

// MatchesForbiddenPrefix returns true if path (after canonicalization)
// begins with any of the supplied absolute prefixes. Used to deny
// writes to /etc, /System, /usr etc. regardless of project root.
//
// Prefixes are canonicalised on first use so that macOS symlinks
// like /etc → /private/etc are resolved: a literal "/etc" prefix
// still matches /etc/passwd even though its canonical form is
// /private/etc/passwd.
func MatchesForbiddenPrefix(path string, prefixes []string) bool {
	resolved := resolveForbiddenPrefixes(prefixes)
	for _, prefix := range resolved {
		if prefix == "" {
			continue
		}
		if IsUnder(path, prefix) {
			return true
		}
	}
	return false
}

var forbiddenCache []string

func resolveForbiddenPrefixes(prefixes []string) []string {
	// Lazy cache: prefixes are config-time constants, no need to
	// re-resolve on every call.
	if forbiddenCache != nil {
		return forbiddenCache
	}
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		if p == "" {
			continue
		}
		if canon, err := CanonicalizeAbs(p); err == nil {
			out = append(out, canon)
		} else {
			out = append(out, p)
		}
	}
	forbiddenCache = out
	return out
}