package fscheck

import (
	"path/filepath"
	"strings"
)

// MatchesAllowed reports whether path lies under any of the allowed
// directory patterns. Patterns may use ** as a recursive wildcard.
//
// Patterns are interpreted relative to projectRoot. Absolute patterns
// (starting with /) are matched against the absolute canonical path.
//
// Grammar (intentionally tiny):
//   - "src"          → matches "src" and "src/..."
//   - "src/**"       → matches anything under "src/"
//   - "src/*"        → matches direct children of "src/"
//   - "/abs/path"    → matches absolute canonical path
//
// Anything else is treated as a literal prefix.
func MatchesAllowed(path, projectRoot string, patterns []string) bool {
	if path == "" {
		return false
	}
	for _, p := range patterns {
		if matchesPattern(path, projectRoot, p) {
			return true
		}
	}
	return false
}

func matchesPattern(path, projectRoot, pattern string) bool {
	if strings.HasPrefix(pattern, "/") {
		// Absolute pattern.
		if !strings.ContainsAny(pattern, "*?[") {
			return path == pattern || strings.HasPrefix(path, pattern+"/")
		}
		matched, err := filepath.Match(pattern, path)
		return err == nil && matched
	}
	// Relative pattern: join onto projectRoot.
	full := pattern
	if projectRoot != "" {
		full = filepath.Join(projectRoot, pattern)
	}
	// "dir/**" — recursive prefix match.
	if strings.HasSuffix(pattern, "/**") {
		prefix := strings.TrimSuffix(full, "/**")
		// Also strip the trailing slash variant "/**/" if present.
		prefix = strings.TrimSuffix(prefix, "/**")
		return path == prefix || strings.HasPrefix(path, prefix+"/")
	}
	// "dir/*" — single-level glob.
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(full, "/*")
		rest := strings.TrimPrefix(path, prefix+"/")
		return rest != "" && !strings.Contains(rest, "/")
	}
	// Pattern with no wildcards: prefix match.
	if !strings.ContainsAny(pattern, "*?[") {
		return path == full || strings.HasPrefix(path, full+"/")
	}
	// Generic glob fallback.
	matched, err := filepath.Match(full, path)
	return err == nil && matched
}