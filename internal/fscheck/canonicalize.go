// Package fscheck contains filesystem helpers shared by the rule
// engine: path canonicalization, scope checks, and project-root
// auto-detection. Centralising the logic means the rm, mv, cp, mkdir,
// and redirect rules all agree on what "inside the project" means.
package fscheck

import (
	"errors"
	"path/filepath"
)

// Canonicalize resolves a path to an absolute, symlink-resolved form.
//
// Behaviour:
//   - Relative paths are joined onto cwd.
//   - filepath.Abs cleans the result.
//   - If the path (or its parent for non-existent targets) can be
//     resolved through EvalSymlinks, that real path is returned.
//   - Otherwise, the cleaned absolute path is returned (so mkdir
//     targets that don't exist yet still get a stable answer).
func Canonicalize(p, cwd string) (string, error) {
	if p == "" {
		return "", errors.New("empty path")
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(cwd, p)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return CanonicalizeAbs(abs)
}

// CanonicalizeAbs resolves an already-absolute path through
// EvalSymlinks when possible. Exported separately so config-time
// normalization of forbidden prefixes can reuse the same logic.
func CanonicalizeAbs(abs string) (string, error) {
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real, nil
	}
	parent := filepath.Dir(abs)
	if real, err := filepath.EvalSymlinks(parent); err == nil {
		return filepath.Join(real, filepath.Base(abs)), nil
	}
	return filepath.Clean(abs), nil
}