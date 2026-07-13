package fscheck

import (
	"os"
	"path/filepath"
)

// ProjectMarkers are the directory entries whose presence indicates
// we have reached a project boundary while walking up from CWD.
// Order matters: the first match wins, so more-specific markers
// (e.g. .git) should come before generic ones (Makefile).
var ProjectMarkers = []string{
	".git",
	"go.mod",
	"Cargo.toml",
	"package.json",
	"pyproject.toml",
	"pom.xml",
	"build.gradle",
	"Makefile",
	".claude",
}

// DetectProjectRoot walks up from cwd until it finds a directory
// containing any of the project markers. Returns cwd unchanged if
// nothing is found — better to gate loosely than to lock out the user.
func DetectProjectRoot(cwd string) string {
	if cwd == "" {
		return cwd
	}
	dir := cwd
	for {
		for _, m := range ProjectMarkers {
			if _, err := os.Stat(filepath.Join(dir, m)); err == nil {
				return dir
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return cwd
		}
		dir = parent
	}
}