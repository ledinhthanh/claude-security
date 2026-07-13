package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	yaml "go.yaml.in/yaml/v4"
)

// DefaultConfigPath returns the conventional config location: the
// user's security dir under ~/.claude/security/policy.yaml.
func DefaultConfigPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".claude", "security", "policy.yaml")
}

// configCache is a tiny in-memory cache keyed by absolute path. The
// hook is invoked frequently (every Bash tool call), and YAML
// parsing is the dominant latency — caching shaves ~150ms off the
// p99.
//
// Cache invalidation: we stat the file and compare mtime; if the
// file changed since the cached entry was loaded, we reload.
var (
	configCacheMu sync.Mutex
	configCache   = map[string]configCacheEntry{}
)

type configCacheEntry struct {
	cfg *Config
	mt  time.Time
}

// Load reads the YAML config at path, using an in-memory cache keyed
// on path + mtime. Returns a fully resolved Config where each Profile
// has had its inheritance chain collapsed.
func Load(path string) (*Config, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	stat, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("stat config %s: %w", abs, err)
	}
	mt := stat.ModTime()
	configCacheMu.Lock()
	if e, ok := configCache[abs]; ok && e.mt.Equal(mt) {
		configCacheMu.Unlock()
		return e.cfg, nil
	}
	configCacheMu.Unlock()
	raw, err := os.ReadFile(abs)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", abs, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse yaml %s: %w", abs, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cfg.Resolve()
	configCacheMu.Lock()
	configCache[abs] = configCacheEntry{cfg: &cfg, mt: mt}
	configCacheMu.Unlock()
	return &cfg, nil
}

// Validate ensures required fields are present and references are
// well-formed. Cycles in extends chains are detected here.
func (c *Config) Validate() error {
	if c.DefaultProfile == "" {
		c.DefaultProfile = "default"
	}
	if c.Profiles == nil {
		return errors.New("config has no profiles")
	}
	seen := map[string]bool{}
	for name, p := range c.Profiles {
		if p == nil {
			return fmt.Errorf("profile %q is nil", name)
		}
		// Walk extends chain to detect cycles.
		chain := map[string]bool{name: true}
		for p.Extends != "" {
			if chain[p.Extends] {
				return fmt.Errorf("extends cycle in profile %q", name)
			}
			chain[p.Extends] = true
			parent, ok := c.Profiles[p.Extends]
			if !ok {
				return fmt.Errorf("profile %q extends unknown profile %q", name, p.Extends)
			}
			p = parent
		}
		_ = seen
	}
	return nil
}

// Resolve walks every profile's extends chain and merges fields into
// a single Profile per entry. The original Extends pointer is set to
// "" so downstream code does not re-resolve.
func (c *Config) Resolve() {
	for name, p := range c.Profiles {
		c.Profiles[name] = resolveProfile(p, c.Profiles)
	}
}

// resolveProfile recursively merges parent fields into child. Scalars
// from the child override; slices are replaced (not merged) because
// the rule semantics are clearer that way.
func resolveProfile(p *Profile, all map[string]*Profile) *Profile {
	if p == nil || p.Extends == "" {
		if p != nil {
			p.Extends = ""
		}
		return p
	}
	parent, ok := all[p.Extends]
	if !ok {
		p.Extends = ""
		return p
	}
	parent = resolveProfile(parent, all)
	merged := *parent
	// Override scalar/slice fields with child values when set.
	if p.DefaultDeny {
		merged.DefaultDeny = true
	}
	if len(p.Allowlist) > 0 {
		merged.Allowlist = p.Allowlist
	}
	if len(p.Denylist) > 0 {
		merged.Denylist = p.Denylist
	}
	if p.Destructive.BlockRm || p.Destructive.BlockRmRf || p.Destructive.BlockDd ||
		p.Destructive.BlockSudo || p.Destructive.BlockShred {
		merged.Destructive = p.Destructive
	}
	if p.Git.BlockForcePush || p.Git.BlockHardReset || p.Git.BlockClean || p.Git.BlockBranchDelete {
		merged.Git = p.Git
	}
	if p.Git.AllowedSubcommands != nil {
		merged.Git.AllowedSubcommands = p.Git.AllowedSubcommands
	}
	if p.Filesystem.AutoDetectProjectRoot || p.Filesystem.ProjectRootFallback != "" ||
		len(p.Filesystem.AllowedWriteDirs) > 0 || len(p.Filesystem.ForbiddenWritePrefix) > 0 {
		merged.Filesystem = p.Filesystem
	}
	if p.PipeToInterpreter {
		merged.PipeToInterpreter = true
	}
	if p.BlockSubshell {
		merged.BlockSubshell = true
	}
	if p.BlockRedirectOOB {
		merged.BlockRedirectOOB = true
	}
	merged.Extends = ""
	return &merged
}

// ResolveProfile looks up a profile by name and returns its fully
// resolved form. If name is empty, returns the default profile.
func (c *Config) ResolveProfile(name string) (*Profile, error) {
	if name == "" {
		name = c.DefaultProfile
	}
	p, ok := c.Profiles[name]
	if !ok {
		return nil, fmt.Errorf("profile %q not found", name)
	}
	return p, nil
}