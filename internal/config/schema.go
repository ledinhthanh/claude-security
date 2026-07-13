// Package config defines the YAML schema for the security-gate
// policy file and resolves profiles (with `extends` inheritance)
// into a single flat Profile the rule engine can consume.
package config

// Config is the top-level YAML structure loaded from
// ~/.claude/security/policy.yaml.
type Config struct {
	DefaultProfile string             `yaml:"default_profile"`
	Profiles       map[string]*Profile `yaml:"profiles"`
	Logging        LoggingConfig      `yaml:"logging"`
}

// Profile is one named policy profile. After resolveProfile runs,
// Extends is cleared and all fields are merged from the inheritance
// chain (deepest-wins for scalars, slices are replaced).
type Profile struct {
	Extends              string           `yaml:"extends"`
	DefaultDeny          bool             `yaml:"default_deny"`
	Allowlist            []string         `yaml:"allowlist"`
	Denylist             []string         `yaml:"denylist"`
	Destructive          ExtraChecks      `yaml:"destructive"`
	Git                  GitConfig        `yaml:"git"`
	Filesystem           FilesystemConfig `yaml:"filesystem"`
	PipeToInterpreter    bool             `yaml:"pipe_to_interpreter"`
	BlockSubshell        bool             `yaml:"block_subshell"`
	BlockRedirectOOB     bool             `yaml:"block_redirect_out_of_scope"`
}

// ExtraChecks are toggles for built-in destructive-command rules.
type ExtraChecks struct {
	BlockRm    bool `yaml:"block_rm"`
	BlockRmRf  bool `yaml:"block_rm_rf"`
	BlockDd    bool `yaml:"block_dd"`
	BlockSudo  bool `yaml:"block_sudo"`
	BlockShred bool `yaml:"block_shred"`
}

// GitConfig controls git subcommand rules.
type GitConfig struct {
	BlockForcePush    bool     `yaml:"block_force_push"`
	BlockHardReset    bool     `yaml:"block_hard_reset"`
	BlockClean        bool     `yaml:"block_clean"`
	BlockBranchDelete bool     `yaml:"block_branch_delete"`
	AllowedSubcommands []string `yaml:"allowed_subcommands"`
}

// FilesystemConfig controls the scope of writes allowed within the
// project. AutoDetectProjectRoot makes the gate walk up from CWD
// looking for a project marker (.git, go.mod, etc.). If detection
// fails, ProjectRootFallback is used as the canonical project root.
type FilesystemConfig struct {
	AutoDetectProjectRoot bool     `yaml:"auto_detect_project_root"`
	ProjectRootFallback   string   `yaml:"project_root_fallback"`
	AllowedWriteDirs      []string `yaml:"allowed_write_dirs"`
	ForbiddenWritePrefix  []string `yaml:"forbidden_write_prefix"`
}

// LoggingConfig controls the JSONL denial log.
type LoggingConfig struct {
	Path       string `yaml:"path"`
	Format     string `yaml:"format"` // "jsonl" | "text"
	RedactArgs bool   `yaml:"redact_args"`
}