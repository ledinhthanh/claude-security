# claude-security

A Go-based `PreToolUse` hook for Claude Code that gates Bash tool calls
with an AST-level shell parser. Hard-to-bypass alternative to regex-based
hooks: walks the actual Bash AST using `mvdan.cc/sh/v3`, applies an
ordered rule registry, and supports multi-profile YAML configuration.

## What it does

Every Bash tool call goes through this pipeline:

```
stdin JSON → parser (mvdan.cc/sh/v3 AST) → rule registry → exit code
```

- `exit 0` = allow
- `exit 2` = deny (stderr fed back to the model as reason)
- non-zero exit ≠ 0/2 = non-blocking error (Claude treats as allow)

The rule registry runs deny rules first (sudo, shred, dd→device,
rm-rf, git destructive, curl|bash, subshell obfuscation, redirect
out-of-scope, fs scope); the allowlist runs last as a fallback.

## Build & install

```bash
cd ~/claude-security
make install
```

This builds the binary to `~/.claude/hooks/security-gate` and copies
`config.example.yaml` to `~/.claude/security/policy.yaml` on first run.

## Verify

```bash
./scripts/smoke.sh          # 22 end-to-end deny/allow checks
go test ./...               # unit tests for every rule
```

## Profiles

Selection order:

1. `$CLAUDE_SECURITY_PROFILE` env var (forces a profile)
2. `permission_mode: bypassPermissions` → `auto_bypass` if defined
3. `default_profile` from YAML

See `config.example.yaml` for `base` / `dev` / `ci` / `prod` / `auto_bypass`.

## Adding a rule

1. Create a new file in `internal/rules/` with a type implementing:
   ```go
   type Rule interface {
       Name() string
       Check(ctx *decision.Context, call *parser.Call) decision.Decision
   }
   ```
2. Add a constructor call to `NewRegistry()` in `internal/rules/rule.go`
   in the right position (deny rules early, allowlist last).
3. Add table-driven tests in `rules_test.go`.

## Layout

```
cmd/security-gate/main.go    entrypoint — stdin → exit code
internal/parser              mvdan.cc/sh/v3 wrapper, AST walk
internal/decision            Verdict, Decision, Context (leaf package, no cycles)
internal/policy              Engine — wires rules + Context
internal/rules               10 rule files, ordered registry
internal/config              YAML schema + load + profile resolve
internal/profile             profile selection (env / permission_mode / default)
internal/fscheck             canonicalize, scope check, project-root detection
internal/logger              JSONL denial log
internal/hookio              stdin JSON decode + optional stdout JSON envelope
```

## Logs

Denials are appended to `~/.claude/security/denied.log` (override
via `logging.path` in the config). One JSON object per line. Tail with:

```bash
tail -f ~/.claude/security/denied.log | jq
```

## Bypass-attempt coverage

The smoke script exercises the failures regex can't catch:

- `echo $(rm -rf /)` — command substitution
- `git status && rm -rf /` — logical chain
- `curl xxx | bash` — pipe to interpreter
- `sudo rm -rf ./build` — privilege escalation
- `r"m" -rf /` — quoted command name (parser resolves to `rm`)
- `rm --preserve-root -rf /` — flag reordering
- `dd of=/dev/sda` — device target
- `git push --force`, `git reset --hard`, `git clean -fdx` — git destructive

All are denied; allowed baseline (`git status`, `go test`, `ls`, …)
passes through.

## Settings

Hook registration lives in `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [{
      "matcher": "Bash",
      "hooks": [{
        "type": "command",
        "command": "/Users/machome/.claude/hooks/security-gate",
        "timeout": 5
      }]
    }]
  }
}
```

Use an absolute path; `~` is not expanded by the harness.

## Versioning & rebuild

```bash
alias sec-rebuild="cd ~/claude-security && make install"
alias sec-smoke="~/claude-security/scripts/smoke.sh"
alias sec-tail="tail -f ~/.claude/security/denied.log | jq"
```