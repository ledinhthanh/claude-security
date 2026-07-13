// Package parser wraps mvdan.cc/sh/v3 to turn a raw shell command into
// a flat slice of Call records that the rule engine can evaluate.
//
// The wrap is intentional: every consumer (rules, subshell detector,
// redirect checker) wants the same flat representation with metadata
// already resolved — PipeFrom / LogicalChain / InSubshell — rather
// than re-walking the AST themselves.
package parser

import "mvdan.cc/sh/v3/syntax"

// Call is a single simple command resolved out of the AST.
//
// A compound expression like `git status && rm -rf /` produces two
// Calls; the second has LogicalChain pointing to the first. A pipeline
// like `curl x | bash` produces two Calls with PipeFrom set.
//
// Fields that did not resolve to literal text (e.g. $VAR) are stored
// as the empty string. Rules that need to detect dynamic invocations
// look at the Node field directly.
type Call struct {
	Name         string   // first positional arg as a literal, or "" if dynamic
	Args         []string // all positional args (Name is Args[0])
	Flags        []string // subset of Args starting with "-" or "--"
	HasFlag      map[string]bool
	PipeFrom     *Call    // set when this Call is the right side of a `|` pipeline
	PipeTo       *Call    // set when this Call is the left side of a `|` pipeline
	LogicalChain []*Call  // siblings joined by && / || / ;
	InSubshell   bool     // true if this Call lives inside $(...) or `...`
	Node         syntax.Node
	Stmt         *syntax.Stmt
}

// IsDynamic reports whether the command name did not resolve to a
// literal — usually because it came from a variable expansion like
// $CMD or ${CMD}. The rule engine treats dynamic names as deny by
// default in destructive positions.
func (c *Call) IsDynamic() bool { return c.Name == "" }

// HasAnyFlag returns true when any of the supplied short or long flag
// forms appears in the call's flags. Useful for `rm -rf` where the
// flags can arrive in any order or be split (`-r -f`).
func (c *Call) HasAnyFlag(short, long string) bool {
	if c.HasFlag == nil {
		return false
	}
	if short != "" && c.HasFlag[short] {
		return true
	}
	if long != "" && c.HasFlag[long] {
		return true
	}
	return false
}

// PathArgs returns Args with the command name (Args[0]) and flags
// stripped — every remaining entry is a candidate file path for
// filesystem scope checks.
func (c *Call) PathArgs() []string {
	if len(c.Args) <= 1 {
		return nil
	}
	rest := c.Args[1:]
	if c.HasFlag == nil {
		return rest
	}
	out := make([]string, 0, len(rest))
	for _, a := range rest {
		if !c.HasFlag[a] {
			out = append(out, a)
		}
	}
	return out
}