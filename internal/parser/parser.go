package parser

import (
	"fmt"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// ParseError is returned when the shell parser cannot make any sense of
// the input. A partial parse error (the parser recovered but flagged
// problems) is reported via ParseResult.Errors instead — the engine can
// still try to evaluate what was understood, but the typical policy is
// to deny on hard errors.
type ParseError struct {
	Input string
	Err   error
}

func (e *ParseError) Error() string {
	return fmt.Sprintf("parse shell: %v", e.Err)
}

func (e *ParseError) Unwrap() error { return e.Err }

// MaxCommandLen is the soft cap on command size. Anything larger is
// rejected without parsing — protects the gate against accidental paste
// of multi-megabyte scripts where a 50ms latency budget would explode.
const MaxCommandLen = 1 << 20 // 1 MiB

// ParseResult holds everything downstream consumers need.
type ParseResult struct {
	Calls []Call
	// Errors records non-fatal parser issues (recovered parse errors).
	// Callers may decide to deny on any non-empty Errors slice.
	Errors []string
	// File is the raw AST, retained for rules that need to walk
	// nested structures the flat Call list loses (e.g. nested
	// command substitutions inside already-flagged calls).
	File *syntax.File
}

// Parse turns a raw shell command string into a ParseResult. Empty
// input is treated as a successful no-op (no calls, no errors).
func Parse(command string) (*ParseResult, error) {
	if len(command) > MaxCommandLen {
		return nil, &ParseError{
			Input: command,
			Err:   fmt.Errorf("command exceeds %d bytes", MaxCommandLen),
		}
	}
	if strings.TrimSpace(command) == "" {
		return &ParseResult{}, nil
	}
	p := syntax.NewParser()
	file, err := p.Parse(strings.NewReader(command), "hook")
	if err != nil {
		return nil, &ParseError{Input: command, Err: err}
	}
	res := &ParseResult{File: file}
	res.Calls = ExtractCalls(file)
	return res, nil
}