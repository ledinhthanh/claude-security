package parser

import (
	"mvdan.cc/sh/v3/syntax"
)

// ExtractCalls walks the AST and returns a flat list of Call records
// in source order. Compound expressions are flattened: `a && b` and
// `a | b` produce both `a` and `b` as separate Calls, with metadata
// linking them.
//
// The walk uses syntax.Walk so every node type — including CmdSubst
// (which lives inside a Word, not at Stmt.Cmd) — is visited. Calls
// extracted from inside a command substitution are flagged InSubshell.
func ExtractCalls(file *syntax.File) []Call {
	if file == nil {
		return nil
	}
	var calls []Call
	var subshellDepth int
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.CmdSubst:
			// CmdSubst is a WordPart, not a Stmt.Cmd, so we recurse
			// manually to flag the inner calls.
			for _, inner := range n.Stmts {
				walkStmt(inner, &calls, true)
			}
			return false // we handled children
		case *syntax.File:
			subshellDepth = 0
			return true
		}
		_ = subshellDepth
		if stmt, ok := node.(*syntax.Stmt); ok {
			walkStmt(stmt, &calls, subshellDepth > 0)
		}
		return true
	})
	// Track pipe / logical chain links in a second pass: walk binary
	// commands and link the last call from each side.
	linkChains(file, &calls)
	return calls
}

func walkStmt(stmt *syntax.Stmt, out *[]Call, inSubshell bool) {
	if stmt == nil {
		return
	}
	switch cmd := stmt.Cmd.(type) {
	case *syntax.CallExpr:
		*out = append(*out, callFromCallExpr(cmd, stmt, inSubshell))
	case *syntax.BinaryCmd:
		walkStmt(cmd.X, out, inSubshell)
		walkStmt(cmd.Y, out, inSubshell)
	case *syntax.Subshell:
		for _, inner := range cmd.Stmts {
			walkStmt(inner, out, true)
		}
	case *syntax.IfClause:
		for _, inner := range cmd.Cond {
			walkStmt(inner, out, inSubshell)
		}
		for _, inner := range cmd.Then {
			walkStmt(inner, out, inSubshell)
		}
		if cmd.Else != nil {
			walkIfElse(cmd.Else, out, inSubshell)
		}
	case *syntax.ForClause:
		for _, inner := range cmd.Do {
			walkStmt(inner, out, inSubshell)
		}
	case *syntax.WhileClause:
		for _, inner := range cmd.Do {
			walkStmt(inner, out, inSubshell)
		}
	case *syntax.Block:
		for _, inner := range cmd.Stmts {
			walkStmt(inner, out, inSubshell)
		}
	case *syntax.FuncDecl:
		walkStmt(cmd.Body, out, inSubshell)
	}
}

// walkIfElse handles the linked list of elif/else branches.
func walkIfElse(els *syntax.IfClause, out *[]Call, inSubshell bool) {
	for _, inner := range els.Then {
		walkStmt(inner, out, inSubshell)
	}
	if els.Else != nil {
		walkIfElse(els.Else, out, inSubshell)
	}
}

// linkChains walks the AST a second time looking for BinaryCmd
// operators and links the Calls in `[]Call` so PipeFrom and
// LogicalChain are populated. We use the AST directly rather than
// tracking during extraction because the ordering and side-counts
// get tricky with nested binaries.
func linkChains(file *syntax.File, calls *[]Call) {
	// Build a map from CallExpr pointer → index in calls for quick
	// back-reference.
	idx := map[*syntax.CallExpr]int{}
	for i, c := range *calls {
		if ce, ok := c.Node.(*syntax.CallExpr); ok {
			idx[ce] = i
		}
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		bin, ok := node.(*syntax.BinaryCmd)
		if !ok {
			return true
		}
		leftCe, rightCe := callExprOf(bin.X), callExprOf(bin.Y)
		if leftCe == nil || rightCe == nil {
			return true
		}
		li, lok := idx[leftCe]
		ri, rok := idx[rightCe]
		if !lok || !rok {
			return true
		}
		switch bin.Op {
		case syntax.Pipe, syntax.PipeAll:
			(*calls)[ri].PipeFrom = &(*calls)[li]
			(*calls)[li].PipeTo = &(*calls)[ri]
		default: // AndStmt, OrStmt, semi
			(*calls)[ri].LogicalChain = append((*calls)[ri].LogicalChain, &(*calls)[li])
		}
		return true
	})
}

// callExprOf returns the *syntax.CallExpr at the leaf of stmt if stmt
// is a CallExpr or a nested BinaryCmd collapsing to a CallExpr.
// Returns nil otherwise.
func callExprOf(stmt *syntax.Stmt) *syntax.CallExpr {
	if stmt == nil {
		return nil
	}
	switch cmd := stmt.Cmd.(type) {
	case *syntax.CallExpr:
		return cmd
	case *syntax.BinaryCmd:
		if l := callExprOf(cmd.X); l != nil {
			return l
		}
		return callExprOf(cmd.Y)
	}
	return nil
}

func callFromCallExpr(c *syntax.CallExpr, stmt *syntax.Stmt, inSubshell bool) Call {
	out := Call{
		InSubshell: inSubshell,
		Node:       c,
		Stmt:       stmt,
		HasFlag:    map[string]bool{},
	}
	if len(c.Args) == 0 {
		return out
	}
	for _, w := range c.Args {
		s := w.Lit()
		out.Args = append(out.Args, s)
		if len(s) > 0 && s[0] == '-' {
			out.Flags = append(out.Flags, s)
			out.HasFlag[s] = true
		}
	}
	out.Name = out.Args[0]
	return out
}