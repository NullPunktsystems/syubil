// Package contract parses and represents Syubil formal verification directives
// embedded in standard Go doc comments (//syubil:* and //prove:*).
package contract

import (
	"fmt"
	"go/token"
	"strings"
)

// DirectiveKind identifies a Syubil contract directive.
type DirectiveKind int

const (
	KindUnknown DirectiveKind = iota
	KindRequires
	KindEnsures
	KindNoNaN
	KindNoDivZero
	KindNoOOB
	KindNoNil
	KindNoOverflow
	KindPure
	KindNoPanic
	KindInvariant
)

// String returns the canonical directive name.
func (k DirectiveKind) String() string {
	switch k {
	case KindRequires:
		return "requires"
	case KindEnsures:
		return "ensures"
	case KindNoNaN:
		return "no_nan"
	case KindNoDivZero:
		return "no_div_zero"
	case KindNoOOB:
		return "no_oob"
	case KindNoNil:
		return "no_nil"
	case KindNoOverflow:
		return "no_overflow"
	case KindPure:
		return "pure"
	case KindNoPanic:
		return "no_panic"
	case KindInvariant:
		return "invariant"
	default:
		return "unknown"
	}
}

// Directive represents a single parsed //syubil:* or //prove:* comment line.
type Directive struct {
	Kind   DirectiveKind
	Prefix string // "syubil" or "prove"
	Raw    string
	Expr   Expr
	Pos    token.Pos
	File   string
	Line   int
	Col    int
}

// FuncContract holds all parsed contract directives attached to a Go function.
type FuncContract struct {
	FuncName   string
	RecvType   string
	Pos        token.Pos
	File       string
	Line       int
	Requires   []Directive
	Ensures    []Directive
	NoNaN      bool
	NoDivZero  bool
	NoOOB      bool
	NoNil      bool
	NoOverflow bool
	Pure       bool
	NoPanic    bool
	Invariants []Directive
	Directives []Directive
}

// Empty reports whether the function has no contract directives.
func (fc *FuncContract) Empty() bool {
	return fc == nil || len(fc.Directives) == 0
}

// Diagnostic describes a syntax or directive error in a contract comment.
type Diagnostic struct {
	File    string
	Line    int
	Col     int
	Message string
	Raw     string
}

func (d Diagnostic) Error() string {
	if d.File != "" && d.Line > 0 {
		if d.Col > 0 {
			return fmt.Sprintf("%s:%d:%d: %s", d.File, d.Line, d.Col, d.Message)
		}
		return fmt.Sprintf("%s:%d: %s", d.File, d.Line, d.Message)
	}
	if d.Col > 0 {
		return fmt.Sprintf("col %d: %s", d.Col, d.Message)
	}
	return d.Message
}

// TokenKind identifies lexical tokens inside contract expressions.
type TokenKind int

const (
	TokEOF TokenKind = iota
	TokIdent
	TokNumber
	TokBool
	TokNil
	TokLParen
	TokRParen
	TokComma
	TokDot
	TokNot
	TokPlus
	TokMinus
	TokStar
	TokSlash
	TokLT
	TokLE
	TokGT
	TokGE
	TokEQ
	TokNE
	TokAnd
	TokOr
	TokImplies
)

// String returns the printable form of an operator or token kind.
func (t TokenKind) String() string {
	switch t {
	case TokEOF:
		return "EOF"
	case TokIdent:
		return "identifier"
	case TokNumber:
		return "number"
	case TokBool:
		return "bool"
	case TokNil:
		return "nil"
	case TokLParen:
		return "("
	case TokRParen:
		return ")"
	case TokComma:
		return ","
	case TokDot:
		return "."
	case TokNot:
		return "!"
	case TokPlus:
		return "+"
	case TokMinus:
		return "-"
	case TokStar:
		return "*"
	case TokSlash:
		return "/"
	case TokLT:
		return "<"
	case TokLE:
		return "<="
	case TokGT:
		return ">"
	case TokGE:
		return ">="
	case TokEQ:
		return "=="
	case TokNE:
		return "!="
	case TokAnd:
		return "&&"
	case TokOr:
		return "||"
	case TokImplies:
		return "=>"
	default:
		return "?"
	}
}

// Expr is a node in a contract expression AST.
type Expr interface {
	exprNode()
	String() string
}

func exprString(e Expr) string {
	if e == nil {
		return "<nil>"
	}
	return e.String()
}

// IdentExpr references a variable, parameter, or result name.
type IdentExpr struct {
	Name string
}

func (*IdentExpr) exprNode() {}
func (e *IdentExpr) String() string {
	if e == nil {
		return "<nil>"
	}
	return e.Name
}

// SelectorExpr represents a field access such as p.X.
type SelectorExpr struct {
	X   Expr
	Sel string
}

func (*SelectorExpr) exprNode() {}
func (e *SelectorExpr) String() string {
	if e == nil {
		return "<nil>"
	}
	return exprString(e.X) + "." + e.Sel
}

// NumberExpr represents a numeric literal (integer, float, NaN, or Inf).
type NumberExpr struct {
	Raw      string
	FloatVal float64
	IntVal   int64
	IsInt    bool
}

func (*NumberExpr) exprNode() {}
func (e *NumberExpr) String() string {
	if e == nil {
		return "<nil>"
	}
	return e.Raw
}

// BoolExpr represents true or false.
type BoolExpr struct {
	Val bool
}

func (*BoolExpr) exprNode() {}
func (e *BoolExpr) String() string {
	if e == nil {
		return "<nil>"
	}
	if e.Val {
		return "true"
	}
	return "false"
}

// NilExpr represents the nil literal.
type NilExpr struct{}

func (*NilExpr) exprNode()      {}
func (*NilExpr) String() string { return "nil" }

// UnaryExpr represents a prefix unary operation (!, -, +).
type UnaryExpr struct {
	Op TokenKind
	X  Expr
}

func (*UnaryExpr) exprNode() {}
func (e *UnaryExpr) String() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("(%s%s)", e.Op, exprString(e.X))
}

// BinaryExpr represents a binary logical, comparison, or arithmetic operation.
type BinaryExpr struct {
	Op    TokenKind
	Left  Expr
	Right Expr
}

func (*BinaryExpr) exprNode() {}
func (e *BinaryExpr) String() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("(%s %s %s)", exprString(e.Left), e.Op, exprString(e.Right))
}

// CallExpr represents a built-in contract predicate or function call
// such as finite(x), nan(x), nonnil(p), len(s), or abs(x).
type CallExpr struct {
	Name string
	Args []Expr
}

func (*CallExpr) exprNode() {}
func (e *CallExpr) String() string {
	if e == nil {
		return "<nil>"
	}
	parts := make([]string, len(e.Args))
	for i, a := range e.Args {
		parts[i] = exprString(a)
	}
	return fmt.Sprintf("%s(%s)", e.Name, strings.Join(parts, ", "))
}
