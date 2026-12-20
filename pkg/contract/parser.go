package contract

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

const maxParseDepth = 128

// ParseExpr parses a contract expression string into an AST.
func ParseExpr(input string) (Expr, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, Diagnostic{Col: 1, Message: "empty contract expression", Raw: input}
	}
	toks, err := tokenize(trimmed)
	if err != nil {
		return nil, err
	}
	p := &parser{tokens: toks, raw: trimmed}
	expr, err := p.parseImplies()
	if err != nil {
		return nil, err
	}
	if p.cur().kind != TokEOF {
		return nil, Diagnostic{
			Col:     p.cur().col,
			Message: fmt.Sprintf("unexpected token %q after expression", p.cur().text),
			Raw:     trimmed,
		}
	}
	return expr, nil
}

// ParseDirectiveLine parses a single comment line (with or without leading "//").
// It returns (directive, true, nil) when the line is a valid //syubil: or //prove:
// directive, (zero, false, nil) for ordinary comments, or (zero, true, err) for a
// malformed directive.
func ParseDirectiveLine(line string) (Directive, bool, error) {
	s := strings.TrimSpace(line)
	if strings.HasPrefix(s, "//") {
		s = strings.TrimSpace(s[2:])
	}

	var prefix, rest string
	switch {
	case strings.HasPrefix(s, "syubil:"):
		prefix = "syubil"
		rest = s[len("syubil:"):]
	case strings.HasPrefix(s, "prove:"):
		prefix = "prove"
		rest = s[len("prove:"):]
	default:
		return Directive{}, false, nil
	}

	rest = strings.TrimSpace(rest)
	if rest == "" {
		return Directive{}, true, Diagnostic{
			Col:     1,
			Message: fmt.Sprintf("missing directive name after %s:", prefix),
			Raw:     line,
		}
	}

	// Split directive keyword from optional expression body.
	name := rest
	body := ""
	if idx := strings.IndexAny(rest, " \t"); idx >= 0 {
		name = rest[:idx]
		body = strings.TrimSpace(rest[idx+1:])
	}

	dir := Directive{
		Prefix: prefix,
		Raw:    strings.TrimSpace(line),
	}

	switch name {
	case "case", "error_case", "table", "prop", "roundtrip", "idempotent",
		"state_machine", "scenario", "method", "ignore", "ignore-file",
		"ignore-secret", "no_alloc", "zero_alloc":
		// Non-contract syubil directives owned by pkg/testspec, pkg/config, or pkg/alloccheck.
		return Directive{}, false, nil
	case "requires":
		dir.Kind = KindRequires
	case "ensures":
		dir.Kind = KindEnsures
	case "no_nan":
		dir.Kind = KindNoNaN
	case "no_div_zero":
		dir.Kind = KindNoDivZero
	case "no_oob":
		dir.Kind = KindNoOOB
	case "no_nil":
		dir.Kind = KindNoNil
	case "no_overflow":
		dir.Kind = KindNoOverflow
	case "pure":
		dir.Kind = KindPure
	case "no_panic":
		dir.Kind = KindNoPanic
	case "invariant":
		dir.Kind = KindInvariant
	default:
		return Directive{}, true, Diagnostic{
			Col:     1,
			Message: fmt.Sprintf("unknown directive %q (expected requires, ensures, invariant, no_nan, no_div_zero, no_oob, no_nil, no_overflow, pure, or no_panic)", name),
			Raw:     line,
		}
	}

	switch dir.Kind {
	case KindRequires, KindEnsures, KindInvariant:
		if body == "" {
			return Directive{}, true, Diagnostic{
				Col:     1,
				Message: fmt.Sprintf("directive %s requires a boolean expression", name),
				Raw:     line,
			}
		}
		expr, err := ParseExpr(body)
		if err != nil {
			return Directive{}, true, err
		}
		dir.Expr = expr
	default:
		if body != "" {
			return Directive{}, true, Diagnostic{
				Col:     1,
				Message: fmt.Sprintf("directive %s takes no arguments, got %q", name, body),
				Raw:     line,
			}
		}
	}

	return dir, true, nil
}

type parser struct {
	tokens []tokenItem
	pos    int
	raw    string
	depth  int
}

func (p *parser) cur() tokenItem {
	if p.pos >= len(p.tokens) {
		return tokenItem{kind: TokEOF}
	}
	return p.tokens[p.pos]
}

func (p *parser) advance() tokenItem {
	tok := p.cur()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return tok
}

func (p *parser) enter() error {
	p.depth++
	if p.depth > maxParseDepth {
		return Diagnostic{Col: p.cur().col, Message: "expression nesting exceeds maximum depth", Raw: p.raw}
	}
	return nil
}

func (p *parser) leave() {
	p.depth--
}

func (p *parser) parseImplies() (Expr, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer p.leave()

	left, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.cur().kind == TokImplies {
		p.advance()
		right, err := p.parseImplies()
		if err != nil {
			return nil, err
		}
		return &BinaryExpr{Op: TokImplies, Left: left, Right: right}, nil
	}
	return left, nil
}

func (p *parser) parseOr() (Expr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == TokOr {
		p.advance()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &BinaryExpr{Op: TokOr, Left: left, Right: right}
	}
	return left, nil
}

func (p *parser) parseAnd() (Expr, error) {
	left, err := p.parseCompare()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == TokAnd {
		p.advance()
		right, err := p.parseCompare()
		if err != nil {
			return nil, err
		}
		left = &BinaryExpr{Op: TokAnd, Left: left, Right: right}
	}
	return left, nil
}

func isComparison(k TokenKind) bool {
	switch k {
	case TokLT, TokLE, TokGT, TokGE, TokEQ, TokNE:
		return true
	default:
		return false
	}
}

// parseCompare parses comparisons, supporting chained comparisons such as
// "0 <= i < len(s)" by desugaring them to "(0 <= i) && (i < len(s))".
func (p *parser) parseCompare() (Expr, error) {
	first, err := p.parseAdd()
	if err != nil {
		return nil, err
	}
	if !isComparison(p.cur().kind) {
		return first, nil
	}

	var result Expr
	prev := first
	for isComparison(p.cur().kind) {
		op := p.advance().kind
		next, err := p.parseAdd()
		if err != nil {
			return nil, err
		}
		cmp := &BinaryExpr{Op: op, Left: prev, Right: next}
		if result == nil {
			result = cmp
		} else {
			result = &BinaryExpr{Op: TokAnd, Left: result, Right: cmp}
		}
		prev = next
	}
	return result, nil
}

func (p *parser) parseAdd() (Expr, error) {
	left, err := p.parseMul()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == TokPlus || p.cur().kind == TokMinus {
		op := p.advance().kind
		right, err := p.parseMul()
		if err != nil {
			return nil, err
		}
		left = &BinaryExpr{Op: op, Left: left, Right: right}
	}
	return left, nil
}

func (p *parser) parseMul() (Expr, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == TokStar || p.cur().kind == TokSlash {
		op := p.advance().kind
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = &BinaryExpr{Op: op, Left: left, Right: right}
	}
	return left, nil
}

func (p *parser) parseUnary() (Expr, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer p.leave()

	switch p.cur().kind {
	case TokNot, TokMinus, TokPlus:
		op := p.advance().kind
		x, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return &UnaryExpr{Op: op, X: x}, nil
	default:
		return p.parsePrimary()
	}
}

func (p *parser) parsePrimary() (Expr, error) {
	tok := p.cur()
	switch tok.kind {
	case TokNumber:
		p.advance()
		return parseNumber(tok, p.raw)
	case TokBool:
		p.advance()
		return &BoolExpr{Val: tok.text == "true"}, nil
	case TokNil:
		p.advance()
		return &NilExpr{}, nil
	case TokLParen:
		p.advance()
		inner, err := p.parseImplies()
		if err != nil {
			return nil, err
		}
		if p.cur().kind != TokRParen {
			return nil, Diagnostic{
				Col:     p.cur().col,
				Message: fmt.Sprintf("expected ')', got %q", p.cur().text),
				Raw:     p.raw,
			}
		}
		p.advance()
		return p.parsePostfix(inner)
	case TokIdent:
		p.advance()
		if p.cur().kind == TokLParen {
			p.advance()
			var args []Expr
			if p.cur().kind != TokRParen {
				for {
					arg, err := p.parseImplies()
					if err != nil {
						return nil, err
					}
					args = append(args, arg)
					if p.cur().kind == TokComma {
						p.advance()
						continue
					}
					break
				}
			}
			if p.cur().kind != TokRParen {
				return nil, Diagnostic{
					Col:     p.cur().col,
					Message: fmt.Sprintf("expected ')' after arguments to %s, got %q", tok.text, p.cur().text),
					Raw:     p.raw,
				}
			}
			p.advance()
			return p.parsePostfix(&CallExpr{Name: tok.text, Args: args})
		}
		return p.parsePostfix(&IdentExpr{Name: tok.text})
	default:
		return nil, Diagnostic{
			Col:     tok.col,
			Message: fmt.Sprintf("expected expression, got %s", tok.kind),
			Raw:     p.raw,
		}
	}
}

func (p *parser) parsePostfix(base Expr) (Expr, error) {
	for p.cur().kind == TokDot {
		p.advance()
		sel := p.cur()
		if sel.kind != TokIdent {
			return nil, Diagnostic{
				Col:     sel.col,
				Message: fmt.Sprintf("expected field name after '.', got %s", sel.kind),
				Raw:     p.raw,
			}
		}
		p.advance()
		base = &SelectorExpr{X: base, Sel: sel.text}
	}
	return base, nil
}

func parseNumber(tok tokenItem, raw string) (*NumberExpr, error) {
	if tok.text == "NaN" {
		return &NumberExpr{Raw: "NaN", FloatVal: math.NaN()}, nil
	}
	if tok.text == "Inf" {
		return &NumberExpr{Raw: "Inf", FloatVal: math.Inf(1)}, nil
	}
	clean := strings.ReplaceAll(tok.text, "_", "")
	if !strings.ContainsAny(clean, ".eE") {
		if iv, err := strconv.ParseInt(clean, 10, 64); err == nil {
			return &NumberExpr{
				Raw:      tok.text,
				FloatVal: float64(iv),
				IntVal:   iv,
				IsInt:    true,
			}, nil
		}
	}
	fv, err := strconv.ParseFloat(clean, 64)
	if err != nil {
		return nil, Diagnostic{
			Col:     tok.col,
			Message: fmt.Sprintf("invalid numeric literal %q", tok.text),
			Raw:     raw,
		}
	}
	return &NumberExpr{
		Raw:      tok.text,
		FloatVal: fv,
		IsInt:    false,
	}, nil
}
