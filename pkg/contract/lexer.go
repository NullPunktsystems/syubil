package contract

import (
	"fmt"
	"unicode"
)

type tokenItem struct {
	kind TokenKind
	text string
	col  int // 1-based byte column
}

type lexer struct {
	src string
	pos int
}

func tokenize(src string) ([]tokenItem, error) {
	l := &lexer{src: src}
	var out []tokenItem
	for {
		tok, err := l.next()
		if err != nil {
			return nil, err
		}
		out = append(out, tok)
		if tok.kind == TokEOF {
			return out, nil
		}
	}
}

func (l *lexer) skipSpace() {
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			l.pos++
			continue
		}
		break
	}
}

func (l *lexer) next() (tokenItem, error) {
	l.skipSpace()
	if l.pos >= len(l.src) {
		return tokenItem{kind: TokEOF, col: l.pos + 1}, nil
	}

	start := l.pos
	col := start + 1
	c := l.src[l.pos]

	switch c {
	case '(':
		l.pos++
		return tokenItem{kind: TokLParen, text: "(", col: col}, nil
	case ')':
		l.pos++
		return tokenItem{kind: TokRParen, text: ")", col: col}, nil
	case ',':
		l.pos++
		return tokenItem{kind: TokComma, text: ",", col: col}, nil
	case '.':
		if l.pos+1 < len(l.src) && isDigit(l.src[l.pos+1]) {
			return l.scanNumber()
		}
		l.pos++
		return tokenItem{kind: TokDot, text: ".", col: col}, nil
	case '+':
		l.pos++
		return tokenItem{kind: TokPlus, text: "+", col: col}, nil
	case '-':
		l.pos++
		return tokenItem{kind: TokMinus, text: "-", col: col}, nil
	case '*':
		l.pos++
		return tokenItem{kind: TokStar, text: "*", col: col}, nil
	case '/':
		l.pos++
		return tokenItem{kind: TokSlash, text: "/", col: col}, nil
	case '!':
		if l.peek(1) == '=' {
			l.pos += 2
			return tokenItem{kind: TokNE, text: "!=", col: col}, nil
		}
		l.pos++
		return tokenItem{kind: TokNot, text: "!", col: col}, nil
	case '<':
		if l.peek(1) == '=' {
			l.pos += 2
			return tokenItem{kind: TokLE, text: "<=", col: col}, nil
		}
		l.pos++
		return tokenItem{kind: TokLT, text: "<", col: col}, nil
	case '>':
		if l.peek(1) == '=' {
			l.pos += 2
			return tokenItem{kind: TokGE, text: ">=", col: col}, nil
		}
		l.pos++
		return tokenItem{kind: TokGT, text: ">", col: col}, nil
	case '=':
		if l.peek(1) == '=' {
			l.pos += 2
			return tokenItem{kind: TokEQ, text: "==", col: col}, nil
		}
		if l.peek(1) == '>' {
			l.pos += 2
			return tokenItem{kind: TokImplies, text: "=>", col: col}, nil
		}
		return tokenItem{}, Diagnostic{Col: col, Message: "unexpected '=' (use '==' for equality or '=>' for implication)", Raw: l.src}
	case '&':
		if l.peek(1) == '&' {
			l.pos += 2
			return tokenItem{kind: TokAnd, text: "&&", col: col}, nil
		}
		return tokenItem{}, Diagnostic{Col: col, Message: "unexpected '&' (use '&&' for logical AND)", Raw: l.src}
	case '|':
		if l.peek(1) == '|' {
			l.pos += 2
			return tokenItem{kind: TokOr, text: "||", col: col}, nil
		}
		return tokenItem{}, Diagnostic{Col: col, Message: "unexpected '|' (use '||' for logical OR)", Raw: l.src}
	}

	if isDigit(c) {
		return l.scanNumber()
	}
	if isIdentStart(c) {
		return l.scanIdent(), nil
	}

	return tokenItem{}, Diagnostic{
		Col:     col,
		Message: fmt.Sprintf("unexpected character %q", c),
		Raw:     l.src,
	}
}

func (l *lexer) peek(offset int) byte {
	idx := l.pos + offset
	if idx >= len(l.src) {
		return 0
	}
	return l.src[idx]
}

func (l *lexer) scanNumber() (tokenItem, error) {
	start := l.pos
	col := start + 1
	seenDot := false
	seenExp := false

	for l.pos < len(l.src) {
		c := l.src[l.pos]
		if isDigit(c) || c == '_' {
			l.pos++
			continue
		}
		if c == '.' && !seenDot && !seenExp {
			seenDot = true
			l.pos++
			continue
		}
		if (c == 'e' || c == 'E') && !seenExp {
			seenExp = true
			l.pos++
			if l.pos < len(l.src) && (l.src[l.pos] == '+' || l.src[l.pos] == '-') {
				l.pos++
			}
			if l.pos >= len(l.src) || !isDigit(l.src[l.pos]) {
				return tokenItem{}, Diagnostic{Col: l.pos + 1, Message: "malformed exponent in numeric literal", Raw: l.src}
			}
			continue
		}
		break
	}

	text := l.src[start:l.pos]
	return tokenItem{kind: TokNumber, text: text, col: col}, nil
}

func (l *lexer) scanIdent() tokenItem {
	start := l.pos
	col := start + 1
	for l.pos < len(l.src) && isIdentPart(l.src[l.pos]) {
		l.pos++
	}
	text := l.src[start:l.pos]
	switch text {
	case "true", "false":
		return tokenItem{kind: TokBool, text: text, col: col}
	case "nil":
		return tokenItem{kind: TokNil, text: text, col: col}
	case "NaN", "Inf":
		return tokenItem{kind: TokNumber, text: text, col: col}
	default:
		return tokenItem{kind: TokIdent, text: text, col: col}
	}
}

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b >= 0x80 && unicode.IsLetter(rune(b))
}

func isIdentPart(b byte) bool {
	return isIdentStart(b) || isDigit(b)
}
