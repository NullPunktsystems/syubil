package infer

import (
	"go/ast"
	"go/token"
	"strconv"
	"strings"
)

type paramKind int

const (
	paramOther paramKind = iota
	paramFloat
	paramInt
	paramSlice
	paramPointer
)

type funcEnv struct {
	params     map[string]paramKind
	retTypes   []paramKind
	retNames   []string
	hasErrRet  bool
	isFloatRet bool

	// Top-level early-return guards discovered in the function body.
	nanGuarded     map[string]bool
	infGuarded     map[string]bool
	nonZeroGuarded map[string]bool // variable known != 0 after early return
	posGuarded     map[string]bool // variable known > 0 after early return
	nonNegGuarded  map[string]bool // variable known >= 0 after early return
	nonEmptySlice  map[string]bool // slice known len(s) > 0
	minSliceLen    map[string]int  // slice known len(s) >= k
	nilGuarded     map[string]bool // pointer known != nil
	idxGuarded     map[string]map[string]bool // slice -> index var known in bounds
	orderedPairs   map[string]bool // "lo<=hi"
	// Guards that reject invalid inputs with an error or panic -> //syubil:requires
	requiresClauses []guardClause
}

type guardClause struct {
	expr   string
	reason string
}

func buildFuncEnv(fn *ast.FuncDecl) *funcEnv {
	env := &funcEnv{
		params:         make(map[string]paramKind),
		nanGuarded:     make(map[string]bool),
		infGuarded:     make(map[string]bool),
		nonZeroGuarded: make(map[string]bool),
		posGuarded:     make(map[string]bool),
		nonNegGuarded:  make(map[string]bool),
		nonEmptySlice:  make(map[string]bool),
		minSliceLen:    make(map[string]int),
		nilGuarded:     make(map[string]bool),
		idxGuarded:     make(map[string]map[string]bool),
		orderedPairs:   make(map[string]bool),
	}
	if fn.Type == nil {
		return env
	}
	if fn.Type.Params != nil {
		for _, field := range fn.Type.Params.List {
			k := classifyType(field.Type)
			for _, name := range field.Names {
				if name.Name != "_" {
					env.params[name.Name] = k
				}
			}
		}
	}
	if fn.Type.Results != nil {
		for _, field := range fn.Type.Results.List {
			k := classifyType(field.Type)
			isErr := isErrorType(field.Type)
			if isErr {
				env.hasErrRet = true
			}
			if len(field.Names) == 0 {
				env.retTypes = append(env.retTypes, k)
				env.retNames = append(env.retNames, "")
			} else {
				for _, name := range field.Names {
					env.retTypes = append(env.retTypes, k)
					env.retNames = append(env.retNames, name.Name)
				}
			}
		}
	}
	if len(env.retTypes) > 0 && env.retTypes[0] == paramFloat {
		env.isFloatRet = true
	}
	return env
}

func classifyType(expr ast.Expr) paramKind {
	switch t := expr.(type) {
	case *ast.Ident:
		switch t.Name {
		case "float32", "float64":
			return paramFloat
		case "int", "int8", "int16", "int32", "int64",
			"uint", "uint8", "uint16", "uint32", "uint64", "uintptr", "byte", "rune":
			return paramInt
		}
	case *ast.ArrayType:
		if t.Len == nil {
			return paramSlice
		}
	case *ast.StarExpr:
		return paramPointer
	}
	return paramOther
}

func isErrorType(expr ast.Expr) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == "error"
}

// collectTopLevelGuards inspects top-level early-exit `if cond { return/panic }`
// statements and records facts that hold for all subsequent statements.
func (env *funcEnv) collectTopLevelGuards(body *ast.BlockStmt) {
	if body == nil {
		return
	}
	for _, stmt := range body.List {
		ifStmt, ok := stmt.(*ast.IfStmt)
		if !ok || ifStmt.Else != nil {
			continue
		}
		if !blockAlwaysExits(ifStmt.Body) {
			continue
		}
		isReject := blockRejectsInput(ifStmt.Body)
		env.applyNegatedGuard(ifStmt.Cond, isReject)
	}
}

func blockAlwaysExits(b *ast.BlockStmt) bool {
	if b == nil || len(b.List) == 0 {
		return false
	}
	last := b.List[len(b.List)-1]
	switch s := last.(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.ExprStmt:
		if call, ok := s.X.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "panic" {
				return true
			}
		}
	}
	return false
}

func blockRejectsInput(b *ast.BlockStmt) bool {
	if b == nil || len(b.List) == 0 {
		return false
	}
	last := b.List[len(b.List)-1]
	switch s := last.(type) {
	case *ast.ExprStmt:
		if call, ok := s.X.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "panic" {
				return true
			}
		}
	case *ast.ReturnStmt:
		for _, res := range s.Results {
			if call, ok := res.(*ast.CallExpr); ok {
				name := callFuncName(call)
				if strings.Contains(name, "Errorf") || strings.Contains(name, "errors.New") || strings.HasPrefix(name, "err") {
					return true
				}
			}
			if id, ok := res.(*ast.Ident); ok && strings.HasPrefix(strings.ToLower(id.Name), "err") {
				return true
			}
		}
	}
	return false
}

// applyNegatedGuard records facts implied by `!(cond)` after an early exit.
func (env *funcEnv) applyNegatedGuard(cond ast.Expr, isReject bool) {
	cond = unwrapParen(cond)
	switch c := cond.(type) {
	case *ast.BinaryExpr:
		// If `if A || B { return }`, then after it both !A and !B hold.
		if c.Op == token.LOR {
			env.applyNegatedGuard(c.X, isReject)
			env.applyNegatedGuard(c.Y, isReject)
			return
		}
		env.applyNegatedComparison(c, isReject)
	case *ast.CallExpr:
		name := callFuncName(c)
		if len(c.Args) >= 1 {
			if v := exprKey(c.Args[0]); v != "" {
				switch name {
				case "math.IsNaN":
					env.nanGuarded[v] = true
					if isReject && env.isParam(v) {
						env.addRequires("!nan("+v+")", "early-exit guard on math.IsNaN("+v+")")
					}
				case "math.IsInf":
					env.infGuarded[v] = true
					if isReject && env.isParam(v) {
						env.addRequires("finite("+v+")", "early-exit guard on math.IsInf("+v+")")
					}
				}
			}
		}
	}
}

func (env *funcEnv) applyNegatedComparison(bin *ast.BinaryExpr, isReject bool) {
	// Pattern: len(s) == 0, len(s) < k, len(s) <= k
	if sliceName, ok := lenCallArg(bin.X); ok {
		if k, ok := intLitValue(bin.Y); ok {
			switch bin.Op {
			case token.EQL:
				if k == 0 {
					env.nonEmptySlice[sliceName] = true
					env.setMinSliceLen(sliceName, 1)
					if isReject && env.isParam(sliceName) {
						env.addRequires("len("+sliceName+") > 0", "early-exit guard on len("+sliceName+") == 0")
					}
				}
			case token.LSS:
				// !(len(s) < k) => len(s) >= k
				if k > 0 {
					env.nonEmptySlice[sliceName] = true
					env.setMinSliceLen(sliceName, int(k))
					if isReject && env.isParam(sliceName) {
						env.addRequires("len("+sliceName+") >= "+strconv.FormatInt(k, 10), "early-exit length guard")
					}
				}
			case token.LEQ:
				// !(len(s) <= k) => len(s) >= k+1
				if k >= 0 {
					env.nonEmptySlice[sliceName] = true
					env.setMinSliceLen(sliceName, int(k+1))
				}
			}
			return
		}
	}

	// Pattern: i >= len(s) or i < 0
	if sliceName, ok := lenCallArg(bin.Y); ok {
		if idx := exprKey(bin.X); idx != "" && (bin.Op == token.GEQ || bin.Op == token.GTR) {
			env.markIdxGuarded(sliceName, idx)
			return
		}
	}

	// Pattern: math.Abs(d) < eps or math.Abs(d) <= eps
	if call, ok := unwrapParen(bin.X).(*ast.CallExpr); ok && callFuncName(call) == "math.Abs" && len(call.Args) == 1 {
		if v := exprKey(call.Args[0]); v != "" && (bin.Op == token.LSS || bin.Op == token.LEQ) {
			env.nonZeroGuarded[v] = true
			if isReject && env.isParam(v) {
				env.addRequires(v+" != 0", "early-exit guard on math.Abs("+v+")")
			}
			return
		}
	}

	// Pattern: p == nil
	if isNilIdent(bin.Y) && bin.Op == token.EQL {
		if v := exprKey(bin.X); v != "" {
			env.nilGuarded[v] = true
			if isReject && env.isParam(v) {
				env.addRequires("nonnil("+v+")", "early-exit nil guard on "+v)
			}
			return
		}
	}
	if isNilIdent(bin.X) && bin.Op == token.EQL {
		if v := exprKey(bin.Y); v != "" {
			env.nilGuarded[v] = true
			if isReject && env.isParam(v) {
				env.addRequires("nonnil("+v+")", "early-exit nil guard on "+v)
			}
			return
		}
	}

	// Pattern: x == 0, x <= 0, x < 0, x < eps
	if val, ok := floatLitValue(bin.Y); ok {
		if v := exprKey(bin.X); v != "" {
			switch bin.Op {
			case token.EQL:
				if val == 0 {
					env.nonZeroGuarded[v] = true
					if isReject && env.isParam(v) {
						env.addRequires(v+" != 0", "early-exit zero guard on "+v)
					}
				}
			case token.LEQ:
				if val >= 0 {
					env.nonZeroGuarded[v] = true
					env.posGuarded[v] = true
					env.nonNegGuarded[v] = true
					if isReject && env.isParam(v) && val == 0 {
						env.addRequires(v+" > 0", "early-exit positivity guard on "+v)
					}
				}
			case token.LSS:
				if val == 0 {
					env.nonNegGuarded[v] = true
					if isReject && env.isParam(v) {
						env.addRequires(v+" >= 0", "early-exit non-negative guard on "+v)
					}
				} else if val > 0 {
					env.nonZeroGuarded[v] = true
					env.posGuarded[v] = true
					env.nonNegGuarded[v] = true
				}
			}
			return
		}
	}

	// Pattern: lo > hi => after early exit, lo <= hi
	if bin.Op == token.GTR {
		lx, rx := exprKey(bin.X), exprKey(bin.Y)
		if lx != "" && rx != "" && env.isParam(lx) && env.isParam(rx) {
			env.orderedPairs[lx+"<="+rx] = true
			if isReject {
				env.addRequires(lx+" <= "+rx, "early-exit ordering guard "+lx+" > "+rx)
			}
		}
	}
}

func (env *funcEnv) setMinSliceLen(s string, n int) {
	if n > env.minSliceLen[s] {
		env.minSliceLen[s] = n
	}
}

func (env *funcEnv) markIdxGuarded(sliceName, idx string) {
	if env.idxGuarded[sliceName] == nil {
		env.idxGuarded[sliceName] = make(map[string]bool)
	}
	env.idxGuarded[sliceName][idx] = true
}

func (env *funcEnv) isParam(name string) bool {
	_, ok := env.params[name]
	return ok
}

func (env *funcEnv) addRequires(expr, reason string) {
	for _, existing := range env.requiresClauses {
		if existing.expr == expr {
			return
		}
	}
	env.requiresClauses = append(env.requiresClauses, guardClause{expr: expr, reason: reason})
}

// localScope tracks facts valid inside the current enclosing if/for block.
type localScope struct {
	nonZero       map[string]bool
	pos           map[string]bool
	nonNeg        map[string]bool
	nonNil        map[string]bool
	nanGuarded    map[string]bool
	rangeVars     map[string]string // idxVar -> sliceName
	loopBounds    map[string]string // idxVar -> sliceName (for i := 0; i < len(s); i++)
	idxInBounds   map[string]map[string]bool
	minSliceLen   map[string]int
}

func newLocalScope() *localScope {
	return &localScope{
		nonZero:     make(map[string]bool),
		pos:         make(map[string]bool),
		nonNeg:      make(map[string]bool),
		nonNil:      make(map[string]bool),
		nanGuarded:  make(map[string]bool),
		rangeVars:   make(map[string]string),
		loopBounds:  make(map[string]string),
		idxInBounds: make(map[string]map[string]bool),
		minSliceLen: make(map[string]int),
	}
}

func (s *localScope) clone() *localScope {
	c := newLocalScope()
	for k, v := range s.nonZero {
		c.nonZero[k] = v
	}
	for k, v := range s.pos {
		c.pos[k] = v
	}
	for k, v := range s.nonNeg {
		c.nonNeg[k] = v
	}
	for k, v := range s.nonNil {
		c.nonNil[k] = v
	}
	for k, v := range s.nanGuarded {
		c.nanGuarded[k] = v
	}
	for k, v := range s.rangeVars {
		c.rangeVars[k] = v
	}
	for k, v := range s.loopBounds {
		c.loopBounds[k] = v
	}
	for sl, m := range s.idxInBounds {
		c.idxInBounds[sl] = make(map[string]bool, len(m))
		for k, v := range m {
			c.idxInBounds[sl][k] = v
		}
	}
	for k, v := range s.minSliceLen {
		c.minSliceLen[k] = v
	}
	return c
}

// applyPositiveCond records facts that hold inside the THEN branch of `if cond`.
func (s *localScope) applyPositiveCond(cond ast.Expr) {
	cond = unwrapParen(cond)
	switch c := cond.(type) {
	case *ast.BinaryExpr:
		if c.Op == token.LAND {
			s.applyPositiveCond(c.X)
			s.applyPositiveCond(c.Y)
			return
		}
		if sliceName, ok := lenCallArg(c.X); ok {
			if k, ok := intLitValue(c.Y); ok {
				switch c.Op {
				case token.GTR:
					if int(k+1) > s.minSliceLen[sliceName] {
						s.minSliceLen[sliceName] = int(k + 1)
					}
				case token.GEQ:
					if int(k) > s.minSliceLen[sliceName] {
						s.minSliceLen[sliceName] = int(k)
					}
				case token.NEQ:
					if k == 0 && s.minSliceLen[sliceName] < 1 {
						s.minSliceLen[sliceName] = 1
					}
				}
			}
			return
		}
		if sliceName, ok := lenCallArg(c.Y); ok && c.Op == token.LSS {
			if idx := exprKey(c.X); idx != "" {
				if s.idxInBounds[sliceName] == nil {
					s.idxInBounds[sliceName] = make(map[string]bool)
				}
				s.idxInBounds[sliceName][idx] = true
			}
			return
		}
		if call, ok := unwrapParen(c.X).(*ast.CallExpr); ok && callFuncName(call) == "math.Abs" && len(call.Args) == 1 {
			if v := exprKey(call.Args[0]); v != "" && (c.Op == token.GTR || c.Op == token.GEQ) {
				s.nonZero[v] = true
			}
			return
		}
		if isNilIdent(c.Y) && c.Op == token.NEQ {
			if v := exprKey(c.X); v != "" {
				s.nonNil[v] = true
			}
			return
		}
		if isNilIdent(c.X) && c.Op == token.NEQ {
			if v := exprKey(c.Y); v != "" {
				s.nonNil[v] = true
			}
			return
		}
		if val, ok := floatLitValue(c.Y); ok {
			if v := exprKey(c.X); v != "" {
				switch c.Op {
				case token.NEQ:
					if val == 0 {
						s.nonZero[v] = true
					}
				case token.GTR:
					if val >= 0 {
						s.nonZero[v] = true
						s.pos[v] = true
						s.nonNeg[v] = true
					}
				case token.GEQ:
					if val > 0 {
						s.nonZero[v] = true
						s.pos[v] = true
						s.nonNeg[v] = true
					} else if val == 0 {
						s.nonNeg[v] = true
					}
				}
			}
		}
	case *ast.UnaryExpr:
		if c.Op == token.NOT {
			if call, ok := unwrapParen(c.X).(*ast.CallExpr); ok && callFuncName(call) == "math.IsNaN" && len(call.Args) == 1 {
				if v := exprKey(call.Args[0]); v != "" {
					s.nanGuarded[v] = true
				}
			}
		}
	}
}
