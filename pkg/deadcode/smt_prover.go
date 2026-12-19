// SPDX-License-Identifier: Apache-2.0

package deadcode

import (
	"fmt"
	"go/ast"
	"go/token"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
	"github.com/NullPunktsystems/syubil/pkg/smt"
)

type varKind uint8

const (
	kindUnknown varKind = iota
	kindInt
	kindInt8
	kindInt16
	kindInt32
	kindInt64
	kindUint
	kindUint8
	kindUint16
	kindUint32
	kindUint64
	kindFloat
	kindBool
)

func (k varKind) isInteger() bool {
	return k >= kindInt && k <= kindUint64
}

func (k varKind) isUnsigned() bool {
	return k >= kindUint && k <= kindUint64
}

func (k varKind) isNumeric() bool {
	return k >= kindInt && k <= kindFloat
}

type constVal struct {
	isBool bool
	bval   bool
	isNum  bool
	nval   int64
}

func collectPackageConsts(files []*ast.File) map[string]constVal {
	consts := make(map[string]constVal)
	for _, f := range files {
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, name := range vs.Names {
					if name == nil || name.Name == "_" {
						continue
					}
					if i < len(vs.Values) {
						if cv, ok := evalConstExpr(vs.Values[i], consts); ok {
							consts[name.Name] = cv
							continue
						}
					}
					// Record as known const even if value is iota or complex expression.
					consts[name.Name] = constVal{}
				}
			}
		}
	}
	return consts
}

func evalConstExpr(e ast.Expr, consts map[string]constVal) (constVal, bool) {
	switch v := e.(type) {
	case *ast.ParenExpr:
		return evalConstExpr(v.X, consts)
	case *ast.Ident:
		if v.Name == "true" {
			return constVal{isBool: true, bval: true}, true
		}
		if v.Name == "false" {
			return constVal{isBool: true, bval: false}, true
		}
		if cv, ok := consts[v.Name]; ok && (cv.isBool || cv.isNum) {
			return cv, true
		}
	case *ast.BasicLit:
		if v.Kind == token.INT {
			n, err := strconv.ParseInt(v.Value, 0, 64)
			if err == nil {
				return constVal{isNum: true, nval: n}, true
			}
		}
	case *ast.UnaryExpr:
		inner, ok := evalConstExpr(v.X, consts)
		if !ok {
			return constVal{}, false
		}
		if v.Op == token.NOT && inner.isBool {
			return constVal{isBool: true, bval: !inner.bval}, true
		}
		if v.Op == token.SUB && inner.isNum {
			return constVal{isNum: true, nval: -inner.nval}, true
		}
		if v.Op == token.ADD && inner.isNum {
			return inner, true
		}
	}
	return constVal{}, false
}

type funcProver struct {
	fset       *token.FileSet
	pkgName    string
	fnName     string
	fd         *ast.FuncDecl
	imports    importMap
	pkgConsts  map[string]constVal
	localConst map[string]constVal
	opts       Options

	solver    *smt.Solver
	varTypes  map[string]varKind
	ssaVer    map[string]int
	curSSA    map[string]string
	findings  []report.Finding
	lenSymIdx int
}

func newFuncProver(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl, imports importMap, pkgConsts map[string]constVal, opts Options) *funcProver {
	fp := &funcProver{
		fset:       fset,
		pkgName:    pkgName,
		fnName:     fnName,
		fd:         fd,
		imports:    imports,
		pkgConsts:  pkgConsts,
		localConst: make(map[string]constVal),
		opts:       opts,
		solver:     smt.NewSolver(),
		varTypes:   make(map[string]varKind),
		ssaVer:     make(map[string]int),
		curSSA:     make(map[string]string),
	}
	fp.seedParams()
	return fp
}

func (p *funcProver) seedParams() {
	if p.fd.Type == nil {
		return
	}
	addFields := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, field := range fl.List {
			k := classifyType(field.Type)
			for _, name := range field.Names {
				if name == nil || name.Name == "_" {
					continue
				}
				p.varTypes[name.Name] = k
				p.freshSSA(name.Name)
			}
		}
	}
	addFields(p.fd.Type.Params)
	addFields(p.fd.Type.Results)
}

func classifyType(e ast.Expr) varKind {
	id, ok := e.(*ast.Ident)
	if !ok {
		return kindUnknown
	}
	switch id.Name {
	case "int":
		return kindInt
	case "int8":
		return kindInt8
	case "int16":
		return kindInt16
	case "int32", "rune":
		return kindInt32
	case "int64":
		return kindInt64
	case "uint", "uintptr":
		return kindUint
	case "uint8", "byte":
		return kindUint8
	case "uint16":
		return kindUint16
	case "uint32":
		return kindUint32
	case "uint64":
		return kindUint64
	case "float32", "float64":
		return kindFloat
	case "bool":
		return kindBool
	default:
		return kindUnknown
	}
}

func (p *funcProver) freshSSA(name string) string {
	v := p.ssaVer[name]
	p.ssaVer[name] = v + 1
	sym := fmt.Sprintf("%s#%d", name, v)
	p.curSSA[name] = sym
	p.assertTypeBounds(sym, p.varTypes[name])
	return sym
}

func (p *funcProver) getSSA(name string) string {
	if sym, ok := p.curSSA[name]; ok {
		return sym
	}
	return p.freshSSA(name)
}

func (p *funcProver) assertTypeBounds(sym string, k varKind) {
	switch k {
	case kindUint, kindUint32, kindUint64:
		p.solver.Assert(smt.GE(0, smt.TI(1, sym)))
	case kindUint8:
		p.solver.Assert(smt.GE(0, smt.TI(1, sym)))
		p.solver.Assert(smt.LE(255, smt.TI(1, sym)))
	case kindUint16:
		p.solver.Assert(smt.GE(0, smt.TI(1, sym)))
		p.solver.Assert(smt.LE(65535, smt.TI(1, sym)))
	case kindInt8:
		p.solver.Assert(smt.GE(-128, smt.TI(1, sym)))
		p.solver.Assert(smt.LE(127, smt.TI(1, sym)))
	case kindInt16:
		p.solver.Assert(smt.GE(-32768, smt.TI(1, sym)))
		p.solver.Assert(smt.LE(32767, smt.TI(1, sym)))
	}
}

func (p *funcProver) cloneSSA() map[string]string {
	cp := make(map[string]string, len(p.curSSA))
	for k, v := range p.curSSA {
		cp[k] = v
	}
	return cp
}

func (p *funcProver) analyze() {
	p.analyzeBlock(p.fd.Body.List)
}

// analyzeBlock walks a statement list and returns true if control unconditionally
// terminates (never falls through to the statement after the block).
func (p *funcProver) analyzeBlock(stmts []ast.Stmt) bool {
	terminated := false
	termKind := ""

	for _, stmt := range stmts {
		// A label can be targeted by a goto, so reachability resets.
		if ls, ok := stmt.(*ast.LabeledStmt); ok {
			terminated = false
			termKind = ""
			stmt = ls.Stmt
			if stmt == nil {
				continue
			}
		}

		if terminated {
			p.findings = append(p.findings, makeFinding(
				p.fset,
				"unreachable_code",
				p.pkgName,
				p.fnName,
				stmt.Pos(),
				report.SeverityWarning,
				fmt.Sprintf("unreachable statement after unconditional %s", termKind),
				"Remove dead statements following an unconditional terminator",
			))
			// Report once per dead tail to avoid flooding noise.
			return true
		}

		if t, kind := p.analyzeStmt(stmt); t {
			terminated = true
			termKind = kind
		}
	}
	return terminated
}

func (p *funcProver) analyzeStmt(stmt ast.Stmt) (bool, string) {
	switch s := stmt.(type) {
	case *ast.ReturnStmt:
		return true, "return"
	case *ast.BranchStmt:
		switch s.Tok {
		case token.BREAK:
			return true, "break"
		case token.CONTINUE:
			return true, "continue"
		case token.GOTO:
			return true, "goto"
		}
	case *ast.ExprStmt:
		if ce, ok := s.X.(*ast.CallExpr); ok {
			if kind, ok := p.isTerminatingCall(ce); ok {
				return true, kind
			}
		}
	case *ast.BlockStmt:
		if p.analyzeBlock(s.List) {
			return true, "block"
		}
	case *ast.DeclStmt:
		p.handleDeclStmt(s)
	case *ast.AssignStmt:
		p.handleAssignStmt(s)
	case *ast.IncDecStmt:
		p.handleIncDecStmt(s)
	case *ast.IfStmt:
		return p.handleIfStmt(s)
	case *ast.ForStmt:
		p.handleForStmt(s)
	case *ast.RangeStmt:
		p.handleRangeStmt(s)
	case *ast.SwitchStmt:
		return p.handleSwitchStmt(s)
	case *ast.TypeSwitchStmt:
		p.handleTypeSwitchStmt(s)
	case *ast.SelectStmt:
		for _, c := range s.Body.List {
			if cc, ok := c.(*ast.CommClause); ok {
				saved := p.cloneSSA()
				p.solver.Push()
				p.analyzeBlock(cc.Body)
				p.solver.Pop()
				p.curSSA = saved
			}
		}
		p.havocModified(s.Body)
	}
	return false, ""
}

func (p *funcProver) isTerminatingCall(ce *ast.CallExpr) (string, bool) {
	if id, ok := ce.Fun.(*ast.Ident); ok && id.Name == "panic" {
		return "panic", true
	}
	if p.imports.matchCall(ce, "os", "Exit") {
		return "os.Exit", true
	}
	if p.imports.matchCall(ce, "log", "Fatal") ||
		p.imports.matchCall(ce, "log", "Fatalf") ||
		p.imports.matchCall(ce, "log", "Fatalln") {
		return "log.Fatal", true
	}
	return "", false
}

func (p *funcProver) handleDeclStmt(ds *ast.DeclStmt) {
	gd, ok := ds.Decl.(*ast.GenDecl)
	if !ok {
		return
	}
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		if gd.Tok == token.CONST {
			for i, name := range vs.Names {
				if name == nil || name.Name == "_" {
					continue
				}
				if i < len(vs.Values) {
					if cv, ok := evalConstExpr(vs.Values[i], p.allConsts()); ok {
						p.localConst[name.Name] = cv
						continue
					}
				}
				p.localConst[name.Name] = constVal{}
			}
			continue
		}
		if gd.Tok == token.VAR {
			declaredKind := classifyType(vs.Type)
			for i, name := range vs.Names {
				if name == nil || name.Name == "_" {
					continue
				}
				k := declaredKind
				if k == kindUnknown && i < len(vs.Values) {
					k = p.inferExprKind(vs.Values[i])
				}
				p.varTypes[name.Name] = k
				if i < len(vs.Values) {
					p.assignLinear(name.Name, vs.Values[i])
				} else {
					sym := p.freshSSA(name.Name)
					if k.isNumeric() {
						p.solver.Assert(smt.EQ(0, smt.TI(1, sym)))
					}
				}
			}
		}
	}
}

func (p *funcProver) handleAssignStmt(as *ast.AssignStmt) {
	if len(as.Lhs) == len(as.Rhs) {
		for i, lhs := range as.Lhs {
			id, ok := lhs.(*ast.Ident)
			if !ok || id.Name == "_" {
				continue
			}
			rhs := as.Rhs[i]
			switch as.Tok {
			case token.DEFINE, token.ASSIGN:
				if as.Tok == token.DEFINE || p.varTypes[id.Name] == kindUnknown {
					if k := p.inferExprKind(rhs); k != kindUnknown {
						p.varTypes[id.Name] = k
					}
				}
				p.assignLinear(id.Name, rhs)
			case token.ADD_ASSIGN:
				p.assignCompound(id.Name, token.ADD, rhs)
			case token.SUB_ASSIGN:
				p.assignCompound(id.Name, token.SUB, rhs)
			default:
				p.freshSSA(id.Name)
			}
		}
		return
	}
	// Multi-return assignment (e.g. a, err := f()): havoc all LHS idents.
	for _, lhs := range as.Lhs {
		if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" {
			p.freshSSA(id.Name)
		}
	}
}

func (p *funcProver) handleIncDecStmt(s *ast.IncDecStmt) {
	id, ok := s.X.(*ast.Ident)
	if !ok || id.Name == "_" {
		return
	}
	oldSym := p.getSSA(id.Name)
	newSym := p.freshSSA(id.Name)
	if s.Tok == token.INC {
		p.solver.Assert(smt.EQ(1, smt.TI(1, newSym), smt.TI(-1, oldSym)))
	} else if s.Tok == token.DEC {
		p.solver.Assert(smt.EQ(-1, smt.TI(1, newSym), smt.TI(-1, oldSym)))
	}
}

func (p *funcProver) assignCompound(name string, op token.Token, rhs ast.Expr) {
	oldSym := p.getSSA(name)
	lin, ok := p.extractLinear(rhs)
	newSym := p.freshSSA(name)
	if !ok {
		return
	}
	// newSym - oldSym ± lin.terms == ± lin.offset
	terms := []smt.LinTerm{smt.TI(1, newSym), smt.TI(-1, oldSym)}
	sign := int64(-1)
	rhsConst := lin.offset
	if op == token.SUB {
		sign = 1
		rhsConst = -lin.offset
	}
	for v, c := range lin.coeffs {
		terms = append(terms, smt.TI(sign*c, v))
	}
	p.solver.Assert(smt.Constraint{Terms: terms, Op: smt.OpEQ, RHS: smt.RatInt(rhsConst)})
}

func (p *funcProver) assignLinear(name string, rhs ast.Expr) {
	lin, ok := p.extractLinear(rhs)
	newSym := p.freshSSA(name)
	if !ok {
		return
	}
	terms := []smt.LinTerm{smt.TI(1, newSym)}
	for v, c := range lin.coeffs {
		terms = append(terms, smt.TI(-c, v))
	}
	p.solver.Assert(smt.Constraint{Terms: terms, Op: smt.OpEQ, RHS: smt.RatInt(lin.offset)})
}

func (p *funcProver) inferExprKind(e ast.Expr) varKind {
	switch v := e.(type) {
	case *ast.ParenExpr:
		return p.inferExprKind(v.X)
	case *ast.BasicLit:
		if v.Kind == token.INT {
			return kindInt
		}
		if v.Kind == token.FLOAT {
			return kindFloat
		}
	case *ast.Ident:
		if v.Name == "true" || v.Name == "false" {
			return kindBool
		}
		if k, ok := p.varTypes[v.Name]; ok {
			return k
		}
	case *ast.CallExpr:
		if id, ok := v.Fun.(*ast.Ident); ok {
			if id.Name == "len" || id.Name == "cap" {
				return kindUint // non-negative integer
			}
			if k := classifyType(id); k != kindUnknown {
				return k
			}
		}
	case *ast.BinaryExpr:
		lk := p.inferExprKind(v.X)
		rk := p.inferExprKind(v.Y)
		if lk.isInteger() && rk.isInteger() {
			return kindInt
		}
		if lk == kindFloat || rk == kindFloat {
			return kindFloat
		}
	}
	return kindUnknown
}

func (p *funcProver) allConsts() map[string]constVal {
	if len(p.localConst) == 0 {
		return p.pkgConsts
	}
	merged := make(map[string]constVal, len(p.pkgConsts)+len(p.localConst))
	for k, v := range p.pkgConsts {
		merged[k] = v
	}
	for k, v := range p.localConst {
		merged[k] = v
	}
	return merged
}

func (p *funcProver) isConstOrPlatformGuard(cond ast.Expr) bool {
	if cond == nil {
		return false
	}
	if !p.opts.FlagLiteralBoolGuards {
		if id, ok := stripParens(cond).(*ast.Ident); ok && (id.Name == "true" || id.Name == "false") {
			return true
		}
	}
	hasIdent := false
	allConstOrPlatform := true
	consts := p.allConsts()

	ast.Inspect(cond, func(n ast.Node) bool {
		if !allConstOrPlatform {
			return false
		}
		switch v := n.(type) {
		case *ast.SelectorExpr:
			if p.imports.isRuntimePlatformSel(v) {
				hasIdent = true
				return false
			}
			allConstOrPlatform = false
			return false
		case *ast.CallExpr:
			allConstOrPlatform = false
			return false
		case *ast.Ident:
			if v.Name == "true" || v.Name == "false" {
				return true
			}
			if _, isC := consts[v.Name]; isC {
				hasIdent = true
				return true
			}
			allConstOrPlatform = false
			return false
		}
		return true
	})

	if !p.opts.FlagConstGuards && hasIdent && allConstOrPlatform {
		return true
	}
	return false
}

func (p *funcProver) handleIfStmt(s *ast.IfStmt) (bool, string) {
	if s.Init != nil {
		p.analyzeStmt(s.Init)
	}

	truth, reason := p.proveGuard(s.Cond)
	if truth == truthAlwaysFalse {
		p.findings = append(p.findings, makeFinding(
			p.fset,
			"unreachable_branch",
			p.pkgName,
			p.fnName,
			s.Cond.Pos(),
			report.SeverityWarning,
			fmt.Sprintf("unreachable if-branch: %s", reason),
			"Remove dead branch or fix the contradictory condition",
		))
	} else if truth == truthAlwaysTrue {
		if s.Else != nil {
			p.findings = append(p.findings, makeFinding(
				p.fset,
				"unreachable_branch",
				p.pkgName,
				p.fnName,
				s.Else.Pos(),
				report.SeverityWarning,
				fmt.Sprintf("unreachable else-branch: %s", reason),
				"Remove dead else-branch and simplify the tautological guard",
			))
		} else {
			p.findings = append(p.findings, makeFinding(
				p.fset,
				"tautological_guard",
				p.pkgName,
				p.fnName,
				s.Cond.Pos(),
				report.SeverityWarning,
				fmt.Sprintf("always-true guard: %s", reason),
				"Simplify redundant condition or verify intended bounds",
			))
		}
	}

	savedSSA := p.cloneSSA()

	// Analyze then-branch under Cond.
	thenTerm := false
	if truth != truthAlwaysFalse {
		p.solver.Push()
		p.assertPathCondition(s.Cond, false)
		thenTerm = p.analyzeBlock(s.Body.List)
		p.solver.Pop()
	} else {
		thenTerm = true // dead branch cannot fall through
	}
	thenSSA := p.cloneSSA()
	p.curSSA = savedSSA

	// Analyze else-branch under !Cond.
	elseTerm := false
	if s.Else != nil {
		if truth != truthAlwaysTrue {
			p.solver.Push()
			p.assertPathCondition(s.Cond, true)
			switch el := s.Else.(type) {
			case *ast.BlockStmt:
				elseTerm = p.analyzeBlock(el.List)
			case *ast.IfStmt:
				elseTerm, _ = p.handleIfStmt(el)
			}
			p.solver.Pop()
		} else {
			elseTerm = true // dead else cannot fall through
		}
	}
	elseSSA := p.cloneSSA()

	if thenTerm && elseTerm {
		return true, "if/else"
	}

	// If then-branch unconditionally terminates and there is no else, !Cond holds after the if!
	if thenTerm && s.Else == nil {
		p.curSSA = savedSSA
		p.assertPathCondition(s.Cond, true)
		return false, ""
	}
	if thenTerm && !elseTerm {
		p.curSSA = elseSSA
		p.assertPathCondition(s.Cond, true)
		return false, ""
	}
	if elseTerm && !thenTerm {
		p.curSSA = thenSSA
		p.assertPathCondition(s.Cond, false)
		return false, ""
	}

	// Both branches may fall through: restore pre-if SSA and havoc variables modified in either branch.
	p.curSSA = savedSSA
	p.havocModified(s.Body)
	if s.Else != nil {
		p.havocModified(s.Else)
	}
	return false, ""
}

func (p *funcProver) handleForStmt(s *ast.ForStmt) {
	if s.Init != nil {
		p.analyzeStmt(s.Init)
	}
	// Havoc all variables modified in the loop before analyzing cond/body to prevent loop-carried FPs.
	p.havocModified(s.Body)
	if s.Post != nil {
		p.havocModified(s.Post)
	}
	p.solver.Push()
	if s.Cond != nil {
		p.assertPathCondition(s.Cond, false)
	}
	p.analyzeBlock(s.Body.List)
	p.solver.Pop()
	p.havocModified(s.Body)
}

func (p *funcProver) handleRangeStmt(s *ast.RangeStmt) {
	p.havocModified(s.Body)
	if id, ok := s.Key.(*ast.Ident); ok && id.Name != "_" {
		p.varTypes[id.Name] = kindUint
		p.freshSSA(id.Name)
	}
	if id, ok := s.Value.(*ast.Ident); ok && id.Name != "_" {
		p.freshSSA(id.Name)
	}
	p.solver.Push()
	p.analyzeBlock(s.Body.List)
	p.solver.Pop()
	p.havocModified(s.Body)
}

func (p *funcProver) handleSwitchStmt(s *ast.SwitchStmt) (bool, string) {
	if s.Init != nil {
		p.analyzeStmt(s.Init)
	}
	hasDefault := false
	allTerm := true
	saved := p.cloneSSA()

	for _, item := range s.Body.List {
		cc, ok := item.(*ast.CaseClause)
		if !ok {
			continue
		}
		if cc.List == nil {
			hasDefault = true
		}
		p.curSSA = cloneMap(saved)
		p.solver.Push()
		// Tagless switch: check if single-expression case is provably dead.
		if s.Tag == nil && len(cc.List) == 1 {
			truth, reason := p.proveGuard(cc.List[0])
			if truth == truthAlwaysFalse {
				p.findings = append(p.findings, makeFinding(
					p.fset,
					"unreachable_branch",
					p.pkgName,
					p.fnName,
					cc.Pos(),
					report.SeverityWarning,
					fmt.Sprintf("unreachable switch case: %s", reason),
					"Remove dead switch case or fix contradictory condition",
				))
			}
			p.assertPathCondition(cc.List[0], false)
		}
		term := p.analyzeBlock(cc.Body)
		hasFallthrough := endsWithFallthrough(cc.Body)
		p.solver.Pop()
		if !term || hasFallthrough {
			allTerm = false
		}
	}

	p.curSSA = saved
	p.havocModified(s.Body)
	if hasDefault && allTerm {
		return true, "switch"
	}
	return false, ""
}

func (p *funcProver) handleTypeSwitchStmt(s *ast.TypeSwitchStmt) {
	if s.Init != nil {
		p.analyzeStmt(s.Init)
	}
	saved := p.cloneSSA()
	for _, item := range s.Body.List {
		cc, ok := item.(*ast.CaseClause)
		if !ok {
			continue
		}
		p.curSSA = cloneMap(saved)
		p.solver.Push()
		p.analyzeBlock(cc.Body)
		p.solver.Pop()
	}
	p.curSSA = saved
	p.havocModified(s.Body)
}

func (p *funcProver) havocModified(node ast.Node) {
	if node == nil {
		return
	}
	ast.Inspect(node, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range s.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" {
					p.freshSSA(id.Name)
				}
			}
		case *ast.IncDecStmt:
			if id, ok := s.X.(*ast.Ident); ok && id.Name != "_" {
				p.freshSSA(id.Name)
			}
		}
		return true
	})
}

func endsWithFallthrough(stmts []ast.Stmt) bool {
	if len(stmts) == 0 {
		return false
	}
	bs, ok := stmts[len(stmts)-1].(*ast.BranchStmt)
	return ok && bs.Tok == token.FALLTHROUGH
}

func stripParens(e ast.Expr) ast.Expr {
	for {
		pe, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = pe.X
	}
}

func flattenBinOp(e ast.Expr, op token.Token) []ast.Expr {
	e = stripParens(e)
	if be, ok := e.(*ast.BinaryExpr); ok && be.Op == op {
		return append(flattenBinOp(be.X, op), flattenBinOp(be.Y, op)...)
	}
	return []ast.Expr{e}
}

func negateRelOp(op token.Token) token.Token {
	switch op {
	case token.LSS:
		return token.GEQ
	case token.LEQ:
		return token.GTR
	case token.GTR:
		return token.LEQ
	case token.GEQ:
		return token.LSS
	case token.EQL:
		return token.NEQ
	case token.NEQ:
		return token.EQL
	default:
		return op
	}
}

func cloneMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func formatRelOp(op token.Token) string {
	return strings.TrimSpace(op.String())
}
