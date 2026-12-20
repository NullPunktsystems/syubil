package taint

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strings"
)

const maxSummaryIterations = 6

type funcNode struct {
	key         string
	displayName string
	decl        *ast.FuncDecl
	imports     importMap
	paramNames  []string
	paramIndex  map[string]int
}

type varTaint struct {
	params     map[int]bool
	fromHTTP   bool
	sourceExpr string
	joined     bool
	sanitized  SanitizerMask
}

func (vt varTaint) clone() varTaint {
	cp := varTaint{
		fromHTTP:   vt.fromHTTP,
		sourceExpr: vt.sourceExpr,
		joined:     vt.joined,
		sanitized:  vt.sanitized,
	}
	if len(vt.params) > 0 {
		cp.params = make(map[int]bool, len(vt.params))
		for k := range vt.params {
			cp.params[k] = true
		}
	}
	return cp
}

func (vt varTaint) isTaintedFor(sink SinkKind) bool {
	if vt.sanitized.Blocks(sink) {
		return false
	}
	return vt.fromHTTP || len(vt.params) > 0
}

func mergeVarTaint(a, b varTaint) varTaint {
	out := a.clone()
	if b.fromHTTP {
		out.fromHTTP = true
		if out.sourceExpr == "" {
			out.sourceExpr = b.sourceExpr
		}
	}
	if b.joined {
		out.joined = true
	}
	if len(b.params) > 0 {
		if out.params == nil {
			out.params = make(map[int]bool, len(b.params))
		}
		for k := range b.params {
			out.params[k] = true
		}
	}
	// Intersection of sanitizers: only sanitized if BOTH inputs are sanitized.
	if a.fromHTTP || len(a.params) > 0 {
		if b.fromHTTP || len(b.params) > 0 {
			out.sanitized = a.sanitized & b.sanitized
		} else {
			out.sanitized = a.sanitized
		}
	} else if b.fromHTTP || len(b.params) > 0 {
		out.sanitized = b.sanitized
	}
	return out
}

// AnalyzeSources parses in-memory Go files for pkgName and runs inter-procedural
// taint analysis across the package callgraph.
func AnalyzeSources(pkgName string, files map[string]string) (*Result, error) {
	fset := token.NewFileSet()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	parsed := make([]*ast.File, 0, len(names))
	for _, name := range names {
		f, err := parser.ParseFile(fset, name, files[name], parser.ParseComments)
		if err != nil {
			return nil, fmt.Errorf("taint: parse %s: %w", name, err)
		}
		parsed = append(parsed, f)
	}
	return AnalyzeFiles(fset, pkgName, parsed), nil
}

// AnalyzeFiles runs inter-procedural callgraph taint analysis over already-parsed
// AST files belonging to a single Go package.
func AnalyzeFiles(fset *token.FileSet, pkgName string, files []*ast.File) *Result {
	return AnalyzeFilesWithOptions(fset, pkgName, files, Options{})
}

// AnalyzeFilesWithOptions runs inter-procedural callgraph taint analysis with
// optional custom sources, sinks, and sanitizers.
func AnalyzeFilesWithOptions(fset *token.FileSet, pkgName string, files []*ast.File, opts Options) *Result {
	eng := &engine{
		fset:      fset,
		pkgName:   pkgName,
		opts:      opts,
		funcs:     make(map[string]*funcNode),
		byShort:   make(map[string][]*funcNode),
		summaries: make(map[string]*funcSummary),
	}

	// 1. Index all non-test functions in the package.
	for _, f := range files {
		if fset != nil && strings.HasSuffix(fset.Position(f.Pos()).Filename, "_test.go") {
			continue
		}
		im := buildImportMap(f)
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			key, display := formatFuncKey(fd)
			params := collectParamNames(fd)
			pidx := make(map[string]int, len(params))
			for i, p := range params {
				if p != "" && p != "_" {
					pidx[p] = i
				}
			}
			fn := &funcNode{
				key:         key,
				displayName: display,
				decl:        fd,
				imports:     im,
				paramNames:  params,
				paramIndex:  pidx,
			}
			eng.funcs[key] = fn
			eng.order = append(eng.order, fn)
			eng.byShort[fd.Name.Name] = append(eng.byShort[fd.Name.Name], fn)
			eng.summaries[key] = &funcSummary{
				key:            key,
				displayName:    display,
				paramNames:     params,
				returnFrom:     make(map[int]bool),
				validatesParam: make(map[int]SanitizerMask),
				paramSinks:     make(map[int][]paramSink),
			}
		}
	}

	// 2. Iteratively compute bottom-up function summaries until fixed point.
	for iter := 0; iter < maxSummaryIterations; iter++ {
		changed := false
		for _, fn := range eng.order {
			if eng.computeSummary(fn) {
				changed = true
			}
		}
		if !changed {
			break
		}
	}

	// 3. Top-down source-to-sink inter-procedural flow reporting.
	flows := eng.collectFlows()

	sanitizers := make(map[string]SanitizerMask)
	for _, sum := range eng.summaries {
		mask := sum.returnSan
		for _, vm := range sum.validatesParam {
			mask |= vm
		}
		if mask != SanitizeNone {
			sanitizers[sum.displayName] = mask
		}
	}

	return &Result{
		Flows:         flows,
		Sanitizers:    sanitizers,
		CallGraphSize: len(eng.order),
	}
}

type engine struct {
	fset      *token.FileSet
	pkgName   string
	opts      Options
	funcs     map[string]*funcNode
	order     []*funcNode
	byShort   map[string][]*funcNode
	summaries map[string]*funcSummary
}

func (e *engine) resolveCallee(ce *ast.CallExpr, caller *funcNode) *funcNode {
	switch fun := ce.Fun.(type) {
	case *ast.Ident:
		return e.funcs[fun.Name]
	case *ast.SelectorExpr:
		// If X is an imported package alias, this is an external call, not local.
		if id, ok := fun.X.(*ast.Ident); ok {
			if _, isPkg := caller.imports.aliasToPath[id.Name]; isPkg {
				return nil
			}
		}
		// Match method name within the same package (preferring same receiver type if available).
		cands := e.byShort[fun.Sel.Name]
		if len(cands) == 1 {
			return cands[0]
		}
		if len(cands) > 1 {
			if dot := strings.IndexByte(caller.key, '.'); dot > 0 {
				recvType := caller.key[:dot]
				if exact, ok := e.funcs[recvType+"."+fun.Sel.Name]; ok {
					return exact
				}
			}
			return cands[0]
		}
	}
	return nil
}

// buildLocalState computes per-variable taint state inside fn, applying
// explicit sanitizers, containment guards, and callee summaries.
func (e *engine) buildLocalState(fn *funcNode) (map[string]varTaint, map[string]SanitizerMask) {
	vars := make(map[string]varTaint, len(fn.paramNames)+8)
	for i, p := range fn.paramNames {
		if p != "" && p != "_" {
			vars[p] = varTaint{params: map[int]bool{i: true}}
		}
	}

	// Pre-scan function-level path containment checks (filepath.Rel + boundary,
	// filepath.IsLocal, os.OpenRoot, strings.HasPrefix, ".." check, validator helpers).
	checkedSan := make(map[string]SanitizerMask)
	globalPathSan := false
	relVars := make(map[string]bool)

	ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if len(node.Rhs) == 1 && len(node.Lhs) >= 1 {
				if ce, ok := node.Rhs[0].(*ast.CallExpr); ok {
					if fn.imports.matchCall(ce, "path/filepath", "Rel") {
						if lhs := exprIdentName(node.Lhs[0]); lhs != "" && lhs != "_" {
							relVars[lhs] = true
						}
						for _, arg := range ce.Args {
							for _, id := range collectExprIdents(arg) {
								checkedSan[id] |= SanitizePath
							}
						}
					}
				}
			}
		case *ast.CallExpr:
			if fn.imports.matchCall(node, "path/filepath", "IsLocal") ||
				fn.imports.matchCall(node, "os", "OpenRoot") {
				globalPathSan = true
				for _, arg := range node.Args {
					for _, id := range collectExprIdents(arg) {
						checkedSan[id] |= SanitizePath
					}
				}
			}
			if fn.imports.matchCall(node, "path/filepath", "Rel") {
				for _, arg := range node.Args {
					for _, id := range collectExprIdents(arg) {
						checkedSan[id] |= SanitizePath
					}
				}
			}
			if fn.imports.matchCall(node, "strings", "HasPrefix") && len(node.Args) >= 2 {
				for _, arg := range node.Args {
					for _, id := range collectExprIdents(arg) {
						checkedSan[id] |= SanitizePath
					}
				}
				if lit, ok := isStringLit(node.Args[1]); ok && strings.HasPrefix(lit, "..") {
					globalPathSan = true
				}
			}
			if (fn.imports.matchCall(node, "strings", "Contains") || fn.imports.matchCall(node, "strings", "ContainsAny")) && len(node.Args) >= 2 {
				if lit, ok := isStringLit(node.Args[1]); ok && (strings.Contains(lit, "..") || strings.Contains(lit, "/")) {
					for _, id := range collectExprIdents(node.Args[0]) {
						checkedSan[id] |= SanitizePath
					}
				}
			}
			// Callee validator helper: if validatePath(base, p) is called, mark arg sanitized.
			if callee := e.resolveCallee(node, fn); callee != nil {
				sum := e.summaries[callee.key]
				for argIdx, mask := range sum.validatesParam {
					if argIdx < len(node.Args) {
						for _, id := range collectExprIdents(node.Args[argIdx]) {
							checkedSan[id] |= mask
						}
					}
				}
			}
		}
		return true
	})

	if len(relVars) > 0 && globalPathSan {
		for k := range vars {
			checkedSan[k] |= SanitizePath
		}
	}

	// Propagate assignments in source order (two passes handle simple re-assignments).
	for pass := 0; pass < 2; pass++ {
		ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
			as, ok := n.(*ast.AssignStmt)
			if !ok || len(as.Rhs) == 0 {
				return true
			}
			for i, lhs := range as.Lhs {
				lhsName := exprIdentName(lhs)
				if lhsName == "" || lhsName == "_" {
					continue
				}
				rhsIdx := i
				if len(as.Rhs) == 1 {
					rhsIdx = 0
				}
				if rhsIdx >= len(as.Rhs) {
					continue
				}
				vt := e.evalExprTaint(as.Rhs[rhsIdx], fn, vars, checkedSan)
				if mask := checkedSan[lhsName]; mask != SanitizeNone {
					vt.sanitized |= mask
				}
				vars[lhsName] = vt
			}
			return true
		})
	}

	// Apply checkedSan to all tracked vars.
	for name, mask := range checkedSan {
		if vt, ok := vars[name]; ok {
			vt.sanitized |= mask
			vars[name] = vt
		}
	}
	return vars, checkedSan
}

func (e *engine) evalExprTaint(expr ast.Expr, fn *funcNode, vars map[string]varTaint, checkedSan map[string]SanitizerMask) varTaint {
	if expr == nil || isConstStringExpr(expr) {
		return varTaint{}
	}
	if src, ok := isUntrustedSourceExpr(expr, fn.imports); ok {
		return varTaint{fromHTTP: true, sourceExpr: src}
	}
	if src, ok := e.matchCustomSource(expr); ok {
		return varTaint{fromHTTP: true, sourceExpr: src}
	}

	switch x := expr.(type) {
	case *ast.ParenExpr:
		return e.evalExprTaint(x.X, fn, vars, checkedSan)
	case *ast.Ident:
		if vt, ok := vars[x.Name]; ok {
			cp := vt.clone()
			if mask := checkedSan[x.Name]; mask != SanitizeNone {
				cp.sanitized |= mask
			}
			return cp
		}
		return varTaint{}
	case *ast.BinaryExpr:
		lt := e.evalExprTaint(x.X, fn, vars, checkedSan)
		rt := e.evalExprTaint(x.Y, fn, vars, checkedSan)
		return mergeVarTaint(lt, rt)
	case *ast.CallExpr:
		// Direct stdlib or custom sanitizer call.
		if mask := callSanitizerMask(x, fn.imports); mask != SanitizeNone {
			return varTaint{sanitized: mask}
		}
		if e.matchCustomSanitizer(x) {
			return varTaint{sanitized: SanitizeAll}
		}
		// filepath.Join / path.Join propagates taint from args[1..] (and arg[0] if HTTP-tainted).
		if isFilepathJoin(x, fn.imports) {
			var combined varTaint
			for i, arg := range x.Args {
				at := e.evalExprTaint(arg, fn, vars, checkedSan)
				if at.sanitized.Blocks(SinkPathTraversal) {
					continue
				}
				if at.fromHTTP || (i > 0 && len(at.params) > 0) {
					combined = mergeVarTaint(combined, at)
					combined.joined = true
				}
			}
			return combined
		}
		// filepath.Clean / filepath.Abs preserves taint & join status.
		if (fn.imports.matchCall(x, "path/filepath", "Clean") || fn.imports.matchCall(x, "path/filepath", "Abs")) && len(x.Args) == 1 {
			return e.evalExprTaint(x.Args[0], fn, vars, checkedSan)
		}
		// fmt.Sprintf propagates taint from format args (index >= 1).
		if fn.imports.matchCall(x, "fmt", "Sprintf") {
			var combined varTaint
			for _, arg := range x.Args {
				at := e.evalExprTaint(arg, fn, vars, checkedSan)
				combined = mergeVarTaint(combined, at)
			}
			return combined
		}
		// Local callee summary propagation.
		if callee := e.resolveCallee(x, fn); callee != nil {
			sum := e.summaries[callee.key]
			var out varTaint
			if sum.returnsUntrust {
				out.fromHTTP = true
				out.sourceExpr = callee.displayName + "(...)"
			}
			for pIdx := range sum.returnFrom {
				if pIdx < len(x.Args) {
					at := e.evalExprTaint(x.Args[pIdx], fn, vars, checkedSan)
					out = mergeVarTaint(out, at)
				}
			}
			if sum.returnSan != SanitizeNone {
				out.sanitized |= sum.returnSan
			}
			return out
		}
		// string(b) / []byte(s) type conversions preserve taint.
		if len(x.Args) == 1 {
			if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "string" {
				return e.evalExprTaint(x.Args[0], fn, vars, checkedSan)
			}
			if _, ok := x.Fun.(*ast.ArrayType); ok {
				return e.evalExprTaint(x.Args[0], fn, vars, checkedSan)
			}
		}
	}
	return varTaint{}
}

func (e *engine) computeSummary(fn *funcNode) bool {
	sum := e.summaries[fn.key]
	vars, checkedSan := e.buildLocalState(fn)
	changed := false

	// Record parameter validators (e.g., func checkPath(base, name string) error).
	for pName, pIdx := range fn.paramIndex {
		if mask := checkedSan[pName]; mask != SanitizeNone {
			if sum.validatesParam[pIdx]&mask != mask {
				sum.validatesParam[pIdx] |= mask
				changed = true
			}
		}
	}

	// Inspect return statements and sink/callee calls.
	ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ReturnStmt:
			for _, rExpr := range node.Results {
				rt := e.evalExprTaint(rExpr, fn, vars, checkedSan)
				if rt.fromHTTP && !sum.returnsUntrust {
					sum.returnsUntrust = true
					changed = true
				}
				if rt.sanitized != SanitizeNone && sum.returnSan&rt.sanitized != rt.sanitized {
					sum.returnSan |= rt.sanitized
					changed = true
				}
				for pIdx := range rt.params {
					if !sum.returnFrom[pIdx] {
						sum.returnFrom[pIdx] = true
						changed = true
					}
				}
			}

		case *ast.CallExpr:
			// Direct filesystem I/O sink.
			if sinkName, ok := isFileIOSink(node, fn.imports); ok {
				for _, arg := range node.Args {
					at := e.evalExprTaint(arg, fn, vars, checkedSan)
					if !at.sanitized.Blocks(SinkPathTraversal) {
						for pIdx := range at.params {
							ps := paramSink{
								SinkKind:   SinkPathTraversal,
								SinkFunc:   fn.displayName,
								SinkCall:   sinkName,
								SinkPos:    node.Pos(),
								Chain:      []string{fn.displayName, sinkName},
								NeedsJoin:  !at.joined,
								HasJoin:    at.joined,
								Suggestion: sinkSuggestion(SinkPathTraversal),
							}
							if addParamSink(sum, pIdx, ps) {
								changed = true
							}
						}
					}
				}
			}

			// Direct command injection sink.
			if sinkName, argIdx, _, ok := isCommandSink(node, fn.imports); ok && argIdx < len(node.Args) {
				at := e.evalExprTaint(node.Args[argIdx], fn, vars, checkedSan)
				if !at.sanitized.Blocks(SinkCommand) {
					for pIdx := range at.params {
						ps := paramSink{
							SinkKind:   SinkCommand,
							SinkFunc:   fn.displayName,
							SinkCall:   sinkName,
							SinkPos:    node.Pos(),
							Chain:      []string{fn.displayName, sinkName},
							Suggestion: sinkSuggestion(SinkCommand),
						}
						if addParamSink(sum, pIdx, ps) {
							changed = true
						}
					}
				}
			}

			// Direct SQL injection sink.
			if sinkName, queryIdx, ok := isSQLSink(node, fn.imports); ok && queryIdx < len(node.Args) {
				at := e.evalExprTaint(node.Args[queryIdx], fn, vars, checkedSan)
				if !at.sanitized.Blocks(SinkSQL) {
					for pIdx := range at.params {
						ps := paramSink{
							SinkKind:   SinkSQL,
							SinkFunc:   fn.displayName,
							SinkCall:   sinkName,
							SinkPos:    node.Pos(),
							Chain:      []string{fn.displayName, sinkName},
							Suggestion: sinkSuggestion(SinkSQL),
						}
						if addParamSink(sum, pIdx, ps) {
							changed = true
						}
					}
				}
			}

			// Direct HTML/XSS injection sink.
			if sinkName, ok := isHTMLSink(node, fn.imports); ok {
				at := e.evalExprTaint(node.Args[0], fn, vars, checkedSan)
				if !at.sanitized.Blocks(SinkHTML) {
					for pIdx := range at.params {
						ps := paramSink{
							SinkKind:   SinkHTML,
							SinkFunc:   fn.displayName,
							SinkCall:   sinkName,
							SinkPos:    node.Pos(),
							Chain:      []string{fn.displayName, sinkName},
							Suggestion: sinkSuggestion(SinkHTML),
						}
						if addParamSink(sum, pIdx, ps) {
							changed = true
						}
					}
				}
			}

			// Custom configured taint sink.
			if sinkName, sinkKind, ok := e.matchCustomSink(node); ok {
				for _, arg := range node.Args {
					at := e.evalExprTaint(arg, fn, vars, checkedSan)
					if !at.sanitized.Blocks(sinkKind) {
						for pIdx := range at.params {
							ps := paramSink{
								SinkKind:   sinkKind,
								SinkFunc:   fn.displayName,
								SinkCall:   sinkName,
								SinkPos:    node.Pos(),
								Chain:      []string{fn.displayName, sinkName},
								Suggestion: sinkSuggestion(sinkKind),
							}
							if addParamSink(sum, pIdx, ps) {
								changed = true
							}
						}
					}
				}
			}

			// Propagate through callee's ParamSinks.
			if callee := e.resolveCallee(node, fn); callee != nil && callee.key != fn.key {
				calleeSum := e.summaries[callee.key]
				for argIdx, sinks := range calleeSum.paramSinks {
					if argIdx >= len(node.Args) {
						continue
					}
					at := e.evalExprTaint(node.Args[argIdx], fn, vars, checkedSan)
					for _, cs := range sinks {
						if at.sanitized.Blocks(cs.SinkKind) {
							continue
						}
						for pIdx := range at.params {
							if len(cs.Chain) >= maxSummaryIterations {
								continue
							}
							chain := make([]string, 0, len(cs.Chain)+1)
							chain = append(chain, fn.displayName)
							chain = append(chain, cs.Chain...)
							ps := paramSink{
								SinkKind:   cs.SinkKind,
								SinkFunc:   cs.SinkFunc,
								SinkCall:   cs.SinkCall,
								SinkPos:    cs.SinkPos,
								Chain:      chain,
								NeedsJoin:  cs.NeedsJoin && !at.joined,
								HasJoin:    cs.HasJoin || at.joined,
								Suggestion: cs.Suggestion,
							}
							if addParamSink(sum, pIdx, ps) {
								changed = true
							}
						}
					}
				}
			}
		}
		return true
	})

	return changed
}

func addParamSink(sum *funcSummary, pIdx int, ps paramSink) bool {
	for _, existing := range sum.paramSinks[pIdx] {
		if existing.SinkKind == ps.SinkKind && existing.SinkFunc == ps.SinkFunc && existing.SinkCall == ps.SinkCall {
			return false
		}
	}
	sum.paramSinks[pIdx] = append(sum.paramSinks[pIdx], ps)
	return true
}

func (e *engine) collectFlows() []Flow {
	var flows []Flow
	seen := make(map[string]bool)

	for _, fn := range e.order {
		vars, checkedSan := e.buildLocalState(fn)

		ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
			ce, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			callee := e.resolveCallee(ce, fn)
			if callee == nil || callee.key == fn.key {
				return true
			}
			calleeSum := e.summaries[callee.key]
			for argIdx, sinks := range calleeSum.paramSinks {
				if argIdx >= len(ce.Args) {
					continue
				}
				at := e.evalExprTaint(ce.Args[argIdx], fn, vars, checkedSan)
				for _, cs := range sinks {
					if at.sanitized.Blocks(cs.SinkKind) {
						continue
					}
					// Only report inter-procedural flow when we have strong evidence:
					// either explicit HTTP/external taint, or a path-join flow into a file sink.
					if !at.fromHTTP {
						if cs.SinkKind != SinkPathTraversal || (!at.joined && !cs.HasJoin) {
							continue
						}
					}
					chain := make([]string, 0, len(cs.Chain)+1)
					chain = append(chain, fn.displayName)
					chain = append(chain, cs.Chain...)

					pos := e.fset.Position(ce.Pos())
					dedupKey := fmt.Sprintf("%s:%d:%s:%s", pos.Filename, pos.Line, cs.SinkKind.RuleID(), cs.SinkKind.String())
					if seen[dedupKey] {
						continue
					}
					seen[dedupKey] = true

					srcDesc := at.sourceExpr
					if srcDesc == "" {
						srcDesc = "untrusted parameter"
					}
					flows = append(flows, Flow{
						SinkKind:   cs.SinkKind,
						RuleID:     cs.SinkKind.RuleID(),
						SubKind:    cs.SinkKind.String(),
						Package:    e.pkgName,
						SourceFunc: fn.displayName,
						SourceExpr: srcDesc,
						SinkFunc:   cs.SinkFunc,
						SinkCall:   cs.SinkCall,
						Chain:      chain,
						Pos:        ce.Pos(),
						File:       pos.Filename,
						Line:       pos.Line,
						Col:        pos.Column,
						FromHTTP:   at.fromHTTP,
						Message: fmt.Sprintf("inter-procedural %s: %s flows via %s into %s without sanitization",
							cs.SinkKind.String(), srcDesc, strings.Join(chain, " -> "), cs.SinkCall),
						Suggestion: cs.Suggestion,
					})
				}
			}
			return true
		})
	}

	sort.SliceStable(flows, func(i, j int) bool {
		if flows[i].File != flows[j].File {
			return flows[i].File < flows[j].File
		}
		if flows[i].Line != flows[j].Line {
			return flows[i].Line < flows[j].Line
		}
		return flows[i].RuleID < flows[j].RuleID
	})
	return flows
}
