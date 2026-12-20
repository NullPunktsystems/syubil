// Package fixer implements Syubil's safe, AST-guided auto-fixer (`syubil fix`)
// with surgical unified diff generation and gofmt verification.
//
// Supported auto-fix rules:
//   - SYUBIL003: Inserts `if math.IsNaN(x) { return lo }` in NaN-vulnerable clamps
//     (and adds the `"math"` import when missing).
//   - SYUBIL006: Inserts `defer cancel()` / `defer t.Stop()` for leaked
//     `context.With*` and `time.NewTicker` / `time.NewTimer` resources.
//   - SYUBIL009: Wraps unbounded `io.ReadAll(r)` in `io.ReadAll(io.LimitReader(r, 10<<20))`.
package fixer

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

// Options configures which auto-fixes are planned.
type Options struct {
	// Rules restricts fixes to specific rule IDs when non-empty.
	Rules map[string]bool
	// LimitExpr overrides the byte limit expression for SYUBIL009 io.LimitReader
	// (defaults to "10<<20").
	LimitExpr string
}

func (o Options) ruleEnabled(id string) bool {
	if len(o.Rules) == 0 {
		return id == "SYUBIL003" || id == "SYUBIL006" || id == "SYUBIL009" || id == "SYUBIL037" || id == "SYUBIL039"
	}
	return o.Rules[id]
}

// AppliedFix records a single planned surgical edit.
type AppliedFix struct {
	RuleID      string
	Line        int
	Description string
}

// FilePatch holds the planned transformation and unified diff for one Go file.
type FilePatch struct {
	File        string
	DisplayPath string
	Original    []byte
	Updated     []byte
	Diff        string
	Fixes       []AppliedFix
}

type byteEdit struct {
	start int
	end   int
	text  string
	fix   AppliedFix
}

// PlanFile computes surgical auto-fixes for a single Go source file given the
// findings reported on it. It returns (nil, nil) when no safe fixes apply.
func PlanFile(filename, displayPath string, src []byte, findings []report.Finding, opts Options) (*FilePatch, error) {
	if len(findings) == 0 {
		return nil, nil
	}
	if displayPath == "" {
		displayPath = filename
	}
	limitExpr := opts.LimitExpr
	if limitExpr == "" {
		limitExpr = "10<<20"
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("fixer: parse %s: %w", filename, err)
	}
	tf := fset.File(file.Pos())
	if tf == nil {
		return nil, nil
	}

	var edits []byteEdit
	needMathImport := false
	seenFixKey := make(map[string]bool)

	for _, f := range findings {
		if !opts.ruleEnabled(f.RuleID) {
			continue
		}
		key := fmt.Sprintf("%s:%d:%s", f.RuleID, f.Line, f.Kind)
		if seenFixKey[key] {
			continue
		}

		switch f.RuleID {
		case "SYUBIL003":
			if ed, needsMath, ok := planFixSYUBIL003(fset, tf, file, src, f); ok {
				seenFixKey[key] = true
				edits = append(edits, ed)
				if needsMath {
					needMathImport = true
				}
			}
		case "SYUBIL006":
			if eds, ok := planFixSYUBIL006(fset, tf, file, src, f); ok {
				seenFixKey[key] = true
				edits = append(edits, eds...)
			}
		case "SYUBIL009":
			if ed, ok := planFixSYUBIL009(fset, tf, file, src, f, limitExpr); ok {
				seenFixKey[key] = true
				edits = append(edits, ed)
			}
		case "SYUBIL037":
			if ed, ok := planFixSYUBIL037(fset, tf, file, src, f); ok {
				seenFixKey[key] = true
				edits = append(edits, ed)
			}
		case "SYUBIL039":
			if ed, ok := planFixSYUBIL039(fset, tf, file, src, f); ok {
				seenFixKey[key] = true
				edits = append(edits, ed)
			}
		}
	}

	if len(edits) == 0 {
		return nil, nil
	}

	if needMathImport && !fileHasImport(file, "math") {
		if impEdit, ok := planAddImport(tf, file, src, "math"); ok {
			edits = append(edits, impEdit)
		}
	}

	// Sort edits by start offset ascending, drop overlapping edits safely, then
	// apply from back to front.
	sort.SliceStable(edits, func(i, j int) bool {
		if edits[i].start != edits[j].start {
			return edits[i].start < edits[j].start
		}
		return edits[i].end < edits[j].end
	})
	var nonOverlapping []byteEdit
	lastEnd := -1
	for _, ed := range edits {
		if ed.start < lastEnd {
			continue
		}
		nonOverlapping = append(nonOverlapping, ed)
		lastEnd = ed.end
	}

	out := append([]byte(nil), src...)
	for i := len(nonOverlapping) - 1; i >= 0; i-- {
		ed := nonOverlapping[i]
		buf := make([]byte, 0, len(out)-(ed.end-ed.start)+len(ed.text))
		buf = append(buf, out[:ed.start]...)
		buf = append(buf, ed.text...)
		buf = append(buf, out[ed.end:]...)
		out = buf
	}

	formatted, err := format.Source(out)
	if err != nil {
		return nil, fmt.Errorf("fixer: format %s: %w", filename, err)
	}
	if bytes.Equal(src, formatted) {
		return nil, nil
	}

	var applied []AppliedFix
	for _, ed := range nonOverlapping {
		if ed.fix.RuleID != "" {
			applied = append(applied, ed.fix)
		}
	}
	return &FilePatch{
		File:        filename,
		DisplayPath: displayPath,
		Original:    src,
		Updated:     formatted,
		Diff:        UnifiedDiff(displayPath, src, formatted),
		Fixes:       applied,
	}, nil
}

// ApplyPatches writes all planned file patches atomically, preserving file modes.
func ApplyPatches(patches []*FilePatch) error {
	for _, p := range patches {
		if p == nil || len(p.Updated) == 0 {
			continue
		}
		mode := os.FileMode(0o644)
		if info, err := os.Stat(p.File); err == nil {
			mode = info.Mode().Perm()
		}
		dir := filepath.Dir(p.File)
		tmp, err := os.CreateTemp(dir, ".syubil-fix-*.tmp")
		if err != nil {
			return fmt.Errorf("fixer: temp file for %s: %w", p.File, err)
		}
		tmpName := tmp.Name()
		if _, err := tmp.Write(p.Updated); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return fmt.Errorf("fixer: write %s: %w", p.File, err)
		}
		if err := tmp.Chmod(mode); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return fmt.Errorf("fixer: chmod %s: %w", p.File, err)
		}
		if err := tmp.Close(); err != nil {
			_ = os.Remove(tmpName)
			return fmt.Errorf("fixer: close %s: %w", p.File, err)
		}
		if err := os.Rename(tmpName, p.File); err != nil {
			_ = os.Remove(tmpName)
			return fmt.Errorf("fixer: rename %s: %w", p.File, err)
		}
	}
	return nil
}

func planFixSYUBIL003(fset *token.FileSet, tf *token.File, file *ast.File, src []byte, f report.Finding) (byteEdit, bool, bool) {
	fd := findEnclosingFunc(fset, file, f.Line)
	if fd == nil || fd.Body == nil {
		return byteEdit{}, false, false
	}
	// Detect (x, lo) from clamp pattern `if x < lo { return lo }` or params.
	xVar, loVar := detectClampVars(fd)
	if xVar == "" || loVar == "" {
		return byteEdit{}, false, false
	}
	// Insert right after the opening '{' of fd.Body.
	insertOff := tf.Offset(fd.Body.Lbrace) + 1
	if insertOff < 0 || insertOff > len(src) {
		return byteEdit{}, false, false
	}
	snippet := fmt.Sprintf("\n\tif math.IsNaN(%s) {\n\t\treturn %s\n\t}", xVar, loVar)
	return byteEdit{
		start: insertOff,
		end:   insertOff,
		text:  snippet,
		fix: AppliedFix{
			RuleID:      "SYUBIL003",
			Line:        f.Line,
			Description: fmt.Sprintf("add NaN guard `if math.IsNaN(%s) { return %s }`", xVar, loVar),
		},
	}, true, true
}

func detectClampVars(fd *ast.FuncDecl) (xVar, loVar string) {
	// Look for `if x < lo { return lo }` or `if x < lo { x = lo }`.
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if xVar != "" {
			return false
		}
		ifs, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		be, ok := ifs.Cond.(*ast.BinaryExpr)
		if !ok || (be.Op != token.LSS && be.Op != token.LEQ) {
			return true
		}
		lx, ok1 := be.X.(*ast.Ident)
		ly, ok2 := be.Y.(*ast.Ident)
		if ok1 && ok2 {
			xVar = lx.Name
			loVar = ly.Name
			return false
		}
		return true
	})
	if xVar != "" && loVar != "" {
		return xVar, loVar
	}
	// Fallback: first two float64/float32 parameters.
	var floats []string
	if fd.Type.Params != nil {
		for _, field := range fd.Type.Params.List {
			if id, ok := field.Type.(*ast.Ident); ok && (id.Name == "float64" || id.Name == "float32") {
				for _, n := range field.Names {
					floats = append(floats, n.Name)
				}
			}
		}
	}
	if len(floats) >= 2 {
		return floats[0], floats[1]
	}
	return "", ""
}

func planFixSYUBIL006(fset *token.FileSet, tf *token.File, file *ast.File, src []byte, f report.Finding) ([]byteEdit, bool) {
	var target *ast.AssignStmt
	ast.Inspect(file, func(n ast.Node) bool {
		if target != nil {
			return false
		}
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Rhs) != 1 {
			return true
		}
		if fset.Position(as.Pos()).Line == f.Line {
			target = as
			return false
		}
		return true
	})
	if target == nil {
		return nil, false
	}
	ce, ok := target.Rhs[0].(*ast.CallExpr)
	if !ok {
		return nil, false
	}
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil, false
	}
	pkgID, ok := sel.X.(*ast.Ident)
	if !ok {
		return nil, false
	}

	lineEnd := lineEndOffset(src, tf.Offset(target.End()))
	indent := lineIndent(src, tf.Offset(target.Pos()))

	// context.WithCancel / WithTimeout / WithDeadline
	if pkgID.Name == "context" && strings.HasPrefix(sel.Sel.Name, "With") && len(target.Lhs) >= 2 {
		cIdent, ok := target.Lhs[1].(*ast.Ident)
		if !ok {
			return nil, false
		}
		var edits []byteEdit
		cName := cIdent.Name
		if cName == "_" {
			cName = "cancel"
			cStart := tf.Offset(cIdent.Pos())
			cEnd := tf.Offset(cIdent.End())
			edits = append(edits, byteEdit{start: cStart, end: cEnd, text: cName})
		}
		edits = append(edits, byteEdit{
			start: lineEnd,
			end:   lineEnd,
			text:  fmt.Sprintf("\n%sdefer %s()", indent, cName),
			fix: AppliedFix{
				RuleID:      "SYUBIL006",
				Line:        f.Line,
				Description: fmt.Sprintf("add `defer %s()` for %s.%s", cName, pkgID.Name, sel.Sel.Name),
			},
		})
		return edits, true
	}

	// time.NewTicker / time.NewTimer
	if pkgID.Name == "time" && (sel.Sel.Name == "NewTicker" || sel.Sel.Name == "NewTimer") && len(target.Lhs) >= 1 {
		tIdent, ok := target.Lhs[0].(*ast.Ident)
		if !ok {
			return nil, false
		}
		var edits []byteEdit
		tName := tIdent.Name
		if tName == "_" {
			tName = "t"
			tStart := tf.Offset(tIdent.Pos())
			tEnd := tf.Offset(tIdent.End())
			edits = append(edits, byteEdit{start: tStart, end: tEnd, text: tName})
		}
		edits = append(edits, byteEdit{
			start: lineEnd,
			end:   lineEnd,
			text:  fmt.Sprintf("\n%sdefer %s.Stop()", indent, tName),
			fix: AppliedFix{
				RuleID:      "SYUBIL006",
				Line:        f.Line,
				Description: fmt.Sprintf("add `defer %s.Stop()` for time.%s", tName, sel.Sel.Name),
			},
		})
		return edits, true
	}

	return nil, false
}

func planFixSYUBIL009(fset *token.FileSet, tf *token.File, file *ast.File, src []byte, f report.Finding, limitExpr string) (byteEdit, bool) {
	var target *ast.CallExpr
	ast.Inspect(file, func(n ast.Node) bool {
		if target != nil {
			return false
		}
		ce, ok := n.(*ast.CallExpr)
		if !ok || len(ce.Args) != 1 {
			return true
		}
		if fset.Position(ce.Pos()).Line != f.Line {
			return true
		}
		sel, ok := ce.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "ReadAll" {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == "io" {
			target = ce
			return false
		}
		return true
	})
	if target == nil {
		return byteEdit{}, false
	}
	argStart := tf.Offset(target.Args[0].Pos())
	argEnd := tf.Offset(target.Args[0].End())
	if argStart < 0 || argEnd > len(src) || argStart >= argEnd {
		return byteEdit{}, false
	}
	argSrc := string(src[argStart:argEnd])
	// Do not double-wrap if already wrapped.
	if strings.Contains(argSrc, "LimitReader") {
		return byteEdit{}, false
	}
	return byteEdit{
		start: argStart,
		end:   argEnd,
		text:  fmt.Sprintf("io.LimitReader(%s, %s)", argSrc, limitExpr),
		fix: AppliedFix{
			RuleID:      "SYUBIL009",
			Line:        f.Line,
			Description: fmt.Sprintf("wrap io.ReadAll(%s) in io.LimitReader(%s, %s)", argSrc, argSrc, limitExpr),
		},
	}, true
}

func findEnclosingFunc(fset *token.FileSet, file *ast.File, line int) *ast.FuncDecl {
	for _, d := range file.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		startLine := fset.Position(fd.Pos()).Line
		endLine := fset.Position(fd.End()).Line
		if line >= startLine && line <= endLine {
			return fd
		}
	}
	return nil
}

func fileHasImport(file *ast.File, want string) bool {
	for _, spec := range file.Imports {
		if spec.Path == nil {
			continue
		}
		if p, err := strconv.Unquote(spec.Path.Value); err == nil && p == want {
			return true
		}
	}
	return false
}

func planAddImport(tf *token.File, file *ast.File, src []byte, imp string) (byteEdit, bool) {
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.IMPORT {
			continue
		}
		if gd.Lparen.IsValid() {
			pos := tf.Offset(gd.Lparen) + 1
			return byteEdit{start: pos, end: pos, text: fmt.Sprintf("\n\t%q", imp)}, true
		}
		if len(gd.Specs) == 1 {
			spec := gd.Specs[0]
			start := tf.Offset(spec.Pos())
			end := tf.Offset(spec.End())
			existing := string(src[start:end])
			return byteEdit{start: start, end: end, text: fmt.Sprintf("(\n\t%s\n\t%q\n)", existing, imp)}, true
		}
	}
	// No existing import decl: insert after package name.
	pkgEnd := lineEndOffset(src, tf.Offset(file.Name.End()))
	return byteEdit{start: pkgEnd, end: pkgEnd, text: fmt.Sprintf("\n\nimport %q", imp)}, true
}

func lineEndOffset(src []byte, off int) int {
	if off < 0 {
		off = 0
	}
	for off < len(src) && src[off] != '\n' {
		off++
	}
	return off
}

func lineIndent(src []byte, off int) string {
	start := off
	for start > 0 && src[start-1] != '\n' {
		start--
	}
	end := start
	for end < len(src) && (src[end] == ' ' || src[end] == '\t') {
		end++
	}
	return string(src[start:end])
}
