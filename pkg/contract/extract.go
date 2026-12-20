package contract

import (
	"go/ast"
	"go/token"
)

// Extract parses all //syubil:* and //prove:* directives attached to a Go
// function declaration. It returns (nil, nil) when the function has no
// contract directives.
func Extract(fset *token.FileSet, fn *ast.FuncDecl) (*FuncContract, []Diagnostic) {
	if fn == nil || fn.Doc == nil {
		return nil, nil
	}

	fc := &FuncContract{
		FuncName: fn.Name.Name,
		RecvType: receiverTypeName(fn),
		Pos:      fn.Pos(),
	}
	if fset != nil && fn.Pos().IsValid() {
		pos := fset.Position(fn.Pos())
		fc.File = pos.Filename
		fc.Line = pos.Line
	}

	var diags []Diagnostic
	for _, c := range fn.Doc.List {
		dir, ok, err := ParseDirectiveLine(c.Text)
		if !ok {
			continue
		}
		var file string
		var line int
		if fset != nil && c.Pos().IsValid() {
			pos := fset.Position(c.Pos())
			file = pos.Filename
			line = pos.Line
		}
		if err != nil {
			if d, isDiag := err.(Diagnostic); isDiag {
				d.File = file
				d.Line = line
				diags = append(diags, d)
			} else {
				diags = append(diags, Diagnostic{
					File:    file,
					Line:    line,
					Message: err.Error(),
					Raw:     c.Text,
				})
			}
			continue
		}
		dir.Pos = c.Pos()
		dir.File = file
		dir.Line = line
		fc.Directives = append(fc.Directives, dir)
		switch dir.Kind {
		case KindRequires:
			fc.Requires = append(fc.Requires, dir)
		case KindEnsures:
			fc.Ensures = append(fc.Ensures, dir)
		case KindNoNaN:
			fc.NoNaN = true
		case KindNoDivZero:
			fc.NoDivZero = true
		case KindNoOOB:
			fc.NoOOB = true
		case KindNoNil:
			fc.NoNil = true
		case KindNoOverflow:
			fc.NoOverflow = true
		case KindPure:
			fc.Pure = true
		case KindNoPanic:
			fc.NoPanic = true
		case KindInvariant:
			fc.Invariants = append(fc.Invariants, dir)
		}
	}

	if len(fc.Directives) == 0 && len(diags) == 0 {
		return nil, nil
	}
	return fc, diags
}

func receiverTypeName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}
	return exprTypeName(fn.Recv.List[0].Type)
}

func exprTypeName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return "*" + exprTypeName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return exprTypeName(t.X)
	case *ast.IndexListExpr:
		return exprTypeName(t.X)
	default:
		return ""
	}
}
