package lockcheck

import (
	"fmt"
	"go/ast"
	"go/types"
)

func (pa *pkgAnalyzer) collectDeclTypes(files []*ast.File) {
	for _, f := range files {
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range gd.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					st, ok := s.Type.(*ast.StructType)
					if !ok || st.Fields == nil {
						continue
					}
					sName := s.Name.Name
					for _, field := range st.Fields.List {
						isMutex, isRW := isSyncMutexTypeExpr(field.Type)
						if !isMutex {
							continue
						}
						if len(field.Names) == 0 {
							pa.structEmbedMutex[sName] = isRW
						} else {
							if pa.structMutexFields[sName] == nil {
								pa.structMutexFields[sName] = make(map[string]bool)
							}
							for _, fn := range field.Names {
								pa.structMutexFields[sName][fn.Name] = isRW
							}
						}
					}
				case *ast.ValueSpec:
					if isMutex, isRW := isSyncMutexTypeExpr(s.Type); isMutex {
						for _, vn := range s.Names {
							pa.pkgMutexVars[vn.Name] = isRW
						}
					}
				}
			}
		}
	}
}

func isSyncMutexTypeExpr(e ast.Expr) (isMutex bool, isRW bool) {
	if e == nil {
		return false, false
	}
	if star, ok := e.(*ast.StarExpr); ok {
		e = star.X
	}
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false, false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok || id.Name != "sync" {
		return false, false
	}
	switch sel.Sel.Name {
	case "Mutex":
		return true, false
	case "RWMutex":
		return true, true
	default:
		return false, false
	}
}

func isSyncMutexGoType(t types.Type) (isMutex bool, isRW bool) {
	if t == nil {
		return false, false
	}
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := t.(*types.Named)
	if !ok {
		return false, false
	}
	obj := named.Obj()
	if obj == nil || obj.Pkg() == nil || obj.Pkg().Path() != "sync" {
		return false, false
	}
	switch obj.Name() {
	case "Mutex":
		return true, false
	case "RWMutex":
		return true, true
	default:
		return false, false
	}
}

func (ctx *funcCtx) resolveCallee(ce *ast.CallExpr) (key, display string, ok bool) {
	switch fn := ce.Fun.(type) {
	case *ast.Ident:
		k, d := ctx.pa.funcKeyAndName("", fn.Name)
		return k, d, true
	case *ast.SelectorExpr:
		recvType := ctx.exprStructType(fn.X)
		if recvType != "" {
			k, d := ctx.pa.funcKeyAndName(recvType, fn.Sel.Name)
			return k, d, true
		}
	}
	return "", "", false
}

// resolveMutexOp checks whether call is a Lock/Unlock/RLock/RUnlock/TryLock/TryRLock
// on a sync.Mutex or sync.RWMutex and returns its canonical LockID.
func (ctx *funcCtx) resolveMutexOp(ce *ast.CallExpr) (LockID, string, bool) {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return LockID{}, "", false
	}
	op := sel.Sel.Name
	switch op {
	case "Lock", "Unlock", "RLock", "RUnlock", "TryLock", "TryRLock":
	default:
		return LockID{}, "", false
	}

	// 1. Try go/types receiver type first.
	if ctx.pa.info != nil {
		if tv, ok := ctx.pa.info.Types[sel.X]; ok && tv.Type != nil {
			if isM, isRW := isSyncMutexGoType(tv.Type); isM {
				return ctx.canonicalLockID(sel.X, isRW), op, true
			}
			if sName := goTypeStructName(tv.Type); sName != "" {
				if isRW, embedded := ctx.pa.structEmbedMutex[sName]; embedded {
					return LockID{
						Key:     fmt.Sprintf("%s.%s.<Mutex>", ctx.pa.pkgName, sName),
						Display: fmt.Sprintf("%s.<Mutex>", sName),
						IsRW:    isRW,
					}, op, true
				}
			}
		}
	}

	// 2. Fallback to AST structural lookup (works even when external imports are unresolved).
	switch recv := sel.X.(type) {
	case *ast.SelectorExpr:
		sType := ctx.exprStructType(recv.X)
		if sType != "" {
			if fields, ok := ctx.pa.structMutexFields[sType]; ok {
				if isRW, ok := fields[recv.Sel.Name]; ok {
					return LockID{
						Key:     fmt.Sprintf("%s.%s.%s", ctx.pa.pkgName, sType, recv.Sel.Name),
						Display: fmt.Sprintf("%s.%s", sType, recv.Sel.Name),
						IsRW:    isRW,
					}, op, true
				}
			}
		}
	case *ast.Ident:
		if isRW, ok := ctx.localMutex[recv.Name]; ok {
			return LockID{
				Key:     fmt.Sprintf("%s.%s.%s", ctx.pa.pkgName, ctx.summary.name, recv.Name),
				Display: recv.Name,
				IsRW:    isRW,
			}, op, true
		}
		if isRW, ok := ctx.pa.pkgMutexVars[recv.Name]; ok {
			return LockID{
				Key:     fmt.Sprintf("%s.%s", ctx.pa.pkgName, recv.Name),
				Display: recv.Name,
				IsRW:    isRW,
			}, op, true
		}
		if sType := ctx.exprStructType(recv); sType != "" {
			if isRW, ok := ctx.pa.structEmbedMutex[sType]; ok {
				return LockID{
					Key:     fmt.Sprintf("%s.%s.<Mutex>", ctx.pa.pkgName, sType),
					Display: fmt.Sprintf("%s.<Mutex>", sType),
					IsRW:    isRW,
				}, op, true
			}
		}
	}
	return LockID{}, "", false
}

func (ctx *funcCtx) canonicalLockID(recv ast.Expr, isRW bool) LockID {
	switch r := recv.(type) {
	case *ast.SelectorExpr:
		sType := ctx.exprStructType(r.X)
		if sType != "" {
			return LockID{
				Key:     fmt.Sprintf("%s.%s.%s", ctx.pa.pkgName, sType, r.Sel.Name),
				Display: fmt.Sprintf("%s.%s", sType, r.Sel.Name),
				IsRW:    isRW,
			}
		}
		return LockID{
			Key:     fmt.Sprintf("%s.%s", ctx.pa.pkgName, exprShortString(r)),
			Display: exprShortString(r),
			IsRW:    isRW,
		}
	case *ast.Ident:
		if _, isLocal := ctx.localMutex[r.Name]; isLocal {
			return LockID{
				Key:     fmt.Sprintf("%s.%s.%s", ctx.pa.pkgName, ctx.summary.name, r.Name),
				Display: r.Name,
				IsRW:    isRW,
			}
		}
		return LockID{
			Key:     fmt.Sprintf("%s.%s", ctx.pa.pkgName, r.Name),
			Display: r.Name,
			IsRW:    isRW,
		}
	default:
		s := exprShortString(recv)
		return LockID{
			Key:     fmt.Sprintf("%s.%s", ctx.pa.pkgName, s),
			Display: s,
			IsRW:    isRW,
		}
	}
}

func (ctx *funcCtx) exprStructType(e ast.Expr) string {
	if ctx.pa.info != nil {
		if tv, ok := ctx.pa.info.Types[e]; ok && tv.Type != nil {
			if name := goTypeStructName(tv.Type); name != "" {
				return name
			}
		}
	}
	if id, ok := e.(*ast.Ident); ok {
		if t, ok := ctx.localTypes[id.Name]; ok {
			return t
		}
	}
	return ""
}

func goTypeStructName(t types.Type) string {
	if t == nil {
		return ""
	}
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	if named, ok := t.(*types.Named); ok && named.Obj() != nil {
		return named.Obj().Name()
	}
	return ""
}

func extractReceiver(fd *ast.FuncDecl) (name, typeName string) {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return "", ""
	}
	field := fd.Recv.List[0]
	if len(field.Names) > 0 {
		name = field.Names[0].Name
	}
	typeName = baseTypeName(field.Type)
	return name, typeName
}

func baseTypeName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return baseTypeName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return baseTypeName(t.X)
	case *ast.IndexListExpr:
		return baseTypeName(t.X)
	}
	return ""
}

func exprShortString(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return exprShortString(x.X) + "." + x.Sel.Name
	case *ast.StarExpr:
		return "*" + exprShortString(x.X)
	default:
		return "<lock>"
	}
}

func (pa *pkgAnalyzer) funcKeyAndName(recvType, fnName string) (key, display string) {
	if recvType != "" {
		return fmt.Sprintf("%s.%s.%s", pa.pkgName, recvType, fnName), fmt.Sprintf("(%s).%s", recvType, fnName)
	}
	return fmt.Sprintf("%s.%s", pa.pkgName, fnName), fnName
}
