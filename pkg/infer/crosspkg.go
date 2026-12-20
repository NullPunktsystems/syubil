// SPDX-License-Identifier: Apache-2.0

package infer

import (
	"go/ast"
	"go/token"
	"path"
	"strconv"
	"strings"
)

// PackageFiles groups parsed AST files for a single workspace package.
type PackageFiles struct {
	ImportPath string
	PkgName    string
	Fset       *token.FileSet
	Files      []*ast.File
}

// InferWorkspaceSummaries computes bottom-up function summaries for every
// package in pkgs and propagates NonNilReturns, RequiresNonZeroParams,
// RequiresNonNilParams, ReturnBounds, and MayPanic across cross-package calls.
func InferWorkspaceSummaries(pkgs []PackageFiles) map[string]*SummaryTable {
	tables := make(map[string]*SummaryTable, len(pkgs))
	byPkgName := make(map[string]*SummaryTable, len(pkgs))

	// Pass 1: intra-package bottom-up inference for each package.
	for _, p := range pkgs {
		tbl := InferPackageSummaries(p.Fset, p.PkgName, p.Files)
		key := p.ImportPath
		if key == "" {
			key = p.PkgName
		}
		tables[key] = tbl
		if p.PkgName != "" {
			byPkgName[p.PkgName] = tbl
		}
	}

	// Pass 2: link imported package SummaryTables into each caller package.
	for _, p := range pkgs {
		key := p.ImportPath
		if key == "" {
			key = p.PkgName
		}
		callerTbl := tables[key]
		if callerTbl == nil {
			continue
		}
		for _, f := range p.Files {
			for _, imp := range f.Imports {
				if imp.Path == nil {
					continue
				}
				impPath, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					continue
				}
				alias := path.Base(impPath)
				if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
					alias = imp.Name.Name
				}
				if target := tables[impPath]; target != nil {
					callerTbl.AttachExternal(alias, target)
				} else if target := byPkgName[path.Base(impPath)]; target != nil {
					callerTbl.AttachExternal(alias, target)
				}
			}
		}
	}

	// Pass 3: propagate cross-package callee facts into caller summaries (2 passes for transitive chains).
	for pass := 0; pass < 2; pass++ {
		for _, p := range pkgs {
			key := p.ImportPath
			if key == "" {
				key = p.PkgName
			}
			callerTbl := tables[key]
			if callerTbl == nil || len(callerTbl.External) == 0 {
				continue
			}
			propagateCrossPackageFacts(callerTbl, p.Files)
		}
	}

	return tables
}

func propagateCrossPackageFacts(tbl *SummaryTable, files []*ast.File) {
	for _, f := range files {
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Name == nil {
				continue
			}
			recv := funcRecvType(fd)
			sum := tbl.Lookup(tbl.Package, recv, fd.Name.Name)
			if sum == nil {
				continue
			}
			paramIndex := buildParamIndexMap(fd)

			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					callee := tbl.LookupCall(x, nil)
					if callee == nil || callee.Package == tbl.Package {
						return true
					}
					if callee.MayPanic {
						sum.MayPanic = true
					}
					// Propagate parameter preconditions from cross-package callee to caller params.
					for _, reqIdx := range callee.RequiresNonZeroParams {
						if reqIdx < len(x.Args) {
							if id, ok := x.Args[reqIdx].(*ast.Ident); ok {
								if pIdx, isParam := paramIndex[id.Name]; isParam {
									sum.RequiresNonZeroParams = appendUniqueInt(sum.RequiresNonZeroParams, pIdx)
									if sum.NonZeroParamChains == nil {
										sum.NonZeroParamChains = make(map[int][]string)
									}
									if _, exists := sum.NonZeroParamChains[pIdx]; !exists {
										sum.NonZeroParamChains[pIdx] = []string{callee.Key}
									}
								}
							}
						}
					}
					for _, reqIdx := range callee.RequiresNonNilParams {
						if reqIdx < len(x.Args) {
							if id, ok := x.Args[reqIdx].(*ast.Ident); ok {
								if pIdx, isParam := paramIndex[id.Name]; isParam {
									sum.RequiresNonNilParams = appendUniqueInt(sum.RequiresNonNilParams, pIdx)
									if sum.NonNilParamChains == nil {
										sum.NonNilParamChains = make(map[int][]string)
									}
									if _, exists := sum.NonNilParamChains[pIdx]; !exists {
										sum.NonNilParamChains[pIdx] = []string{callee.Key}
									}
								}
							}
						}
					}
				case *ast.ReturnStmt:
					// Direct tail-return of a cross-package callee propagates NonNilReturns and ReturnBounds.
					if len(x.Results) == 1 {
						if ce, ok := x.Results[0].(*ast.CallExpr); ok {
							callee := tbl.LookupCall(ce, nil)
							if callee != nil && callee.Package != tbl.Package {
								for _, rIdx := range callee.NonNilReturns {
									sum.NonNilReturns = appendUniqueInt(sum.NonNilReturns, rIdx)
								}
								if len(callee.ReturnBounds) > 0 {
									if sum.ReturnBounds == nil {
										sum.ReturnBounds = make(map[int]Interval, len(callee.ReturnBounds))
									}
									for rIdx, iv := range callee.ReturnBounds {
										if _, exists := sum.ReturnBounds[rIdx]; !exists {
											sum.ReturnBounds[rIdx] = iv
										}
									}
								}
							}
						}
					}
				}
				return true
			})
		}
	}
}

func buildParamIndexMap(fd *ast.FuncDecl) map[string]int {
	m := make(map[string]int)
	if fd.Type == nil || fd.Type.Params == nil {
		return m
	}
	idx := 0
	for _, field := range fd.Type.Params.List {
		if len(field.Names) == 0 {
			idx++
			continue
		}
		for _, nm := range field.Names {
			if nm.Name != "_" && !strings.HasPrefix(nm.Name, "_") {
				m[nm.Name] = idx
			}
			idx++
		}
	}
	return m
}

func appendUniqueInt(xs []int, v int) []int {
	for _, x := range xs {
		if x == v {
			return xs
		}
	}
	return append(xs, v)
}
