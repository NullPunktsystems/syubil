// SPDX-License-Identifier: Apache-2.0

package testaudit

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/fasteval"
	"github.com/NullPunktsystems/syubil/pkg/testspec"
)

// applyMigrations inserts suggested //syubil:* directives directly above target
// function declarations in their source .go files, skipping any directive that
// is already present.
func applyMigrations(edits []MigrationEdit) error {
	byFile := make(map[string][]int)
	for i := range edits {
		byFile[edits[i].TargetFile] = append(byFile[edits[i].TargetFile], i)
	}

	for fp, idxs := range byFile {
		raw, err := os.ReadFile(fp)
		if err != nil {
			return fmt.Errorf("testaudit migrate: read %q: %w", fp, err)
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, fp, raw, parser.ParseComments)
		if err != nil {
			return fmt.Errorf("testaudit migrate: parse %q: %w", fp, err)
		}

		// Map funcName -> 1-based line number of `func <Name>` declaration.
		funcLines := make(map[string]int)
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Recv != nil || fd.Name == nil {
				continue
			}
			funcLines[fd.Name.Name] = fset.Position(fd.Pos()).Line
		}

		lines := strings.Split(string(raw), "\n")
		existingSet := make(map[string]bool, len(lines))
		for _, l := range lines {
			existingSet[strings.TrimSpace(l)] = true
		}

		// Collect insertions by 0-based line index.
		insertBefore := make(map[int][]string)
		for _, idx := range idxs {
			ed := &edits[idx]
			lineNo, ok := funcLines[ed.FuncName]
			if !ok || lineNo < 1 || lineNo > len(lines) {
				continue
			}
			var toAdd []string
			for _, d := range ed.Directives {
				if !existingSet[strings.TrimSpace(d)] {
					toAdd = append(toAdd, d)
					existingSet[strings.TrimSpace(d)] = true
				}
			}
			if len(toAdd) > 0 {
				insertBefore[lineNo-1] = append(insertBefore[lineNo-1], toAdd...)
				ed.Applied = true
			}
		}

		if len(insertBefore) == 0 {
			continue
		}

		var out []string
		for i, l := range lines {
			if ins, ok := insertBefore[i]; ok {
				out = append(out, ins...)
			}
			out = append(out, l)
		}
		if err := os.WriteFile(fp, []byte(strings.Join(out, "\n")), 0o644); err != nil {
			return fmt.Errorf("testaudit migrate: write %q: %w", fp, err)
		}
	}
	return nil
}

// verifyMigrations runs fail-closed fasteval verification on every migrated
// directive before reporting that replaced manual tests are safe to delete.
func verifyMigrations(edits []MigrationEdit) (verified, failed int) {
	envCache := make(map[string]*fasteval.PackageEnv)
	opts := fasteval.DefaultOptions()

	loadEnv := func(pkgDir string) *fasteval.PackageEnv {
		if env, ok := envCache[pkgDir]; ok {
			return env
		}
		entries, err := os.ReadDir(pkgDir)
		if err != nil {
			return nil
		}
		fset := token.NewFileSet()
		var files []*ast.File
		pkgName := ""
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, filepath.Join(pkgDir, e.Name()), nil, parser.ParseComments)
			if err != nil || f.Name == nil {
				continue
			}
			if pkgName == "" {
				pkgName = f.Name.Name
			}
			files = append(files, f)
		}
		env := fasteval.NewPackageEnv(pkgName, files)
		envCache[pkgDir] = env
		return env
	}

	for i := range edits {
		ed := &edits[i]
		pkgDir := filepath.Dir(ed.TargetFile)
		env := loadEnv(pkgDir)
		if env == nil {
			ed.Verified = false
			ed.VerifyError = "unable to load package AST for verification"
			failed++
			continue
		}

		allPass := len(ed.Directives) > 0
		for _, raw := range ed.Directives {
			dir, ok, err := testspec.ParseDirectiveLine(raw)
			if !ok || err != nil {
				allPass = false
				ed.VerifyError = fmt.Sprintf("directive parse error (%s): %v", raw, err)
				break
			}
			dir.FuncName = ed.FuncName
			dir.File = ed.TargetFile
			res := fasteval.EvalDirective(env, dir, opts)
			if res.Status != fasteval.StatusPass {
				allPass = false
				if res.Status == fasteval.StatusFail {
					ed.VerifyError = fmt.Sprintf("directive failed (%s): %s", raw, res.Message)
				} else {
					ed.VerifyError = fmt.Sprintf("directive requires manual/overlay verification (%s): %s", raw, res.FallbackReason)
				}
				break
			}
		}

		if allPass {
			ed.Verified = true
			verified++
		} else {
			ed.Verified = false
			failed++
		}
	}
	return verified, failed
}
