// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/NullPunktsystems/syubil/pkg/testaudit"
)

func runTestAudit(args []string) int {
	fs := flag.NewFlagSet("syubil test-audit", flag.ContinueOnError)
	emitDirectives := fs.Bool("emit-directives", false, "print suggested //syubil:case / //syubil:table replacements")
	migrate := fs.Bool("migrate", false, "preview inline directive migration edits (combine with --write to apply)")
	write := fs.Bool("write", false, "write migrated //syubil:* directives into target .go files")
	verify := fs.Bool("verify", false, "fail-closed verify migrated directives via fasteval before recommending deletion")
	jsonOut := fs.Bool("json", false, "emit JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil test-audit: %v\n", err)
		return 2
	}
	patterns := fs.Args()
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}

	rep, err := testaudit.Run(testaudit.Options{
		WorkDir:        wd,
		Patterns:       patterns,
		EmitDirectives: *emitDirectives || *migrate,
		Write:          *write,
		Verify:         *verify,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil test-audit: %v\n", err)
		return 2
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return 0
	}

	fmt.Printf("Syubil Test Audit (%d files, %d tests) in %.2f ms\n", rep.TotalFiles, rep.TotalTests, rep.ElapsedMs)
	fmt.Printf("  PROVED_STATIC:      %d\n", rep.ProvedStatic)
	fmt.Printf("  COVERED_AUTOTEST:   %d\n", rep.CoveredAutoTest)
	fmt.Printf("  CONVERTIBLE_INLINE: %d\n", rep.ConvertibleInline)
	fmt.Printf("  KEEP_MANUAL:        %d\n", rep.KeepManual)
	fmt.Printf("  Replaceable Tests:  %.1f%% (%d/%d)\n",
		rep.ReplaceableTestsPct, rep.ProvedStatic+rep.CoveredAutoTest+rep.ConvertibleInline, rep.TotalTests)
	fmt.Printf("  Replaceable Files:  %.1f%% (%d/%d)\n",
		rep.ReplaceableFilesPct, rep.ReplaceableFiles, rep.TotalFiles)

	for _, f := range rep.Files {
		rel, rerr := filepath.Rel(wd, f.File)
		if rerr != nil {
			rel = f.File
		}
		tag := "keep"
		if f.FullyReplaceable {
			tag = "replaceable"
		}
		fmt.Printf("\n  %s [%s] (total=%d static=%d auto=%d inline=%d manual=%d)\n",
			rel, tag, f.TotalTests, f.ProvedStatic, f.CoveredAutoTest, f.ConvertibleInline, f.KeepManual)
		for _, e := range f.Entries {
			fmt.Printf("    %-18s %-32s %s\n", e.Classification, e.TestName, e.Reason)
		}
	}

	if (*emitDirectives || *migrate || *write || *verify) && len(rep.Migrations) > 0 {
		fmt.Println("\nSuggested Inline Directives:")
		for _, m := range rep.Migrations {
			rel, rerr := filepath.Rel(wd, m.TargetFile)
			if rerr != nil {
				rel = m.TargetFile
			}
			status := "preview"
			if m.Applied {
				status = "written"
			}
			if *verify {
				if m.Verified {
					status += ", verified: safe to delete replaced test"
				} else {
					status += ", UNVERIFIED: keep manual test (" + m.VerifyError + ")"
				}
			}
			fmt.Printf("  %s :: func %s [%s]\n", rel, m.FuncName, status)
			for _, d := range m.Directives {
				fmt.Printf("    %s\n", d)
			}
		}
		if *verify {
			fmt.Printf("\nVerification Summary: %d verified, %d unverified\n", rep.VerifiedMigrations, rep.FailedMigrations)
		}
	}

	return 0
}
