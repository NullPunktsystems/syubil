// SPDX-License-Identifier: Apache-2.0

package autotest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type batchTarget struct {
	planIdx int
	pkgDir  string
	pkgName string
	relArg  string
	testSrc string
}

type goTestEvent struct {
	Action  string `json:"Action"`
	Package string `json:"Package"`
	Output  string `json:"Output"`
}

// executeBatchedOverlayTests runs ALL uncached target packages in a SINGLE
// `go test -json -overlay=...` invocation, dramatically reducing Go compiler
// startup overhead compared to per-package subprocesses.
func executeBatchedOverlayTests(workDir string, targets []batchTarget, race bool, timeout time.Duration) (map[int][]Failure, map[int]string, error) {
	failuresByPlan := make(map[int][]Failure)
	errorsByPlan := make(map[int]string)
	if len(targets) == 0 {
		return failuresByPlan, errorsByPlan, nil
	}

	tmpDir, err := os.MkdirTemp("", "syubil-autotest-batch-*")
	if err != nil {
		return nil, nil, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	// Run batch; if any package has a build-fail, isolate and re-run the rest.
	active := targets
	for attempt := 0; attempt < 2 && len(active) > 0; attempt++ {
		replaceMap := make(map[string]string, len(active))
		pkgArgs := make([]string, 0, len(active))
		byPkgSuffix := make(map[string]batchTarget, len(active))

		for i, t := range active {
			genPath := filepath.Join(tmpDir, fmt.Sprintf("pkg_%d_%d_syubil_autotest_gen_test.go", attempt, i))
			if err := os.WriteFile(genPath, []byte(t.testSrc), 0o644); err != nil {
				return nil, nil, err
			}
			virtualTarget := filepath.Join(t.pkgDir, "syubil_autotest_gen_test.go")
			replaceMap[virtualTarget] = genPath
			pkgArgs = append(pkgArgs, t.relArg)
			byPkgSuffix[t.pkgName] = t
		}

		overlayBytes, err := json.Marshal(map[string]any{"Replace": replaceMap})
		if err != nil {
			return nil, nil, err
		}
		overlayPath := filepath.Join(tmpDir, fmt.Sprintf("overlay_%d.json", attempt))
		if err := os.WriteFile(overlayPath, overlayBytes, 0o644); err != nil {
			return nil, nil, err
		}

		batchTimeout := timeout
		if len(active) > 1 {
			scaled := timeout + time.Duration(len(active))*2*time.Second
			if scaled > 2*time.Minute {
				scaled = 2 * time.Minute
			}
			batchTimeout = scaled
		}
		ctx, cancel := context.WithTimeout(context.Background(), batchTimeout)
		args := []string{"test", "-json", "-v", "-count=1", "-overlay=" + overlayPath, "-run", "^TestSyubilAutoTest$"}
		if race {
			args = append(args, "-race")
		}
		args = append(args, pkgArgs...)

		cmd := exec.CommandContext(ctx, "go", args...)
		cmd.Dir = workDir
		out, runErr := cmd.CombinedOutput()
		cancel()

		buildFailedPkgs := make(map[string]string)
		pkgOutputs := make(map[string]*strings.Builder)
		var rawLines []string

		scanner := bufio.NewScanner(bytes.NewReader(out))
		scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for scanner.Scan() {
			line := scanner.Text()
			var ev goTestEvent
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				rawLines = append(rawLines, line)
				continue
			}
			if ev.Action == "build-fail" && ev.Package != "" {
				buildFailedPkgs[ev.Package] = "build failed in synthesized overlay"
				continue
			}
			if ev.Action == "build-output" && ev.Package != "" {
				if prev := buildFailedPkgs[ev.Package]; prev == "" {
					buildFailedPkgs[ev.Package] = strings.TrimSpace(ev.Output)
				}
				continue
			}
			if ev.Output != "" && ev.Package != "" {
				sb := pkgOutputs[ev.Package]
				if sb == nil {
					sb = &strings.Builder{}
					pkgOutputs[ev.Package] = sb
				}
				sb.WriteString(ev.Output)
			}
		}

		for pkgPath, sb := range pkgOutputs {
			targetIdx := matchTargetPlanIdx(pkgPath, active)
			if targetIdx < 0 {
				continue
			}
			pkgOut := sb.String()
			for _, line := range strings.Split(pkgOut, "\n") {
				idx := strings.Index(line, "SYUBIL_AUTOTEST_JSON:")
				if idx < 0 {
					continue
				}
				payload := strings.TrimSpace(line[idx+len("SYUBIL_AUTOTEST_JSON:"):])
				var parsed []Failure
				if uerr := json.Unmarshal([]byte(payload), &parsed); uerr == nil {
					for j := range parsed {
						if parsed[j].Package == "" {
							parsed[j].Package = filepath.Base(pkgPath)
						}
					}
					failuresByPlan[targetIdx] = append(failuresByPlan[targetIdx], parsed...)
				}
			}
			if strings.Contains(pkgOut, "WARNING: DATA RACE") {
				failuresByPlan[targetIdx] = append(failuresByPlan[targetIdx], Failure{
					Package:  filepath.Base(pkgPath),
					Function: "TestSyubilAutoTest",
					Kind:     FailureDataRace,
					Message:  "Go race detector reported a DATA RACE during synthesized execution",
					Repro:    fmt.Sprintf("go test -race -run TestSyubilAutoTest %s", pkgPath),
				})
			}
		}

		if len(buildFailedPkgs) > 0 && len(active) > 1 && attempt == 0 {
			var nextActive []batchTarget
			for _, t := range active {
				if reason, bad := matchBuildFail(t, buildFailedPkgs); bad {
					errorsByPlan[t.planIdx] = compactErr(reason, 180)
				} else {
					nextActive = append(nextActive, t)
				}
			}
			if len(nextActive) < len(active) {
				active = nextActive
				continue
			}
		}

		// Record any remaining build failures.
		for _, t := range active {
			if reason, bad := matchBuildFail(t, buildFailedPkgs); bad {
				errorsByPlan[t.planIdx] = compactErr(reason, 180)
			}
		}
		if runErr != nil && len(failuresByPlan) == 0 && len(errorsByPlan) == 0 {
			msg := compactErr(strings.Join(rawLines, " "), 180)
			if msg == "" {
				msg = compactErr(string(out), 180)
			}
			for _, t := range active {
				errorsByPlan[t.planIdx] = "auto-test execution error: " + msg
			}
		}
		break
	}

	return failuresByPlan, errorsByPlan, nil
}

func matchTargetPlanIdx(goPkg string, targets []batchTarget) int {
	cleanPkg := filepath.ToSlash(goPkg)
	for _, t := range targets {
		rel := strings.TrimPrefix(filepath.ToSlash(t.relArg), "./")
		if rel == "." {
			if !strings.Contains(cleanPkg, "/") || strings.HasSuffix(cleanPkg, "/"+t.pkgName) {
				return t.planIdx
			}
			continue
		}
		if strings.HasSuffix(cleanPkg, "/"+rel) || cleanPkg == rel {
			return t.planIdx
		}
	}
	base := filepath.Base(cleanPkg)
	for _, t := range targets {
		if t.pkgName == base {
			return t.planIdx
		}
	}
	if len(targets) == 1 {
		return targets[0].planIdx
	}
	return -1
}

func matchBuildFail(t batchTarget, failed map[string]string) (string, bool) {
	rel := strings.TrimPrefix(filepath.ToSlash(t.relArg), "./")
	for pkgPath, reason := range failed {
		clean := filepath.ToSlash(pkgPath)
		if strings.HasSuffix(clean, "/"+rel) || clean == rel || filepath.Base(clean) == t.pkgName {
			return reason, true
		}
	}
	return "", false
}
