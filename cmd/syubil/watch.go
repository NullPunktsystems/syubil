package main

import (
	"context"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

type fileStamp struct {
	modNano int64
	size    int64
}

func runWatch(args []string) int {
	fs := flag.NewFlagSet("syubil watch", flag.ContinueOnError)
	var cf checkFlags
	bindCheckFlags(fs, &cf, false)
	interval := fs.Duration("interval", 250*time.Millisecond, "polling interval for file mtime watcher")
	once := fs.Bool("once", false, "run a single cached watch check and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *interval < 50*time.Millisecond {
		*interval = 50 * time.Millisecond
	}

	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{"./..."}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return watchLoop(ctx, paths, cf, *interval, *once)
}

func watchLoop(ctx context.Context, paths []string, cf checkFlags, interval time.Duration, once bool) int {
	roots := watchRoots(paths)
	prev := snapshotGoFiles(roots)

	runOnce := func(changed []string) int {
		start := time.Now()
		rep, _, wd, err := executeCheck(paths, cf)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[%s] syubil watch error: %v\n", time.Now().Format("15:04:05"), err)
			return 2
		}
		elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
		if len(changed) > 0 {
			fmt.Printf("[%s] changed: %s\n", time.Now().Format("15:04:05"), strings.Join(changed, ", "))
		}
		_ = report.WriteTerminal(os.Stdout, rep, report.TerminalOptions{
			ShowProved:   cf.verbose,
			ShowSnippets: false,
			BaseDir:      wd,
		})
		fmt.Printf("[%s] watch check complete in %.2f ms (failed=%d warnings=%d)\n",
			time.Now().Format("15:04:05"), elapsedMs, rep.Summary.Failed, rep.Summary.Warnings)
		if rep.Summary.Failed > 0 {
			return 1
		}
		return 0
	}

	code := runOnce(nil)
	if once {
		return code
	}

	fmt.Printf("Watching %d Go/config file(s) every %s (Ctrl+C to stop)...\n", len(prev), interval)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return 0
		case <-ticker.C:
			curr := snapshotGoFiles(roots)
			changed := diffSnapshots(prev, curr)
			if len(changed) > 0 {
				prev = curr
				runOnce(changed)
			}
		}
	}
}

func watchRoots(paths []string) []string {
	seen := make(map[string]bool)
	var roots []string
	for _, p := range paths {
		clean := strings.TrimSuffix(p, "/...")
		if clean == "" || clean == "..." {
			clean = "."
		}
		if info, err := os.Stat(clean); err == nil && !info.IsDir() {
			clean = filepath.Dir(clean)
		}
		abs, err := filepath.Abs(clean)
		if err != nil {
			abs = clean
		}
		if !seen[abs] {
			seen[abs] = true
			roots = append(roots, abs)
		}
	}
	if len(roots) == 0 {
		roots = []string{"."}
	}
	return roots
}

func snapshotGoFiles(roots []string) map[string]fileStamp {
	snap := make(map[string]fileStamp, 64)
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "vendor" || name == "node_modules" || name == ".syubil-cache" || (strings.HasPrefix(name, ".") && p != root) {
					return filepath.SkipDir
				}
				return nil
			}
			name := d.Name()
			if !strings.HasSuffix(name, ".go") && name != "syubil.toml" {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			snap[p] = fileStamp{
				modNano: info.ModTime().UnixNano(),
				size:    info.Size(),
			}
			return nil
		})
	}
	return snap
}

func diffSnapshots(prev, curr map[string]fileStamp) []string {
	var changed []string
	for p, stamp := range curr {
		if old, ok := prev[p]; !ok || old != stamp {
			changed = append(changed, filepath.Base(p))
		}
	}
	for p := range prev {
		if _, ok := curr[p]; !ok {
			changed = append(changed, filepath.Base(p)+" (deleted)")
		}
	}
	if len(changed) > 5 {
		changed = append(changed[:5], fmt.Sprintf("+%d more", len(changed)-5))
	}
	return changed
}
