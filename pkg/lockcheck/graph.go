package lockcheck

import (
	"fmt"
	"sort"
	"strings"
)

type transAcquire struct {
	lock  LockID
	mode  LockMode
	trace []TraceStep
}

// proveInterprocedural computes transitive lock acquisitions across the callgraph,
// detects cross-function re-entrant locks (e.g. RLock -> helper -> RLock), and
// detects AB/BA or k-way lock-order cycles across all functions in the package.
func (pa *pkgAnalyzer) proveInterprocedural() {
	// 1. Fixed-point propagation of transitive lock acquisitions.
	trans := make(map[string]map[string]transAcquire, len(pa.funcs))
	for fKey, sum := range pa.funcs {
		m := make(map[string]transAcquire, len(sum.directAcquires))
		for lKey, ev := range sum.directAcquires {
			m[lKey] = transAcquire{
				lock: ev.lock,
				mode: ev.mode,
				trace: []TraceStep{
					{FuncName: sum.name, File: ev.file, Line: ev.line, Action: fmt.Sprintf("acquires %s.%s", ev.lock.Display, ev.mode)},
				},
			}
		}
		trans[fKey] = m
	}

	funcKeys := make([]string, 0, len(pa.funcs))
	for k := range pa.funcs {
		funcKeys = append(funcKeys, k)
	}
	sort.Strings(funcKeys)

	changed := true
	for iter := 0; changed && iter <= len(funcKeys)+1; iter++ {
		changed = false
		for _, fKey := range funcKeys {
			sum := pa.funcs[fKey]
			dst := trans[fKey]
			for _, cs := range sum.calls {
				calleeAcq, ok := trans[cs.calleeKey]
				if !ok {
					continue
				}
				for lKey, acq := range calleeAcq {
					if _, exists := dst[lKey]; exists {
						continue
					}
					// Prepend call step to trace.
					step := TraceStep{
						FuncName: sum.name,
						File:     cs.file,
						Line:     cs.line,
						Action:   fmt.Sprintf("calls %s", cs.calleeName),
					}
					tr := make([]TraceStep, 0, len(acq.trace)+1)
					tr = append(tr, step)
					tr = append(tr, acq.trace...)
					dst[lKey] = transAcquire{
						lock:  acq.lock,
						mode:  acq.mode,
						trace: tr,
					}
					changed = true
				}
			}
		}
	}

	// 2. Check every call site for inter-procedural re-entrant locks AND build
	// the global lock-order directed graph (both direct and inter-procedural edges).
	adj := make(map[string]map[string]orderEdge) // fromLockKey -> toLockKey -> representative edge
	addEdge := func(e orderEdge) {
		if e.from.Key == e.to.Key {
			return
		}
		if adj[e.from.Key] == nil {
			adj[e.from.Key] = make(map[string]orderEdge)
		}
		if _, exists := adj[e.from.Key][e.to.Key]; !exists {
			adj[e.from.Key][e.to.Key] = e
		}
	}

	for _, fKey := range funcKeys {
		sum := pa.funcs[fKey]
		for _, e := range sum.edges {
			addEdge(e)
		}
		for _, cs := range sum.calls {
			if len(cs.held) == 0 {
				continue
			}
			calleeAcq, ok := trans[cs.calleeKey]
			if !ok {
				continue
			}
			// Sort callee-acquired lock keys for deterministic output.
			cLocks := make([]string, 0, len(calleeAcq))
			for lk := range calleeAcq {
				cLocks = append(cLocks, lk)
			}
			sort.Strings(cLocks)

			for _, h := range cs.held {
				// Re-entrant lock across call chain?
				if acq, reentrant := calleeAcq[h.lock.Key]; reentrant {
					tr := make([]TraceStep, 0, len(acq.trace)+2)
					tr = append(tr,
						TraceStep{FuncName: sum.name, File: h.file, Line: h.line, Action: fmt.Sprintf("holds %s.%s", h.lock.Display, h.mode)},
						TraceStep{FuncName: sum.name, File: cs.file, Line: cs.line, Action: fmt.Sprintf("calls %s", cs.calleeName)},
					)
					tr = append(tr, acq.trace...)
					pa.findings = append(pa.findings, Finding{
						Kind:     KindReentrantLock,
						File:     cs.file,
						Line:     cs.line,
						Col:      cs.col,
						FuncName: sum.name,
						Lock:     h.lock,
						Message:  fmt.Sprintf("re-entrant %s on %s via call to %s while holding %s (acquired at line %d)", acq.mode, h.lock.Display, cs.calleeName, h.mode, h.line),
						Trace:    tr,
					})
				}

				// Inter-procedural lock-order edges: h.lock -> other locks acquired by callee.
				for _, lk := range cLocks {
					if lk == h.lock.Key {
						continue
					}
					acq := calleeAcq[lk]
					tr := make([]TraceStep, 0, len(acq.trace)+2)
					tr = append(tr,
						TraceStep{FuncName: sum.name, File: h.file, Line: h.line, Action: fmt.Sprintf("holds %s.%s", h.lock.Display, h.mode)},
						TraceStep{FuncName: sum.name, File: cs.file, Line: cs.line, Action: fmt.Sprintf("calls %s", cs.calleeName)},
					)
					tr = append(tr, acq.trace...)
					addEdge(orderEdge{
						from:   h.lock,
						to:     acq.lock,
						caller: sum.name,
						file:   cs.file,
						line:   cs.line,
						trace:  tr,
					})
				}
			}
		}
	}

	// 3. Detect all elementary lock-order cycles (AB/BA, ABC/CA, etc.).
	pa.detectLockOrderCycles(adj)
}

func (pa *pkgAnalyzer) detectLockOrderCycles(adj map[string]map[string]orderEdge) {
	nodes := make([]string, 0, len(adj))
	for k := range adj {
		nodes = append(nodes, k)
	}
	sort.Strings(nodes)

	seenCycles := make(map[string]struct{})

	for _, start := range nodes {
		// Elementary cycle DFS restricted to nodes >= start to avoid duplicates.
		var path []string
		var edges []orderEdge
		inPath := make(map[string]bool)

		var dfs func(u string)
		dfs = func(u string) {
			inPath[u] = true
			path = append(path, u)

			neighbors := make([]string, 0, len(adj[u]))
			for v := range adj[u] {
				neighbors = append(neighbors, v)
			}
			sort.Strings(neighbors)

			for _, v := range neighbors {
				e := adj[u][v]
				if v == start && len(path) >= 2 {
					cycleEdges := append(append([]orderEdge(nil), edges...), e)
					sig := strings.Join(path, "->")
					if _, dup := seenCycles[sig]; !dup {
						seenCycles[sig] = struct{}{}
						pa.reportLockCycle(cycleEdges)
					}
					continue
				}
				if v < start || inPath[v] {
					continue
				}
				edges = append(edges, e)
				dfs(v)
				edges = edges[:len(edges)-1]
			}

			path = path[:len(path)-1]
			delete(inPath, u)
		}

		dfs(start)
	}
}

func (pa *pkgAnalyzer) reportLockCycle(edges []orderEdge) {
	if len(edges) == 0 {
		return
	}
	names := make([]string, 0, len(edges)+1)
	var trace []TraceStep
	for _, e := range edges {
		names = append(names, e.from.Display)
		trace = append(trace, TraceStep{
			FuncName: e.caller,
			File:     e.file,
			Line:     e.line,
			Action:   fmt.Sprintf("acquires %s while holding %s", e.to.Display, e.from.Display),
		})
	}
	names = append(names, edges[0].from.Display)

	first := edges[0]
	pa.findings = append(pa.findings, Finding{
		Kind:     KindLockOrderCycle,
		File:     first.file,
		Line:     first.line,
		FuncName: first.caller,
		Lock:     first.from,
		Message:  fmt.Sprintf("lock-order cycle detected: %s", strings.Join(names, " -> ")),
		Trace:    trace,
	})
}

func sortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		if findings[i].Kind != findings[j].Kind {
			return findings[i].Kind < findings[j].Kind
		}
		return findings[i].Message < findings[j].Message
	})
}
