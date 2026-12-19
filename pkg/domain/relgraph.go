package domain

import "math"

// relBound represents an inequality u + delta <= v (or < when strict is true).
type relBound struct {
	delta  int64
	strict bool
}

func (b relBound) strongerThan(other relBound) bool {
	if b.delta != other.delta {
		return b.delta > other.delta
	}
	return b.strict && !other.strict
}

func (b relBound) compose(next relBound) (relBound, bool) {
	d, ok := safeAdd64(b.delta, next.delta)
	if !ok {
		if b.delta > 0 && next.delta > 0 {
			// Positive overflow: u + MaxInt64 < w is a sound weaker bound.
			return relBound{delta: math.MaxInt64, strict: true}, true
		}
		// Negative underflow: clamping to MinInt64 would unsoundly strengthen the bound.
		return relBound{}, false
	}
	return relBound{delta: d, strict: b.strict || next.strict}, true
}

func weakerBound(a, b relBound) relBound {
	if a.strongerThan(b) {
		return b
	}
	return a
}

// RelGraph is a lightweight symbolic relational ordering graph.
// Each directed edge u -> v with bound (delta, strict) encodes:
//   - u + delta <= v  (when !strict)
//   - u + delta <  v  (when strict)
//
// This allows Syubil to prove symbolic invariants such as:
//   - lo <= hi => result >= lo && result <= hi (for arbitrary unknown floats)
//   - 0 <= i < len(s) (inside loops and slice guards)
type RelGraph struct {
	edges map[string]map[string]relBound
}

// NewRelGraph creates an empty relational graph.
func NewRelGraph() *RelGraph {
	return &RelGraph{edges: make(map[string]map[string]relBound)}
}

// Clone returns a deep copy of g.
func (g *RelGraph) Clone() *RelGraph {
	if g == nil {
		return NewRelGraph()
	}
	cp := &RelGraph{edges: make(map[string]map[string]relBound, len(g.edges))}
	for u, m := range g.edges {
		inner := make(map[string]relBound, len(m))
		for v, b := range m {
			inner[v] = b
		}
		cp.edges[u] = inner
	}
	return cp
}

// AddDiff records u + delta <= v (or < when strict).
// Returns false if adding the constraint introduces a contradiction (e.g. u < u).
func (g *RelGraph) AddDiff(u, v string, delta int64, strict bool) bool {
	if u == "" || v == "" {
		return true
	}
	b := relBound{delta: delta, strict: strict}
	if u == v {
		return !(b.delta > 0 || (b.delta == 0 && b.strict))
	}
	// Check if v -> u already proves a contradicting bound.
	if rev, ok := g.query(v, u); ok {
		if comb, ok := b.compose(rev); ok {
			if comb.delta > 0 || (comb.delta == 0 && comb.strict) {
				return false
			}
		}
	}
	m, ok := g.edges[u]
	if !ok {
		m = make(map[string]relBound)
		g.edges[u] = m
	}
	if cur, exists := m[v]; !exists || b.strongerThan(cur) {
		m[v] = b
	}
	return true
}

// AddLE records u <= v.
func (g *RelGraph) AddLE(u, v string) bool { return g.AddDiff(u, v, 0, false) }

// AddLT records u < v.
func (g *RelGraph) AddLT(u, v string) bool { return g.AddDiff(u, v, 0, true) }

// AddEQ records u == v.
func (g *RelGraph) AddEQ(u, v string) bool {
	return g.AddLE(u, v) && g.AddLE(v, u)
}

// ProvesLE reports whether g proves u <= v.
func (g *RelGraph) ProvesLE(u, v string) bool {
	if u == v && u != "" {
		return true
	}
	b, ok := g.query(u, v)
	return ok && (b.delta > 0 || b.delta == 0)
}

// ProvesLT reports whether g proves u < v.
func (g *RelGraph) ProvesLT(u, v string) bool {
	if u == v {
		return false
	}
	b, ok := g.query(u, v)
	return ok && (b.delta > 0 || (b.delta == 0 && b.strict))
}

// ProvesEQ reports whether g proves u == v.
func (g *RelGraph) ProvesEQ(u, v string) bool {
	return g.ProvesLE(u, v) && g.ProvesLE(v, u)
}

// Kill projects out variable v while preserving transitive relations u -> w
// that passed through v.
func (g *RelGraph) Kill(v string) {
	if g == nil || v == "" {
		return
	}
	out := g.edges[v]
	// Collect predecessors of v.
	type predEdge struct {
		u string
		b relBound
	}
	var preds []predEdge
	for u, m := range g.edges {
		if u == v {
			continue
		}
		if b, ok := m[v]; ok {
			preds = append(preds, predEdge{u: u, b: b})
			delete(m, v)
		}
	}
	delete(g.edges, v)

	// Reconnect pred -> succ directly.
	for _, p := range preds {
		for w, ob := range out {
			if w == p.u {
				continue
			}
			comb, ok := p.b.compose(ob)
			if !ok {
				continue
			}
			m := g.edges[p.u]
			if cur, exists := m[w]; !exists || comb.strongerThan(cur) {
				m[w] = comb
			}
		}
	}
}

// Assign models dst = src: kills old dst constraints and binds dst == src.
func (g *RelGraph) Assign(dst, src string) {
	if dst == src {
		return
	}
	g.Kill(dst)
	if src != "" {
		g.AddEQ(dst, src)
	}
}

// AssignOffset models dst = src + delta (e.g. i = i + 1 or n - 1).
func (g *RelGraph) AssignOffset(dst, src string, delta int64) {
	if dst == "" {
		return
	}
	if dst == src {
		// In-place shift: dst_new = dst_old + delta.
		// Every old edge dst -> w (b) means dst_old + b <= w => dst_new + (b - delta) <= w.
		// Every old edge u -> dst (b) means u + b <= dst_old => u + (b + delta) <= dst_new.
		if out, ok := g.edges[dst]; ok {
			for w, b := range out {
				if nd, ok := safeSub64(b.delta, delta); ok {
					out[w] = relBound{delta: nd, strict: b.strict}
				} else {
					delete(out, w)
				}
			}
		}
		for u, m := range g.edges {
			if u == dst {
				continue
			}
			if b, ok := m[dst]; ok {
				if nd, ok := safeAdd64(b.delta, delta); ok {
					m[dst] = relBound{delta: nd, strict: b.strict}
				} else {
					delete(m, dst)
				}
			}
		}
		return
	}
	g.Kill(dst)
	if src != "" {
		// src + delta <= dst and dst - delta <= src
		g.AddDiff(src, dst, delta, false)
		if neg, ok := safeSub64(0, delta); ok {
			g.AddDiff(dst, src, neg, false)
		}
	}
}

// query finds the strongest provable bound u -> target using a bounded
// longest-path relaxation (Bellman-Ford over reachable nodes).
func (g *RelGraph) query(start, target string) (relBound, bool) {
	if g == nil || start == "" || target == "" {
		return relBound{}, false
	}
	if start == target {
		return relBound{delta: 0, strict: false}, true
	}
	// Collect reachable nodes from start via BFS.
	visited := map[string]bool{start: true}
	queue := []string{start}
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		for v := range g.edges[u] {
			if !visited[v] {
				visited[v] = true
				queue = append(queue, v)
			}
		}
	}
	if !visited[target] {
		return relBound{}, false
	}

	best := map[string]relBound{start: {delta: 0, strict: false}}
	maxSteps := len(visited)
	for step := 0; step < maxSteps; step++ {
		changed := false
		for u := range visited {
			ub, ok := best[u]
			if !ok {
				continue
			}
			for v, eb := range g.edges[u] {
				if !visited[v] {
					continue
				}
				cand, ok := ub.compose(eb)
				if !ok {
					continue
				}
				if cur, exists := best[v]; !exists || cand.strongerThan(cur) {
					best[v] = cand
					changed = true
				}
			}
		}
		if !changed {
			break
		}
	}
	b, ok := best[target]
	return b, ok
}

// allNodes returns all variable names appearing in g.
func (g *RelGraph) allNodes() []string {
	set := make(map[string]struct{})
	for u, m := range g.edges {
		set[u] = struct{}{}
		for v := range m {
			set[v] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	return out
}

// Join returns a new RelGraph containing only symbolic relations provable in
// BOTH a and b.
func (a *RelGraph) Join(b *RelGraph) *RelGraph {
	res := NewRelGraph()
	if a == nil || b == nil {
		return res
	}
	nodesA := a.allNodes()
	nodeSetB := make(map[string]struct{})
	for _, n := range b.allNodes() {
		nodeSetB[n] = struct{}{}
	}
	var common []string
	for _, n := range nodesA {
		if _, ok := nodeSetB[n]; ok {
			common = append(common, n)
		}
	}
	for _, u := range common {
		for _, v := range common {
			if u == v {
				continue
			}
			ba, okA := a.query(u, v)
			if !okA {
				continue
			}
			bb, okB := b.query(u, v)
			if !okB {
				continue
			}
			w := weakerBound(ba, bb)
			// Only keep non-trivial >= 0 bounds to keep graphs compact.
			if w.delta >= 0 {
				res.AddDiff(u, v, w.delta, w.strict)
			}
		}
	}
	return res
}
