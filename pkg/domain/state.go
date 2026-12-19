package domain

// State combines numeric intervals, nullability, and symbolic ordering
// relations at a program point.
type State struct {
	Floats    map[string]FloatInterval
	Ints      map[string]IntInterval
	Nulls     map[string]Nullability
	Rels      *RelGraph
	Reachable bool
}

// NewState creates a reachable empty abstract state.
func NewState() *State {
	return &State{
		Floats:    make(map[string]FloatInterval),
		Ints:      make(map[string]IntInterval),
		Nulls:     make(map[string]Nullability),
		Rels:      NewRelGraph(),
		Reachable: true,
	}
}

// UnreachableState returns a bottom (unreachable) state.
func UnreachableState() *State {
	return &State{Reachable: false, Rels: NewRelGraph()}
}

// Clone returns a deep copy of s.
func (s *State) Clone() *State {
	if s == nil || !s.Reachable {
		return UnreachableState()
	}
	cp := &State{
		Floats:    make(map[string]FloatInterval, len(s.Floats)),
		Ints:      make(map[string]IntInterval, len(s.Ints)),
		Nulls:     make(map[string]Nullability, len(s.Nulls)),
		Rels:      s.Rels.Clone(),
		Reachable: true,
	}
	for k, v := range s.Floats {
		cp.Floats[k] = v
	}
	for k, v := range s.Ints {
		cp.Ints[k] = v
	}
	for k, v := range s.Nulls {
		cp.Nulls[k] = v
	}
	return cp
}

// MarkUnreachable marks the current path as infeasible.
func (s *State) MarkUnreachable() {
	s.Reachable = false
}

// GetFloat returns the float interval for name, defaulting to FloatTop.
func (s *State) GetFloat(name string) FloatInterval {
	if s == nil || !s.Reachable {
		return FloatBottom()
	}
	if v, ok := s.Floats[name]; ok {
		return v
	}
	return FloatTop()
}

// SetFloat sets the float interval for name, marking unreachable if bottom.
func (s *State) SetFloat(name string, v FloatInterval) {
	if !s.Reachable {
		return
	}
	if v.IsBottom() {
		s.Reachable = false
		return
	}
	s.Floats[name] = v
}

// GetInt returns the integer interval for name, defaulting to IntTop.
func (s *State) GetInt(name string) IntInterval {
	if s == nil || !s.Reachable {
		return IntBottom()
	}
	if v, ok := s.Ints[name]; ok {
		return v
	}
	return IntTop()
}

// SetInt sets the integer interval for name, marking unreachable if bottom.
func (s *State) SetInt(name string, v IntInterval) {
	if !s.Reachable {
		return
	}
	if v.IsBottom() {
		s.Reachable = false
		return
	}
	s.Ints[name] = v
}

// GetNull returns the nullability for name, defaulting to NullMaybe.
func (s *State) GetNull(name string) Nullability {
	if s == nil || !s.Reachable {
		return NullBottom
	}
	if v, ok := s.Nulls[name]; ok {
		return v
	}
	return NullMaybe
}

// SetNull sets the nullability for name, marking unreachable if bottom.
func (s *State) SetNull(name string, v Nullability) {
	if !s.Reachable {
		return
	}
	if v == NullBottom {
		s.Reachable = false
		return
	}
	s.Nulls[name] = v
}

// Join merges two control-flow paths soundly.
func (a *State) Join(b *State) *State {
	if a == nil || !a.Reachable {
		return b.Clone()
	}
	if b == nil || !b.Reachable {
		return a.Clone()
	}
	res := NewState()
	// Join floats present in either branch (missing = Top).
	for k, va := range a.Floats {
		if vb, ok := b.Floats[k]; ok {
			res.Floats[k] = va.Join(vb)
		} else {
			res.Floats[k] = FloatTop()
		}
	}
	for k := range b.Floats {
		if _, ok := a.Floats[k]; !ok {
			res.Floats[k] = FloatTop()
		}
	}
	// Join ints.
	for k, va := range a.Ints {
		if vb, ok := b.Ints[k]; ok {
			res.Ints[k] = va.Join(vb)
		} else {
			res.Ints[k] = IntTop()
		}
	}
	for k := range b.Ints {
		if _, ok := a.Ints[k]; !ok {
			res.Ints[k] = IntTop()
		}
	}
	// Join nullabilities.
	for k, va := range a.Nulls {
		if vb, ok := b.Nulls[k]; ok {
			res.Nulls[k] = va.Join(vb)
		} else {
			res.Nulls[k] = NullMaybe
		}
	}
	for k := range b.Nulls {
		if _, ok := a.Nulls[k]; !ok {
			res.Nulls[k] = NullMaybe
		}
	}
	res.Rels = a.Rels.Join(b.Rels)
	return res
}

// Widen widens state a with next iteration state b for loop convergence.
func (a *State) Widen(b *State) *State {
	if a == nil || !a.Reachable {
		return b.Clone()
	}
	if b == nil || !b.Reachable {
		return a.Clone()
	}
	res := NewState()
	for k, va := range a.Floats {
		if vb, ok := b.Floats[k]; ok {
			res.Floats[k] = va.Widen(vb)
		} else {
			res.Floats[k] = FloatTop()
		}
	}
	for k, va := range a.Ints {
		if vb, ok := b.Ints[k]; ok {
			res.Ints[k] = va.Widen(vb)
		} else {
			res.Ints[k] = IntTop()
		}
	}
	for k, va := range a.Nulls {
		if vb, ok := b.Nulls[k]; ok {
			res.Nulls[k] = va.Join(vb)
		} else {
			res.Nulls[k] = NullMaybe
		}
	}
	res.Rels = a.Rels.Join(b.Rels)
	return res
}
