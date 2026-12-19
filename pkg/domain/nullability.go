package domain

// Nullability tracks whether a pointer, slice, map, or interface value may be nil.
type Nullability uint8

const (
	NullBottom Nullability = iota
	NullNil
	NullNonNil
	NullMaybe
)

// MustBeNonNil reports whether the value is provably non-nil.
func (n Nullability) MustBeNonNil() bool {
	return n == NullNonNil
}

// MayBeNil reports whether the value may be nil.
func (n Nullability) MayBeNil() bool {
	return n == NullNil || n == NullMaybe
}

// Join returns the lattice join (union) of two nullability values.
func (a Nullability) Join(b Nullability) Nullability {
	if a == NullBottom {
		return b
	}
	if b == NullBottom {
		return a
	}
	if a == b {
		return a
	}
	return NullMaybe
}

// Meet returns the lattice meet (intersection) of two nullability values.
func (a Nullability) Meet(b Nullability) Nullability {
	if a == NullBottom || b == NullBottom {
		return NullBottom
	}
	if a == NullMaybe {
		return b
	}
	if b == NullMaybe {
		return a
	}
	if a == b {
		return a
	}
	return NullBottom
}

// String renders the nullability state.
func (n Nullability) String() string {
	switch n {
	case NullBottom:
		return "bottom"
	case NullNil:
		return "nil"
	case NullNonNil:
		return "nonnil"
	default:
		return "maybe-nil"
	}
}
