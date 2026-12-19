// Package stdcontracts provides pre-baked sound mathematical contracts and
// abstract interval/nullability transformers for Go standard library functions.
package stdcontracts

import (
	"fmt"
	"sort"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/domain"
)

// ReturnKind classifies the primary return value of a stdlib function.
type ReturnKind uint8

const (
	RetVoid ReturnKind = iota
	RetFloat
	RetInt
	RetBool
	RetString
	RetBytes
	RetSlice
	RetError
	RetReader
)

// String renders the return kind.
func (k ReturnKind) String() string {
	switch k {
	case RetFloat:
		return "float64"
	case RetInt:
		return "int"
	case RetBool:
		return "bool"
	case RetString:
		return "string"
	case RetBytes:
		return "[]byte"
	case RetSlice:
		return "slice"
	case RetError:
		return "error"
	case RetReader:
		return "io.Reader"
	default:
		return "void"
	}
}

// DomainCheck specifies a mathematical precondition on an input argument.
type DomainCheck uint8

const (
	DomainAny DomainCheck = iota
	DomainFinite
	DomainNonNeg
	DomainPos
	DomainUnitInterval
	DomainNonZero
	DomainNonNil
)

// String renders the precondition check.
func (d DomainCheck) String() string {
	switch d {
	case DomainFinite:
		return "finite"
	case DomainNonNeg:
		return ">= 0 (non-NaN)"
	case DomainPos:
		return "> 0 (non-NaN)"
	case DomainUnitInterval:
		return "[-1, 1] (finite)"
	case DomainNonZero:
		return "!= 0"
	case DomainNonNil:
		return "non-nil"
	default:
		return "any"
	}
}

// StdSummary encodes the formal mathematical contract and abstract transformers
// for a single Go standard library function.
type StdSummary struct {
	PkgPath        string
	FuncName       string
	Signature      string
	Doc            string
	Arity          int // -1 for variadic
	ReturnKind     ReturnKind
	MayReturnNaN   bool
	MayReturnInf   bool
	ReturnNonNil   bool
	ReturnNonNeg   bool
	ReturnRange    *domain.FloatInterval
	ReturnIntRange *domain.IntInterval
	ArgDomains     []DomainCheck
	FloatTransfer  func(args ...domain.FloatInterval) domain.FloatInterval
	IntTransfer    func(args ...domain.IntInterval) domain.IntInterval
	NullTransfer   func(args ...domain.Nullability) domain.Nullability
}

// Key returns the canonical "pkgPath.FuncName" identifier.
func (s StdSummary) Key() string {
	return s.PkgPath + "." + s.FuncName
}

var (
	registry      = map[string]StdSummary{}
	shortPkgAlias = map[string]string{
		"filepath": "path/filepath",
		"subtle":   "crypto/subtle",
	}
)

func register(s StdSummary) {
	registry[s.Key()] = s
}

func normalizePkg(pkgPath string) string {
	pkgPath = strings.TrimSpace(pkgPath)
	if canonical, ok := shortPkgAlias[pkgPath]; ok {
		return canonical
	}
	return pkgPath
}

// Lookup returns the registered StdSummary for (pkgPath, funcName).
// It accepts both canonical import paths (e.g. "path/filepath", "crypto/subtle")
// and short package identifiers (e.g. "filepath", "subtle").
func Lookup(pkgPath, funcName string) (StdSummary, bool) {
	canonical := normalizePkg(pkgPath)
	s, ok := registry[canonical+"."+funcName]
	return s, ok
}

// Count returns the total number of registered stdlib mathematical contracts.
func Count() int {
	return len(registry)
}

// All returns all registered stdlib contracts sorted deterministically by key.
func All() []StdSummary {
	out := make([]StdSummary, 0, len(registry))
	for _, s := range registry {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Key() < out[j].Key()
	})
	return out
}

// ApplyToInterval evaluates the sound float64 interval transformer for
// (pkgPath, funcName) on args. It returns (FloatTop(), false) if no float
// contract is registered for the target function.
func ApplyToInterval(pkgPath, funcName string, args ...domain.FloatInterval) (domain.FloatInterval, bool) {
	s, ok := Lookup(pkgPath, funcName)
	if !ok {
		return domain.FloatTop(), false
	}
	if s.FloatTransfer != nil {
		return s.FloatTransfer(args...), true
	}
	if s.ReturnRange != nil {
		return *s.ReturnRange, true
	}
	if s.ReturnKind == RetFloat {
		res := domain.FloatTop()
		res.MayNaN = s.MayReturnNaN
		if !s.MayReturnInf {
			res.MayPosInf = false
			res.MayNegInf = false
		}
		if s.ReturnNonNeg {
			res.Min = 0
			res.MayNegInf = false
		}
		return res, true
	}
	return domain.FloatTop(), false
}

// ApplyToIntInterval evaluates the sound integer interval transformer for
// (pkgPath, funcName) on args.
func ApplyToIntInterval(pkgPath, funcName string, args ...domain.IntInterval) (domain.IntInterval, bool) {
	s, ok := Lookup(pkgPath, funcName)
	if !ok {
		return domain.IntTop(), false
	}
	if s.IntTransfer != nil {
		return s.IntTransfer(args...), true
	}
	if s.ReturnIntRange != nil {
		return *s.ReturnIntRange, true
	}
	if s.ReturnKind == RetInt {
		if s.ReturnNonNeg {
			return domain.IntNonNeg(), true
		}
		return domain.IntTop(), true
	}
	return domain.IntTop(), false
}

// ApplyToNullability evaluates the sound nullability transformer for
// (pkgPath, funcName) on args.
func ApplyToNullability(pkgPath, funcName string, args ...domain.Nullability) (domain.Nullability, bool) {
	s, ok := Lookup(pkgPath, funcName)
	if !ok {
		return domain.NullMaybe, false
	}
	if s.NullTransfer != nil {
		return s.NullTransfer(args...), true
	}
	if s.ReturnNonNil {
		return domain.NullNonNil, true
	}
	return domain.NullMaybe, true
}

// CheckFloatArgs validates float arguments against a contract's ArgDomains
// preconditions and returns human-readable violation descriptions.
func CheckFloatArgs(pkgPath, funcName string, args ...domain.FloatInterval) []string {
	s, ok := Lookup(pkgPath, funcName)
	if !ok || len(s.ArgDomains) == 0 {
		return nil
	}
	var violations []string
	for i, req := range s.ArgDomains {
		if i >= len(args) {
			break
		}
		a := args[i]
		if a.IsBottom() {
			continue
		}
		switch req {
		case DomainFinite:
			if !a.IsFinite() {
				violations = append(violations, fmt.Sprintf("%s arg[%d] must be finite (got %s)", s.Key(), i, a))
			}
		case DomainNonNeg:
			if !a.IsNonNeg() {
				violations = append(violations, fmt.Sprintf("%s arg[%d] must be >= 0 and non-NaN (got %s)", s.Key(), i, a))
			}
		case DomainPos:
			if !a.IsPos() {
				violations = append(violations, fmt.Sprintf("%s arg[%d] must be > 0 and non-NaN (got %s)", s.Key(), i, a))
			}
		case DomainUnitInterval:
			if !a.InUnitInterval() {
				violations = append(violations, fmt.Sprintf("%s arg[%d] must be in [-1, 1] (got %s)", s.Key(), i, a))
			}
		case DomainNonZero:
			if !a.ExcludesZero() {
				violations = append(violations, fmt.Sprintf("%s arg[%d] must be non-zero (got %s)", s.Key(), i, a))
			}
		}
	}
	return violations
}
