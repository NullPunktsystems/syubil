package stdcontracts

import (
	"math"

	"github.com/NullPunktsystems/syubil/pkg/domain"
)

func init() {
	registerStdlibContracts()
}

func intRangePtr(lo, hi int64) *domain.IntInterval {
	iv := domain.IntRange(lo, hi)
	return &iv
}

func registerStdlibContracts() {
	// --- strings ---
	register(StdSummary{
		PkgPath:        "strings",
		FuncName:       "Len",
		Signature:      "func Len(s string) int",
		Doc:            "returns non-negative byte length >= 0",
		Arity:          1,
		ReturnKind:     RetInt,
		ReturnNonNeg:   true,
		ReturnIntRange: intRangePtr(0, math.MaxInt64),
	})
	register(StdSummary{
		PkgPath:    "strings",
		FuncName:   "TrimSpace",
		Signature:  "func TrimSpace(s string) string",
		Doc:        "returns slice of s with leading/trailing Unicode whitespace removed; len(res) <= len(s)",
		Arity:      1,
		ReturnKind: RetString,
	})
	register(StdSummary{
		PkgPath:      "strings",
		FuncName:     "Split",
		Signature:    "func Split(s, sep string) []string",
		Doc:          "always returns a non-nil slice of substrings (len >= 1 when sep != \"\")",
		Arity:        2,
		ReturnKind:   RetSlice,
		ReturnNonNil: true,
	})
	register(StdSummary{
		PkgPath:    "strings",
		FuncName:   "HasPrefix",
		Signature:  "func HasPrefix(s, prefix string) bool",
		Doc:        "total predicate reporting whether s begins with prefix",
		Arity:      2,
		ReturnKind: RetBool,
	})
	register(StdSummary{
		PkgPath:    "strings",
		FuncName:   "HasSuffix",
		Signature:  "func HasSuffix(s, suffix string) bool",
		Doc:        "total predicate reporting whether s ends with suffix",
		Arity:      2,
		ReturnKind: RetBool,
	})
	register(StdSummary{
		PkgPath:    "strings",
		FuncName:   "Contains",
		Signature:  "func Contains(s, substr string) bool",
		Doc:        "total predicate reporting whether substr is within s",
		Arity:      2,
		ReturnKind: RetBool,
	})
	register(StdSummary{
		PkgPath:        "strings",
		FuncName:       "Count",
		Signature:      "func Count(s, substr string) int",
		Doc:            "returns non-negative count >= 0 of non-overlapping instances of substr in s",
		Arity:          2,
		ReturnKind:     RetInt,
		ReturnNonNeg:   true,
		ReturnIntRange: intRangePtr(0, math.MaxInt64),
	})
	register(StdSummary{
		PkgPath:        "strings",
		FuncName:       "Index",
		Signature:      "func Index(s, substr string) int",
		Doc:            "returns byte index >= 0 of first substr in s, or -1 if absent",
		Arity:          2,
		ReturnKind:     RetInt,
		ReturnIntRange: intRangePtr(-1, math.MaxInt64),
	})
	register(StdSummary{
		PkgPath:        "strings",
		FuncName:       "Compare",
		Signature:      "func Compare(a, b string) int",
		Doc:            "returns -1, 0, or +1 lexicographically comparing a and b",
		Arity:          2,
		ReturnKind:     RetInt,
		ReturnIntRange: intRangePtr(-1, 1),
	})
	register(StdSummary{
		PkgPath:    "strings",
		FuncName:   "Join",
		Signature:  "func Join(elems []string, sep string) string",
		Doc:        "concatenates elems separated by sep; never panics",
		Arity:      2,
		ReturnKind: RetString,
	})

	// --- bytes ---
	register(StdSummary{
		PkgPath:    "bytes",
		FuncName:   "Equal",
		Signature:  "func Equal(a, b []byte) bool",
		Doc:        "reports whether a and b have identical length and contents; nil equals empty slice",
		Arity:      2,
		ReturnKind: RetBool,
	})
	register(StdSummary{
		PkgPath:        "bytes",
		FuncName:       "Compare",
		Signature:      "func Compare(a, b []byte) int",
		Doc:            "returns -1, 0, or +1 lexicographically comparing a and b",
		Arity:          2,
		ReturnKind:     RetInt,
		ReturnIntRange: intRangePtr(-1, 1),
	})
	register(StdSummary{
		PkgPath:    "bytes",
		FuncName:   "Contains",
		Signature:  "func Contains(b, subslice []byte) bool",
		Doc:        "total predicate reporting whether subslice is within b",
		Arity:      2,
		ReturnKind: RetBool,
	})
	register(StdSummary{
		PkgPath:        "bytes",
		FuncName:       "Count",
		Signature:      "func Count(s, sep []byte) int",
		Doc:            "returns non-negative count >= 0 of non-overlapping instances of sep in s",
		Arity:          2,
		ReturnKind:     RetInt,
		ReturnNonNeg:   true,
		ReturnIntRange: intRangePtr(0, math.MaxInt64),
	})
	register(StdSummary{
		PkgPath:        "bytes",
		FuncName:       "Index",
		Signature:      "func Index(s, sep []byte) int",
		Doc:            "returns index >= 0 of first sep in s, or -1 if absent",
		Arity:          2,
		ReturnKind:     RetInt,
		ReturnIntRange: intRangePtr(-1, math.MaxInt64),
	})
	register(StdSummary{
		PkgPath:      "bytes",
		FuncName:     "Split",
		Signature:    "func Split(s, sep []byte) [][]byte",
		Doc:          "always returns a non-nil slice of sub-slices",
		Arity:        2,
		ReturnKind:   RetSlice,
		ReturnNonNil: true,
	})
	register(StdSummary{
		PkgPath:    "bytes",
		FuncName:   "TrimSpace",
		Signature:  "func TrimSpace(s []byte) []byte",
		Doc:        "returns subslice of s with leading/trailing whitespace removed; preserves nilness",
		Arity:      1,
		ReturnKind: RetBytes,
	})
	register(StdSummary{
		PkgPath:    "bytes",
		FuncName:   "HasPrefix",
		Signature:  "func HasPrefix(s, prefix []byte) bool",
		Doc:        "total predicate reporting whether s begins with prefix",
		Arity:      2,
		ReturnKind: RetBool,
	})
	register(StdSummary{
		PkgPath:    "bytes",
		FuncName:   "HasSuffix",
		Signature:  "func HasSuffix(s, suffix []byte) bool",
		Doc:        "total predicate reporting whether s ends with suffix",
		Arity:      2,
		ReturnKind: RetBool,
	})
	register(StdSummary{
		PkgPath:    "bytes",
		FuncName:   "Clone",
		Signature:  "func Clone(b []byte) []byte",
		Doc:        "returns fresh copy of b; returns nil iff b == nil",
		Arity:      1,
		ReturnKind: RetBytes,
		NullTransfer: func(args ...domain.Nullability) domain.Nullability {
			if len(args) > 0 {
				return args[0]
			}
			return domain.NullMaybe
		},
	})

	// --- slices ---
	register(StdSummary{
		PkgPath:    "slices",
		FuncName:   "Clone",
		Signature:  "func Clone[S ~[]E, E any](s S) S",
		Doc:        "returns shallow copy of s; preserves nilness and length",
		Arity:      1,
		ReturnKind: RetSlice,
		NullTransfer: func(args ...domain.Nullability) domain.Nullability {
			if len(args) > 0 {
				return args[0]
			}
			return domain.NullMaybe
		},
	})
	register(StdSummary{
		PkgPath:    "slices",
		FuncName:   "Clip",
		Signature:  "func Clip[S ~[]E, E any](s S) S",
		Doc:        "removes unused capacity (cap(res) == len(res) == len(s)); preserves nilness",
		Arity:      1,
		ReturnKind: RetSlice,
		NullTransfer: func(args ...domain.Nullability) domain.Nullability {
			if len(args) > 0 {
				return args[0]
			}
			return domain.NullMaybe
		},
	})
	register(StdSummary{
		PkgPath:    "slices",
		FuncName:   "Compact",
		Signature:  "func Compact[S ~[]E, E comparable](s S) S",
		Doc:        "replaces consecutive equal runs with single copy; len(res) <= len(s); preserves nilness",
		Arity:      1,
		ReturnKind: RetSlice,
		NullTransfer: func(args ...domain.Nullability) domain.Nullability {
			if len(args) > 0 {
				return args[0]
			}
			return domain.NullMaybe
		},
	})
	register(StdSummary{
		PkgPath:    "slices",
		FuncName:   "Contains",
		Signature:  "func Contains[S ~[]E, E comparable](s S, v E) bool",
		Doc:        "total predicate reporting whether v is present in s",
		Arity:      2,
		ReturnKind: RetBool,
	})
	register(StdSummary{
		PkgPath:        "slices",
		FuncName:       "Index",
		Signature:      "func Index[S ~[]E, E comparable](s S, v E) int",
		Doc:            "returns index >= 0 of first occurrence of v in s, or -1 if absent",
		Arity:          2,
		ReturnKind:     RetInt,
		ReturnIntRange: intRangePtr(-1, math.MaxInt64),
	})

	// --- strconv ---
	register(StdSummary{
		PkgPath:        "strconv",
		FuncName:       "Atoi",
		Signature:      "func Atoi(s string) (int, error)",
		Doc:            "parses base-10 integer; returns (0, non-nil err) on invalid syntax or overflow",
		Arity:          1,
		ReturnKind:     RetInt,
		ReturnIntRange: intRangePtr(math.MinInt64, math.MaxInt64),
	})
	register(StdSummary{
		PkgPath:      "strconv",
		FuncName:     "ParseFloat",
		Signature:    "func ParseFloat(s string, bitSize int) (float64, error)",
		Doc:          "parses floating-point string; note: \"NaN\" and \"Inf\" succeed with nil error!",
		Arity:        2,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
	})
	register(StdSummary{
		PkgPath:        "strconv",
		FuncName:       "ParseInt",
		Signature:      "func ParseInt(s string, base int, bitSize int) (int64, error)",
		Doc:            "parses signed integer in given base and bitSize; returns non-nil err on range/syntax failure",
		Arity:          3,
		ReturnKind:     RetInt,
		ReturnIntRange: intRangePtr(math.MinInt64, math.MaxInt64),
	})
	register(StdSummary{
		PkgPath:    "strconv",
		FuncName:   "Itoa",
		Signature:  "func Itoa(i int) string",
		Doc:        "formats base-10 integer to non-empty ASCII string; total, never panics",
		Arity:      1,
		ReturnKind: RetString,
	})

	// --- path/filepath ---
	register(StdSummary{
		PkgPath:    "path/filepath",
		FuncName:   "Clean",
		Signature:  "func Clean(path string) string",
		Doc:        "returns shortest lexically equivalent path; non-empty (returns \".\" for empty input)",
		Arity:      1,
		ReturnKind: RetString,
	})
	register(StdSummary{
		PkgPath:    "path/filepath",
		FuncName:   "Base",
		Signature:  "func Base(path string) string",
		Doc:        "returns last element of path; returns \".\" if path is empty",
		Arity:      1,
		ReturnKind: RetString,
	})
	register(StdSummary{
		PkgPath:    "path/filepath",
		FuncName:   "Dir",
		Signature:  "func Dir(path string) string",
		Doc:        "returns all but the last element of path, cleaned",
		Arity:      1,
		ReturnKind: RetString,
	})
	register(StdSummary{
		PkgPath:    "path/filepath",
		FuncName:   "IsLocal",
		Signature:  "func IsLocal(path string) bool",
		Doc:        "reports whether path stays within its base directory without traversal (anti-path-traversal guard)",
		Arity:      1,
		ReturnKind: RetBool,
	})
	register(StdSummary{
		PkgPath:    "path/filepath",
		FuncName:   "Rel",
		Signature:  "func Rel(basepath, targpath string) (string, error)",
		Doc:        "returns relative path from basepath to targpath, or error if incomparable",
		Arity:      2,
		ReturnKind: RetString,
	})
	register(StdSummary{
		PkgPath:    "path/filepath",
		FuncName:   "Join",
		Signature:  "func Join(elem ...string) string",
		Doc:        "joins path elements and cleans the result; note: does not prevent .. traversal unless checked with IsLocal",
		Arity:      -1,
		ReturnKind: RetString,
	})

	// --- errors ---
	register(StdSummary{
		PkgPath:      "errors",
		FuncName:     "New",
		Signature:    "func New(text string) error",
		Doc:          "always returns a fresh non-nil error value",
		Arity:        1,
		ReturnKind:   RetError,
		ReturnNonNil: true,
	})
	register(StdSummary{
		PkgPath:    "errors",
		FuncName:   "Is",
		Signature:  "func Is(err, target error) bool",
		Doc:        "reports whether any error in err's tree matches target",
		Arity:      2,
		ReturnKind: RetBool,
	})

	// --- fmt ---
	register(StdSummary{
		PkgPath:      "fmt",
		FuncName:     "Errorf",
		Signature:    "func Errorf(format string, a ...any) error",
		Doc:          "always returns a non-nil formatted error value",
		Arity:        -1,
		ReturnKind:   RetError,
		ReturnNonNil: true,
	})
	register(StdSummary{
		PkgPath:    "fmt",
		FuncName:   "Sprintf",
		Signature:  "func Sprintf(format string, a ...any) string",
		Doc:        "formats according to format specifier and returns resulting string",
		Arity:      -1,
		ReturnKind: RetString,
	})

	// --- io ---
	register(StdSummary{
		PkgPath:      "io",
		FuncName:     "LimitReader",
		Signature:    "func LimitReader(r io.Reader, n int64) io.Reader",
		Doc:          "always returns a non-nil *io.LimitedReader bounded to at most n bytes",
		Arity:        2,
		ReturnKind:   RetReader,
		ReturnNonNil: true,
	})
	register(StdSummary{
		PkgPath:      "io",
		FuncName:     "NopCloser",
		Signature:    "func NopCloser(r io.Reader) io.ReadCloser",
		Doc:          "always returns a non-nil io.ReadCloser wrapping r",
		Arity:        1,
		ReturnKind:   RetReader,
		ReturnNonNil: true,
	})

	// --- crypto/subtle ---
	register(StdSummary{
		PkgPath:        "crypto/subtle",
		FuncName:       "ConstantTimeCompare",
		Signature:      "func ConstantTimeCompare(x, y []byte) int",
		Doc:            "returns 1 if x and y have equal contents, 0 otherwise; constant-time on equal lengths",
		Arity:          2,
		ReturnKind:     RetInt,
		ReturnNonNeg:   true,
		ReturnIntRange: intRangePtr(0, 1),
	})
	register(StdSummary{
		PkgPath:        "crypto/subtle",
		FuncName:       "ConstantTimeByteEq",
		Signature:      "func ConstantTimeByteEq(x, y uint8) int",
		Doc:            "returns 1 if x == y, 0 otherwise; constant-time",
		Arity:          2,
		ReturnKind:     RetInt,
		ReturnNonNeg:   true,
		ReturnIntRange: intRangePtr(0, 1),
	})
	register(StdSummary{
		PkgPath:        "crypto/subtle",
		FuncName:       "ConstantTimeEq",
		Signature:      "func ConstantTimeEq(x, y int32) int",
		Doc:            "returns 1 if x == y, 0 otherwise; constant-time",
		Arity:          2,
		ReturnKind:     RetInt,
		ReturnNonNeg:   true,
		ReturnIntRange: intRangePtr(0, 1),
	})
}
