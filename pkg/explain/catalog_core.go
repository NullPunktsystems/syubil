package explain

func init() {
	registerCoreCatalog()
}

func registerCoreCatalog() {
	register(RuleDoc{
		ID:              "SYUBIL001",
		Title:           "Division or Modulo by Zero",
		Category:        "math",
		DefaultSeverity: "error",
		CWE:             "CWE-369",
		Summary:         "Divisor expression may evaluate to 0 at runtime, causing an integer panic or IEEE-754 +/-Inf/NaN.",
		RootCause:       "Integer division or modulo by 0 panics immediately in Go. Floating-point division by 0 produces +/-Inf or NaN (0/0), silently poisoning downstream calculations.",
		ProofTrace:      "Abstract interval analysis (IntInterval / FloatInterval) plus RelGraph ordering failed to prove ExcludesZero() on the divisor along at least one reachable CFG path.",
		BadExample: `//syubil:no_div_zero
func Ratio(a, b float64) float64 {
	return a / b
}`,
		GoodExample: `//syubil:requires b != 0
//syubil:no_div_zero
func Ratio(a, b float64) float64 {
	if b == 0 {
		return 0
	}
	return a / b
}`,
		MinimalFix:   "Guard the divisor against 0 (and NaN for floats) before dividing, or add a //syubil:requires precondition enforced at callers.",
		ContractHint: "//syubil:no_div_zero or //syubil:requires b != 0",
	})

	register(RuleDoc{
		ID:              "SYUBIL002",
		Title:           "Math Function Domain Violation",
		Category:        "math",
		DefaultSeverity: "error",
		CWE:             "CWE-682",
		Summary:         "Standard library math call receives an argument outside its real-valued domain (e.g. Sqrt(x<0), Acos(|x|>1), Log(x<=0)).",
		RootCause:       "Go math functions return NaN or -Inf instead of errors when given out-of-domain inputs, causing silent numerical corruption in physics, ML, and geometry pipelines.",
		ProofTrace:      "FloatInterval and stdcontracts.CheckFloatArgs evaluated the argument interval at the call site and found values violating the function's required domain (e.g. [0, +Inf) for Sqrt, [-1, 1] for Asin/Acos, (0, +Inf) for Log).",
		BadExample: `//syubil:no_nan
func Angle(dot float64) float64 {
	return math.Acos(dot)
}`,
		GoodExample: `//syubil:no_nan
func Angle(dot float64) float64 {
	if math.IsNaN(dot) || dot < -1 {
		dot = -1
	} else if dot > 1 {
		dot = 1
	}
	return math.Acos(dot)
}`,
		MinimalFix:   "Clamp the argument into the valid mathematical domain with an explicit math.IsNaN check before calling the math function.",
		ContractHint: "//syubil:no_nan",
	})

	register(RuleDoc{
		ID:              "SYUBIL003",
		Title:           "IEEE-754 NaN-Bypass Clamp",
		Category:        "math",
		DefaultSeverity: "error",
		CWE:             "CWE-682",
		Summary:         "Numeric clamp using `<` or `>` fails to filter NaN because all ordered IEEE-754 comparisons with NaN evaluate to false.",
		RootCause:       "In IEEE-754, `NaN < lo` and `NaN > hi` are both false. A naive clamp `if x < lo { x = lo }; if x > hi { x = hi }` lets NaN pass through untouched.",
		ProofTrace:      "RefineFloatLT / RefineFloatLE preserves MayNaN=true on the false branch of `x < lo` and `x > hi`. The joined post-clamp interval therefore retains MayNaN=true and produces a concrete NaN witness.",
		BadExample: `//syubil:no_nan
func Clamp01(x float64) float64 {
	if x < 0 {
		return 0
	}
	if x > 1 {
		return 1
	}
	return x
}`,
		GoodExample: `//syubil:no_nan
func Clamp01(x float64) float64 {
	if math.IsNaN(x) || x < 0 {
		return 0
	}
	if x > 1 {
		return 1
	}
	return x
}`,
		MinimalFix:   "Add an explicit `if math.IsNaN(x)` guard (or invert the check as `if !(x >= lo)`) before or inside the clamp.",
		ContractHint: "//syubil:no_nan",
	})

	register(RuleDoc{
		ID:              "SYUBIL004",
		Title:           "Slice or Array Out-of-Bounds Access",
		Category:        "safety",
		DefaultSeverity: "error",
		CWE:             "CWE-125",
		Summary:         "Index or slice expression cannot be proved within `0 <= idx < len(s)`, risking a runtime bounds panic.",
		RootCause:       "Indexing a slice with a negative index or an index >= len(s) panics at runtime.",
		ProofTrace:      "IntInterval and RelGraph symbolic ordering could not establish `0 <= idx` and `idx < len(s)` on all paths reaching the index expression.",
		BadExample: `//syubil:no_oob
func First(xs []int) int {
	return xs[0]
}`,
		GoodExample: `//syubil:requires len(xs) > 0
//syubil:no_oob
func First(xs []int) int {
	if len(xs) == 0 {
		return 0
	}
	return xs[0]
}`,
		MinimalFix:   "Check `idx >= 0 && idx < len(s)` (or `len(s) > 0`) prior to indexing, or specify a //syubil:requires length contract.",
		ContractHint: "//syubil:no_oob or //syubil:requires len(xs) > 0",
	})

	register(RuleDoc{
		ID:              "SYUBIL005",
		Title:           "Nil Pointer or Interface Dereference",
		Category:        "safety",
		DefaultSeverity: "error",
		CWE:             "CWE-476",
		Summary:         "Pointer, interface, or function value may be nil at dereference or method call site.",
		RootCause:       "Dereferencing a nil pointer or invoking a method on a nil interface causes an unrecoverable runtime panic.",
		ProofTrace:      "Nullability lattice analysis tracked the value as NullMaybe or NullNil along a reachable CFG path to the dereference.",
		BadExample: `//syubil:no_nil
func ReadID(cfg *Config) int {
	return cfg.ID
}`,
		GoodExample: `//syubil:no_nil
func ReadID(cfg *Config) int {
	if cfg == nil {
		return 0
	}
	return cfg.ID
}`,
		MinimalFix:   "Add an explicit `if ptr == nil` guard before dereferencing, or enforce non-nil callers with //syubil:requires ptr != nil.",
		ContractHint: "//syubil:no_nil or //syubil:requires cfg != nil",
	})

	register(RuleDoc{
		ID:              "SYUBIL006",
		Title:           "Resource or Goroutine Leak",
		Category:        "safety",
		DefaultSeverity: "warning",
		CWE:             "CWE-404",
		Summary:         "Opened resource (HTTP response body, file, SQL rows, cancel func) or spawned goroutine lacks cleanup or exit path.",
		RootCause:       "Unclosed response bodies pin TCP connections and leak file descriptors; uncalled context.CancelFunc leaks timer/parent links; goroutines blocked on unbuffered channels live forever.",
		ProofTrace:      "AST dataflow tracked resource acquisition (`http.Get`, `os.Open`, `context.WithCancel`, `go func`) and proved no matching `Close()`/`cancel()` or termination path exists on all exits.",
		BadExample: `func Fetch(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	_, err = io.ReadAll(resp.Body)
	return err
}`,
		GoodExample: `func Fetch(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = io.ReadAll(resp.Body)
	return err
}`,
		MinimalFix: "Add `defer res.Close()` or `defer cancel()` immediately after checking the acquisition error.",
	})

	register(RuleDoc{
		ID:              "SYUBIL007",
		Title:           "Unsafe Slice or Backing-Array Aliasing",
		Category:        "safety",
		DefaultSeverity: "error",
		CWE:             "CWE-787",
		Summary:         "Subslice `append` or returned subslice silently mutates a caller's or sibling slice's shared backing array.",
		RootCause:       "In Go, `s[:k]` preserves spare capacity (`cap(s) > k`). Appending to `s[:k]` overwrites `s[k]` in place without allocating.",
		ProofTrace:      "Alias prover detected `append(sub, ...)` on a subslice without a 3-index capacity cap (`s[:k:k]`) or `slices.Clone` copy.",
		BadExample: `func WithExtra(base []int, k, v int) []int {
	prefix := base[:k]
	return append(prefix, v) // overwrites base[k]!
}`,
		GoodExample: `func WithExtra(base []int, k, v int) []int {
	prefix := base[:k:k]
	return append(prefix, v)
}`,
		MinimalFix: "Use a full 3-index slice expression `s[:k:k]` (or `slices.Clip` / `slices.Clone`) before appending.",
	})

	register(RuleDoc{
		ID:              "SYUBIL008",
		Title:           "Flaky Wall-Clock Test Assertion or Sleep",
		Category:        "hygiene",
		DefaultSeverity: "warning",
		CWE:             "CWE-362",
		Summary:         "Unit test uses `time.Sleep` or absolute wall-clock latency assertions (`elapsed < 20ms`), causing CI flakiness.",
		RootCause:       "Under `-race`, heavy CPU load, or shared CI runners, wall-clock sleeps and latency thresholds fail nondeterministically.",
		ProofTrace:      "AST inspection of `*_test.go` detected `time.Sleep` or `time.Since(...)` compared against a fixed duration inside a `Test*` function.",
		BadExample: `func TestFast(t *testing.T) {
	start := time.Now()
	doWork()
	if time.Since(start) > 10*time.Millisecond {
		t.Fatal("too slow")
	}
}`,
		GoodExample: `func BenchmarkFast(b *testing.B) {
	for i := 0; i < b.N; i++ {
		doWork()
	}
}`,
		MinimalFix: "Move timing checks to `Benchmark*` functions (gated by `syubil bench`) and use channels/sync primitives instead of `time.Sleep`.",
	})

	register(RuleDoc{
		ID:              "SYUBIL009",
		Title:           "Integer Overflow or Unbounded Allocation",
		Category:        "security",
		DefaultSeverity: "error",
		CWE:             "CWE-190",
		Summary:         "Arithmetic multiplication/addition or untrusted size passed to `make` / `io.ReadAll` can overflow or trigger OOM/zip-bomb.",
		RootCause:       "Signed integer overflow silently wraps in Go; multiplying dimensions `w * h` or reading unbounded streams can allocate gigabytes or wrap negative and panic.",
		ProofTrace:      "Overflow domain (`pkg/domain/overflow.go`) proved the arithmetic or allocation length is not bounded by a safe constant cap.",
		BadExample: `func AllocGrid(w, h int) []byte {
	return make([]byte, w*h)
}`,
		GoodExample: `func AllocGrid(w, h int) ([]byte, error) {
	if w <= 0 || h <= 0 || w > maxDim || h > maxDim {
		return nil, errors.New("dimensions out of range")
	}
	return make([]byte, w*h), nil
}`,
		MinimalFix:   "Validate bounds against explicit constants before multiplying or allocating, and wrap untrusted readers with `io.LimitReader`.",
		ContractHint: "//syubil:no_overflow",
	})

	register(RuleDoc{
		ID:              "SYUBIL010",
		Title:           "Panic-Prone Assertion, Nil-Map Write, or Unchecked Writable Close",
		Category:        "safety",
		DefaultSeverity: "warning",
		CWE:             "CWE-755",
		Summary:         "Unchecked single-value type assertion `v.(T)`, write to a potentially nil map, or ignored `Close()` error on a writable file.",
		RootCause:       "Single-value type assertions panic on mismatch; writing to a nil map panics; ignoring `f.Close()` on a writable file silently loses buffered write/flush errors.",
		ProofTrace:      "AST + type prover found single-result `TypeAssertExpr`, map index assignment without prior `make`, or `defer f.Close()` on a file opened for writing without error capture.",
		BadExample: `func Handle(v any) string {
	return v.(string)
}`,
		GoodExample: `func Handle(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}`,
		MinimalFix: "Use the two-value comma-ok form `s, ok := v.(T)`, initialize maps with `make`, and capture writable `Close()` errors.",
	})

	register(RuleDoc{
		ID:              "SYUBIL011",
		Title:           "Static Zero-Allocation Contract Violation",
		Category:        "performance",
		DefaultSeverity: "error",
		CWE:             "CWE-400",
		Summary:         "Function annotated with `//syubil:no_alloc` performs an operation that allocates on the heap.",
		RootCause:       "Operations such as `make`, `new`, `append` beyond capacity, `fmt.Sprintf`, `string([]byte)`, or escaping closures violate zero-allocation hot-path guarantees.",
		ProofTrace:      "Static allocation prover scanned the function body marked `//syubil:no_alloc` and located an allocating expression or call.",
		BadExample: `//syubil:no_alloc
func Tag(id int) string {
	return fmt.Sprintf("id=%d", id)
}`,
		GoodExample: `//syubil:no_alloc
func AppendTag(dst []byte, id int64) []byte {
	dst = append(dst, "id="...)
	return strconv.AppendInt(dst, id, 10)
}`,
		MinimalFix:   "Write into a caller-provided scratch buffer using `strconv.Append*` or pre-allocated slices.",
		ContractHint: "//syubil:no_alloc",
	})

	register(RuleDoc{
		ID:              "SYUBIL012",
		Title:           "Path Traversal or Lstat-to-Open TOCTOU Race",
		Category:        "security",
		DefaultSeverity: "error",
		CWE:             "CWE-367",
		Summary:         "Untrusted path joined without `filepath.IsLocal` / containment check, or `os.Lstat` followed by `os.Open` creating a symlink TOCTOU window.",
		RootCause:       "`filepath.Join(base, userPath)` does not prevent `../` escapes, and checking `os.Lstat` before `os.Open` allows an attacker to swap a symlink between check and open.",
		ProofTrace:      "Taint and control-flow security prover traced user path input to filesystem calls without `filepath.IsLocal`, or paired `os.Lstat` with a subsequent path-based `os.Open`.",
		BadExample: `func ReadUserFile(root, name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(root, name))
}`,
		GoodExample: `func ReadUserFile(root, name string) ([]byte, error) {
	if !filepath.IsLocal(name) {
		return nil, errors.New("invalid relative path")
	}
	return os.ReadFile(filepath.Join(root, name))
}`,
		MinimalFix: "Validate relative paths with `filepath.IsLocal` (or `os.Root` in Go 1.24+) and open with `O_NOFOLLOW` + `f.Stat()` instead of `Lstat`+`Open`.",
	})

	register(RuleDoc{
		ID:              "SYUBIL013",
		Title:           "Command, SQL, or HTML Injection",
		Category:        "security",
		DefaultSeverity: "error",
		CWE:             "CWE-78",
		Summary:         "Untrusted or formatted string flows into `exec.Command(\"sh\", \"-c\", ...)`, SQL query concatenation, or `template.HTML`.",
		RootCause:       "Interpolating user-controlled data into shell strings, SQL statements, or unescaped HTML allows arbitrary command execution, data exfiltration, or XSS.",
		ProofTrace:      "Intraprocedural taint tracker (`pkg/taint`) traced tainted inputs or `fmt.Sprintf`/`+` concatenation directly into a sensitive sink without parameterization.",
		BadExample: `func FindUser(db *sql.DB, name string) (*sql.Rows, error) {
	return db.Query("SELECT * FROM users WHERE name = '" + name + "'")
}`,
		GoodExample: `func FindUser(db *sql.DB, name string) (*sql.Rows, error) {
	return db.Query("SELECT * FROM users WHERE name = $1", name)
}`,
		MinimalFix: "Use parameterized SQL placeholders (`$1`/`?`), pass argv directly to `exec.Command` without a shell, and use `html/template` auto-escaping.",
	})
}
