package explain

func init() {
	registerExtCatalog()
}

func registerExtCatalog() {
	register(RuleDoc{
		ID:              "SYUBIL014",
		Title:           "Weak Cryptography, Timing Leak, TLS, or Constant Nonce",
		Category:        "security",
		DefaultSeverity: "error",
		CWE:             "CWE-327",
		Summary:         "Detects weak algorithms (MD5/SHA-1/RC4/DES), math/rand for secrets, non-constant-time secret comparisons, insecure TLS (<1.2 or InsecureSkipVerify), and constant/zero GCM nonces.",
		RootCause:       "MD5/SHA-1 are collision-broken, math/rand is predictable, reusing a GCM nonce breaks AEAD confidentiality/authenticity, and == / bytes.Equal on secrets leaks timing side-channels.",
		ProofTrace:      "Crypto hygiene prover (`pkg/cryptocheck`) scanned imports, AEAD Seal nonce expressions, TLS config literals, math/rand usage, and secret-named equality comparisons.",
		BadExample: `func VerifyToken(got, want []byte) bool {
	return bytes.Equal(got, want)
}`,
		GoodExample: `func VerifyToken(got, want []byte) bool {
	return subtle.ConstantTimeCompare(got, want) == 1
}`,
		MinimalFix: "Use SHA-256+, crypto/rand for tokens and nonces, MinVersion: tls.VersionTLS12, and subtle.ConstantTimeCompare(a, b) == 1.",
	})

	register(RuleDoc{
		ID:              "SYUBIL015",
		Title:           "HTTP or Network Hardening Violation",
		Category:        "security",
		DefaultSeverity: "warning",
		CWE:             "CWE-400",
		Summary:         "Flags timeout-less `http.Get`/`http.Post`/`http.DefaultClient`, `&http.Server{}` without `ReadHeaderTimeout`/`ReadTimeout`, unbounded `io.ReadAll(req.Body)`/`resp.Body`, and missing `resp.Body.Close()`.",
		RootCause:       "Default HTTP calls can hang forever, unbounded body reads enable OOM DoS attacks, and unclosed response bodies leak keep-alive sockets.",
		ProofTrace:      "Network prover (`pkg/netcheck`) detected default HTTP client calls, server literals missing timeout fields, unbounded `io.ReadAll` on HTTP bodies, and unclosed `resp.Body`.",
		BadExample: `resp, err := http.Get(url)
if err != nil {
	return nil, err
}
return io.ReadAll(resp.Body)`,
		GoodExample: `client := &http.Client{Timeout: 10 * time.Second}
resp, err := client.Get(url)
if err != nil {
	return nil, err
}
defer resp.Body.Close()
return io.ReadAll(io.LimitReader(resp.Body, 4<<20))`,
		MinimalFix: "Configure `&http.Client{Timeout: ...}` and `&http.Server{ReadHeaderTimeout: ...}`, bound body reads with `io.LimitReader`/`http.MaxBytesReader`, and `defer resp.Body.Close()`.",
	})

	register(RuleDoc{
		ID:              "SYUBIL016",
		Title:           "Polyglot Secret or Credential Leak",
		Category:        "security",
		DefaultSeverity: "error",
		CWE:             "CWE-798",
		Summary:         "Flags committed credentials and secrets across Go source, config, JSON, YAML, TOML, and shell files (PEM private keys, AWS keys, GitHub tokens, Bearer/JWT tokens, 64B hex keys, and custom `[[secrets.rule]]` regexes).",
		RootCause:       "Credentials committed to source control persist in git history and grant unauthorized access to infrastructure, APIs, or signing keys.",
		ProofTrace:      "Polyglot secret scanner (`pkg/secretscan`) scanned non-binary repository files up to `max_file_size_bytes` against high-confidence secret patterns and configured custom regexes while honoring `allowlist_paths`.",
		BadExample: `const apiKey = "ghp_exampleTokenValueCommittedInRepo"`,
		GoodExample: `func loadAPIKey() (string, error) {
	k := os.Getenv("SERVICE_API_KEY")
	if k == "" {
		return "", errors.New("missing SERVICE_API_KEY")
	}
	return k, nil
}`,
		MinimalFix: "Revoke and rotate the exposed credential immediately, remove it from tracked files, and load secrets from environment variables or a secret manager.",
	})

	register(RuleDoc{
		ID:              "SYUBIL017",
		Title:           "Unsynchronized Shared-State Data Race",
		Category:        "concurrency",
		DefaultSeverity: "warning",
		CWE:             "CWE-362",
		Summary:         "Struct field or closure-captured variable is accessed concurrently across goroutines without consistent mutex or atomic protection.",
		RootCause:       "Concurrent unsynchronized read+write or write+write in Go is undefined behavior, corrupting memory, crashing maps, and producing non-deterministic bugs.",
		ProofTrace:      "Concurrency prover (`pkg/concurrency`) compared lock-sets across struct methods and goroutine closures and found conflicting read/write accesses with disjoint lock sets.",
		BadExample: `func Run(n int) int {
	total := 0
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(v int) {
			defer wg.Done()
			total += v // data race!
		}(i)
	}
	wg.Wait()
	return total
}`,
		GoodExample: `func Run(n int) int64 {
	var total atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(v int64) {
			defer wg.Done()
			total.Add(v)
		}(int64(i))
	}
	wg.Wait()
	return total.Load()
}`,
		MinimalFix: "Guard shared mutations with a `sync.Mutex`/`sync.RWMutex`, use `sync/atomic`, or pass ownership over a channel.",
	})

	register(RuleDoc{
		ID:              "SYUBIL018",
		Title:           "WaitGroup or Channel Misuse",
		Category:        "concurrency",
		DefaultSeverity: "error",
		CWE:             "CWE-362",
		Summary:         "`wg.Add(1)` called inside a spawned goroutine, mismatched `Add`/`Done`, double channel close, or unbuffered self-deadlock.",
		RootCause:       "Calling `wg.Add(1)` inside the goroutine races with `wg.Wait()` returning early before the goroutine even starts; double-closing a channel panics.",
		ProofTrace:      "AST concurrency prover detected `wg.Add` inside a `go` statement body or multiple unconditional `close(ch)` paths on the same channel.",
		BadExample: `var wg sync.WaitGroup
go func() {
	wg.Add(1)
	defer wg.Done()
	work()
}()
wg.Wait()`,
		GoodExample: `var wg sync.WaitGroup
wg.Add(1)
go func() {
	defer wg.Done()
	work()
}()
wg.Wait()`,
		MinimalFix: "Call `wg.Add(1)` in the spawning goroutine before `go func()`, and ensure only the single sender closes a channel once.",
	})

	register(RuleDoc{
		ID:              "SYUBIL019",
		Title:           "Copy of Lock by Value or Defer Unlock in Loop",
		Category:        "concurrency",
		DefaultSeverity: "error",
		CWE:             "CWE-833",
		Summary:         "Copying a `sync.Mutex`/`sync.RWMutex`/`sync.WaitGroup` by value or calling `defer mu.Unlock()` inside a loop.",
		RootCause:       "Copying a lock copies its internal state without sharing synchronization; `defer mu.Unlock()` inside a loop holds the lock across iterations and deadlocks on the next `mu.Lock()`.",
		ProofTrace:      "Concurrency prover detected value-receiver/value-parameter lock copies or a `defer *.Unlock()` nested inside a `for`/`range` statement.",
		BadExample: `for _, item := range items {
	mu.Lock()
	defer mu.Unlock() // deadlocks on iteration 2!
	process(item)
}`,
		GoodExample: `for _, item := range items {
	mu.Lock()
	process(item)
	mu.Unlock()
}`,
		MinimalFix: "Pass locks by pointer (`*sync.Mutex`) and unlock explicitly at the end of each loop iteration (or extract a helper function).",
	})

	register(RuleDoc{
		ID:              "SYUBIL020",
		Title:           "Timer or Ticker Leak in Loop",
		Category:        "concurrency",
		DefaultSeverity: "warning",
		CWE:             "CWE-404",
		Summary:         "`time.After` called inside a `for`/`select` loop or `time.NewTicker` created without `defer ticker.Stop()`.",
		RootCause:       "Each `time.After(d)` allocates a timer retained by the runtime until expiry, leaking memory in high-frequency `select` loops; unstopped tickers leak indefinitely.",
		ProofTrace:      "Concurrency prover detected `time.After(...)` inside a loop body or `time.NewTicker` without a matching `.Stop()` call.",
		BadExample: `for {
	select {
	case msg := <-ch:
		handle(msg)
	case <-time.After(time.Minute):
		return
	}
}`,
		GoodExample: `timer := time.NewTimer(time.Minute)
defer timer.Stop()
for {
	select {
	case msg := <-ch:
		handle(msg)
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(time.Minute)
	case <-timer.C:
		return
	}
}`,
		MinimalFix: "Create a single `time.NewTimer` outside the loop, `defer timer.Stop()`, and `Reset` it per iteration.",
	})

	register(RuleDoc{
		ID:              "SYUBIL021",
		Title:           "Accidental O(N^2) or Hot-Loop Performance Trap",
		Category:        "performance",
		DefaultSeverity: "warning",
		CWE:             "CWE-407",
		Summary:         "Loop contains quadratic string concatenation (`s += ...`), repeated `regexp.Compile`, `fmt.Sprintf`/`json.Marshal` formatting, or nested linear slice scan.",
		RootCause:       "Go strings are immutable so `s += chunk` copies O(N) bytes per iteration (O(N^2) total); compiling regexes or linearly scanning slices inside loops scales quadratically.",
		ProofTrace:      "Complexity prover (`pkg/complexity`) identified loop-carried string growth, loop-invariant `regexp.*Compile` calls, or nested `slices.Contains` / linear scans over sibling slices.",
		BadExample: `func JoinLines(lines []string) string {
	out := ""
	for _, l := range lines {
		out += l + "\n"
	}
	return out
}`,
		GoodExample: `func JoinLines(lines []string) string {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String()
}`,
		MinimalFix: "Use `strings.Builder`, hoist `regexp.MustCompile` to package scope, replace nested scans with a `map` set, and use `strconv.Append*` in tight loops.",
	})

	register(RuleDoc{
		ID:              "SYUBIL022",
		Title:           "Production Go Hygiene Violation",
		Category:        "hygiene",
		DefaultSeverity: "warning",
		CWE:             "CWE-755",
		Summary:         "Broken error wrapping (`fmt.Errorf(\"... %v\", err)` instead of `%w`), dropped `context.Context`, or `defer` inside a loop.",
		RootCause:       "Using `%v` strips the error chain so `errors.Is`/`errors.As` silently fail; calling `context.Background()` when `ctx` is in scope breaks cancellation/deadlines; `defer` in loops delays cleanup until function return.",
		ProofTrace:      "Hygiene prover (`pkg/hygiene`) parsed `fmt.Errorf` verbs against error-typed arguments, checked function `context.Context` params against `Background`/`TODO` calls, and flagged loop-scoped `defer`.",
		BadExample: `func Load(ctx context.Context, path string) error {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
	if err != nil {
		return fmt.Errorf("build request: %v", err)
	}
	_ = req
	return nil
}`,
		GoodExample: `func Load(ctx context.Context, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	_ = req
	return nil
}`,
		MinimalFix: "Use `%w` when wrapping errors, propagate the caller's `ctx`, and close loop resources explicitly or in a per-iteration helper.",
	})

	register(RuleDoc{
		ID:              "SYUBIL023",
		Title:           "SMT-Proved Unreachable Branch, Dead Store, or Tautological Guard",
		Category:        "hygiene",
		DefaultSeverity: "warning",
		CWE:             "CWE-561",
		Summary:         "Branch condition is mathematically always true or always false, or an assignment is overwritten before any read.",
		RootCause:       "Contradictory bounds (`x > 10 && x < 5`), unsigned `u >= 0` checks, or overwritten stores indicate logic bugs or dead defensive code.",
		ProofTrace:      "SMT feasibility solver (`pkg/smt`) and dataflow analysis (`pkg/deadcode`) proved UNSAT on one branch of the condition or proved no live read reaches the store.",
		BadExample: `func Classify(x int) string {
	if x > 10 && x < 5 {
		return "impossible"
	}
	return "ok"
}`,
		GoodExample: `func Classify(x int) string {
	if x > 10 || x < 5 {
		return "out-of-band"
	}
	return "ok"
}`,
		MinimalFix: "Fix the contradictory boolean/range condition or delete the provably unreachable branch or dead store.",
	})

	register(RuleDoc{
		ID:              "SYUBIL024",
		Title:           "Architecture DAG or Layer-Boundary Violation",
		Category:        "architecture",
		DefaultSeverity: "error",
		CWE:             "CWE-1047",
		Summary:         "Package imports a forbidden dependency, violates headless/GUI isolation, creates a layer inversion, or introduces a local `replace` directive.",
		RootCause:       "Layer inversions couple pure compute kernels to GUI/CGO dependencies, breaking headless builds and clean modular boundaries.",
		ProofTrace:      "Import-graph DAG verifier (`pkg/archcheck`) checked package imports and `go.mod` against declarative `ArchRules` in `syubil.toml`.",
		BadExample: `// In pkg/physics/lift.go (headless layer)
import "gioui.org/layout" // forbidden GUI import!`,
		GoodExample: `// In pkg/physics/lift.go (headless layer)
import "math" // pure domain computation only`,
		MinimalFix: "Move UI/framework code to the presentation layer and pass plain data structs across the layer boundary.",
	})

	register(RuleDoc{
		ID:              "SYUBIL025",
		Title:           "Static Shared-Memory Data Race or Goroutine-Capture Bug",
		Category:        "concurrency",
		DefaultSeverity: "error",
		CWE:             "CWE-362",
		Summary:         "Goroutine closure captures and mutates a shared variable, map, or slice without synchronization, or calls `wg.Add` inside the goroutine.",
		RootCause:       "Concurrent map writes crash the Go runtime fatally; unsynchronized closure captures corrupt shared state under parallel scheduling.",
		ProofTrace:      "Static race prover (`pkg/racecheck`) analyzed free variables captured by `go func()` literals and proved unsynchronized read/write conflicts across concurrent scopes.",
		BadExample: `results := map[int]int{}
for i := 0; i < 10; i++ {
	go func(k int) {
		results[k] = k * k // fatal concurrent map write!
	}(i)
}`,
		GoodExample: `results := make([]int, 10)
var wg sync.WaitGroup
for i := 0; i < 10; i++ {
	wg.Add(1)
	go func(k int) {
		defer wg.Done()
		results[k] = k * k // disjoint slice index
	}(i)
}
wg.Wait()`,
		MinimalFix: "Write to disjoint pre-allocated slice indices, protect shared maps/vars with a `sync.Mutex`, or send results over a channel.",
	})

	register(RuleDoc{
		ID:              "SYUBIL026",
		Title:           "Go Public API Breaking Change",
		Category:        "architecture",
		DefaultSeverity: "error",
		CWE:             "CWE-1059",
		Summary:         "Detects exported symbol removals, function/method signature changes, exported struct field removals, interface changes, or constant type changes between versions.",
		RootCause:       "Removing or altering exported Go APIs without a major version bump breaks downstream module builds and violates Go's module compatibility contract.",
		ProofTrace:      "Public API differ (`pkg/apiwatch`) extracted canonical exported AST symbol tables for old and new snapshots and flagged non-additive breaking deltas.",
		BadExample: `// Old v1.1: func Parse(src string) (*AST, error)
// New v1.2: func Parse(src []byte, strict bool) (*AST, error) // breaking!`,
		GoodExample: `// Keep v1.1 signature and add a new entrypoint:
func Parse(src string) (*AST, error) { return ParseBytes([]byte(src), false) }
func ParseBytes(src []byte, strict bool) (*AST, error) { ... }`,
		MinimalFix: "Preserve existing exported signatures and struct fields for minor/patch releases, or introduce additive functions/options.",
	})

	register(RuleDoc{
		ID:              "SYUBIL027",
		Title:           "SQL Injection or Database Resource Leak",
		Category:        "security",
		DefaultSeverity: "error",
		CWE:             "CWE-89",
		Summary:         "Flags dynamic string concatenation or `fmt.Sprintf` in `db.Query`/`Exec`/`QueryRow`, unclosed `*sql.Rows`, missing `rows.Err()` check, or un-rolled-back `*sql.Tx`.",
		RootCause:       "Building SQL strings with concatenation allows SQL injection; unclosed `sql.Rows` or uncommitted `sql.Tx` exhausts the database connection pool; omitting `rows.Err()` silently drops iteration errors.",
		ProofTrace:      "SQL prover (`pkg/sqlcheck`) traced non-constant query arguments into database/sql methods and verified `defer rows.Close()`, `rows.Err()`, and `defer tx.Rollback()` on all exit paths.",
		BadExample: `rows, err := db.Query(fmt.Sprintf("SELECT id FROM users WHERE email='%s'", email))
if err != nil {
	return err
}
for rows.Next() {
	// missing defer rows.Close() and rows.Err()!
}`,
		GoodExample: `rows, err := db.Query("SELECT id FROM users WHERE email=$1", email)
if err != nil {
	return err
}
defer rows.Close()
for rows.Next() {
	// scan row
}
return rows.Err()`,
		MinimalFix: "Use parameterized placeholders (`$1`/`?`), immediately `defer rows.Close()`, check `rows.Err()`, and `defer tx.Rollback()` after `db.Begin`.",
	})

	register(RuleDoc{
		ID:              "SYUBIL028",
		Title:           "Supply-Chain and Go Module Hygiene Violation",
		Category:        "security",
		DefaultSeverity: "error",
		CWE:             "CWE-1104",
		Summary:         "Flags local filesystem `replace` directives in `go.mod`, disallowed `import \"C\"`/`unsafe`/`//go:linkname`, deprecated `io/ioutil`/`math/rand.Seed`, `golang.org/x/exp` drift, or missing/malformed `go.sum` `h1:` hashes.",
		RootCause:       "Local `replace` paths break reproducible builds across machines; unchecked `unsafe`/`//go:linkname` bypasses Go memory safety; missing `go.sum` hashes weaken module supply-chain integrity.",
		ProofTrace:      "Dependency hygiene prover (`pkg/depcheck`) parsed `go.mod`, `go.sum`, and AST imports/directives against module supply-chain invariants.",
		BadExample: `// go.mod
replace github.com/acme/core => ../local-core`,
		GoodExample: `// go.mod: pin to an immutable version tag or commit SHA
require github.com/acme/core v1.4.2`,
		MinimalFix: "Remove local `replace` directives, pin dependencies to immutable versions/SHAs with verified `go.sum` `h1:` hashes, and replace deprecated stdlib imports.",
	})

	register(RuleDoc{
		ID:              "SYUBIL029",
		Title:           "File Line-Count Limit Exceeded",
		Category:        "hygiene",
		DefaultSeverity: "error",
		Summary:         "Flags source files that exceed the configured maximum line count (default 1000 lines), configurable per extension, excluded path, and per-file override.",
		RootCause:       "Oversized monolithic files degrade reviewability, obscure ownership boundaries, and accumulate tangled state and hidden coupling.",
		ProofTrace:      "Line-count guard (`pkg/lineguard`) walked configured repository files, skipped excluded paths and binary files, and counted newline-delimited lines against the configured `max_lines` threshold (or per-file override).",
		BadExample: `// huge_handler.go (1,420 lines)
// Combines HTTP routing, persistence, serialization, and background workers in one file.`,
		GoodExample: `// Split cohesive responsibilities into focused files under 1,000 lines:
// router.go, store.go, codec.go, worker.go`,
		MinimalFix: "Split the oversized file into cohesive, single-responsibility files below the configured `max_lines` limit, or add an explicit per-file override in `syubil.toml` if justified.",
	})

	register(RuleDoc{
		ID:              "SYUBIL030",
		Title:           "CGO / FFI Pointer-Pinning Violation or C-Heap Leak",
		Category:        "ffi",
		DefaultSeverity: "error",
		CWE:             "CWE-825",
		Summary:         "Flags Go-pointer-to-unpinned-Go-pointer values passed to C.* calls, C.CString/C.CBytes/C.malloc allocations without matching C.free, runtime.Pinner.Pin without defer pinner.Unpin(), and unsafe.Pointer(uintptr(...)) conversions.",
		RootCause:       "Passing a Go pointer containing an unpinned Go pointer across the CGO boundary triggers a fatal runtime panic (cgo argument has Go pointer to unpinned Go pointer), while unmatched C allocations leak unmanaged C heap memory and raw uintptr-to-unsafe.Pointer conversions violate Go GC pointer rules.",
		ProofTrace:      "CGO/FFI prover (`pkg/cgocheck`) tracked pointer provenance across `unsafe.StringData`/`unsafe.SliceData`, `C.*` call arguments, `runtime.Pinner` lifecycles, and `C.CString`/`C.CBytes`/`C.malloc` allocations versus `C.free` calls within each function.",
		BadExample: `p := unsafe.StringData(s)
C.set_name(&p) // panic: Go pointer to unpinned Go pointer
cs := C.CString(s)
C.use_name(cs) // leaks C heap memory without C.free`,
		GoodExample: `cs := C.CString(s)
defer C.free(unsafe.Pointer(cs))
C.use_name(cs)`,
		MinimalFix: "Allocate C-owned buffers with `C.CString`/`C.CBytes` paired with `defer C.free(unsafe.Pointer(...))`, or pin Go pointers with `var pinner runtime.Pinner; defer pinner.Unpin(); pinner.Pin(...)` before passing pointers into CGO.",
	})

	register(RuleDoc{
		ID:              "SYUBIL031",
		Title:           "Swallowed Error or Silent Failure Path",
		Category:        "correctness",
		DefaultSeverity: "warning",
		CWE:             "CWE-252",
		Summary:         "Flags ignored error-returning calls (bare calls or `_ = fn()`), empty `if err != nil {}` blocks, and silent failure swallowing in `if _, err := ...; err == nil` branches.",
		RootCause:       "Discarding returned errors hides I/O failures, corrupted state, and security check failures until they cascade into silent data loss or crashes far from the failure site.",
		ProofTrace:      "Error-handling prover (`pkg/errcheck`) inspected expression statements, blank assignments, and error-check branches using Go AST and optional type information to identify unchecked `error` results and empty error handlers.",
		BadExample: `os.WriteFile(path, data, 0o600)
if err := f.Close(); err != nil {
}`,
		GoodExample: `if err := os.WriteFile(path, data, 0o600); err != nil {
	return fmt.Errorf("write %s: %w", path, err)
}
if err := f.Close(); err != nil {
	return fmt.Errorf("close file: %w", err)
}`,
		MinimalFix: "Check every returned error and either wrap and return it (`fmt.Errorf(\"...: %w\", err)`), log and recover explicitly, or handle the failure path.",
	})

	register(RuleDoc{
		ID:              "SYUBIL032",
		Title:           "Project Hard-Rules Policy Violation (syubil.rules.json)",
		Category:        "policy",
		DefaultSeverity: "error",
		Summary:         "Enforces project-wide hard architectural and code rules declared in `syubil.rules.json`: scoped `import_rules` (`allow_only`/`forbid`), AST-verified `forbid_calls`, regex `forbid_patterns`, `file_rules` (max lines, function lines, headers, exported contracts), and `layer_dag`.",
		RootCause:       "Ad-hoc conventions in prose documentation drift quickly; declarative `syubil.rules.json` rules make architectural boundaries, banned calls, and hygiene invariants mechanically unbreakable across local commits and CI.",
		ProofTrace:      "Hard-rules policy engine (`pkg/policy`) loaded and validated `syubil.rules.json`, matched repository files against `scope_globs`/`file_globs` (excluding `except_globs`), and verified imports, AST call sites, regex patterns, file constraints, and layer DAG ordering.",
		BadExample: `// internal/ui/view.go violates syubil.rules.json import_rules
import "github.com/acme/ui/internal/rawgpu" // forbidden outside facade`,
		GoodExample: `// internal/ui/view.go imports only the allowed facade package
import "github.com/acme/ui/facade"`,
		MinimalFix: "Update the offending file to satisfy the rule declared in `syubil.rules.json`, or run `syubil policy validate` to inspect the active policy.",
	})

	register(RuleDoc{
		ID:              "SYUBIL033",
		Title:           "Nil-Interface Trap, Nil-Map Write, or Guaranteed Nil Panic",
		Category:        "safety",
		DefaultSeverity: "error",
		CWE:             "CWE-476",
		Summary:         "Flags Go's typed-nil interface trap (`var err *MyErr = nil; return err` from an `error`-returning function), pointer dereferences after `if x == nil` without exit, writes to uninitialized `nil` maps, and passing `nil` as `context.Context`.",
		RootCause:       "Returning a typed nil pointer as an interface produces a non-nil interface value (`err != nil` is true!), while writing to a nil map or dereferencing a checked nil pointer panics unconditionally at runtime.",
		ProofTrace:      "Nil-flow prover (`pkg/nilflow`) tracked typed-nil pointer variables returned into interface signatures, control-flow paths after `if x == nil` checks lacking termination, unallocated `var m map[K]V` writes, and literal `nil` context arguments.",
		BadExample: `func run() error {
	var err *MyError
	return err // non-nil error interface wrapping (*MyError)(nil)
}`,
		GoodExample: `func run() error {
	var err *MyError
	if err == nil {
		return nil
	}
	return err
}`,
		MinimalFix: "Return untyped `nil` explicitly on success, terminate (`return`/`continue`/`break`) after handling `x == nil`, initialize maps with `make(...)`, and pass `context.Background()` or `context.TODO()` instead of `nil`.",
	})

	register(RuleDoc{
		ID:              "SYUBIL034",
		Title:           "Shadowed Error, Unkeyed External Literal, or Range Mutation",
		Category:        "correctness",
		DefaultSeverity: "warning",
		CWE:             "CWE-705",
		Summary:         "Flags shadowed `err` variables that hide an outer returned `err`, unkeyed external struct composite literals (`pkg.T{a, b}`), and hazardous range-loop slice/map mutations.",
		RootCause:       "Shadowed `err` causes functions to silently return `nil` on failure, unkeyed external literals break silently on struct field reordering, and mutating a collection while ranging over it causes skipped or duplicated elements.",
		ProofTrace:      "Structural safety prover (`pkg/structcheck`) analyzed lexical scopes for shadowed `err` bindings, external composite literals without keyed fields, and range-loop collection mutations.",
		BadExample: `func load() (err error) {
	if ready {
		v, err := parse() // shadows outer err!
		_ = v
	}
	return err // returns nil even if parse() failed
}`,
		GoodExample: `func load() (err error) {
	if ready {
		var v int
		v, err = parse()
		_ = v
	}
	return err
}`,
		MinimalFix: "Avoid shadowing `err` with `:=` in nested blocks, use keyed fields for external struct literals, and avoid mutating a slice/map while ranging over it.",
	})

	register(RuleDoc{
		ID:              "SYUBIL035",
		Title:           "Struct Lifecycle or State-Machine Violation",
		Category:        "correctness",
		DefaultSeverity: "error",
		CWE:             "CWE-672",
		Summary:         "Detects stateful struct lifecycle defects with zero annotations: unguarded double-close channel panics, post-close use-after-close mutations, incomplete Reset() field drift, and uninitialized struct map writes.",
		RootCause:       "Stateful structs that close channels without sync.Once/atomic/lock guards panic on double-close; methods mutating state after Close corrupt invariants; partial Reset() leaks stale state across pooled objects; uninitialized maps panic on first write.",
		ProofTrace:      "Lifecycle state-machine verifier (`pkg/lifecycle`) analyzed constructor initializers, Close/Stop/Shutdown/Release guards, Reset() field coverage, and operational method guards.",
		BadExample: `func (s *Stream) Close() {
	close(s.ch) // panics if Close() is called twice!
}`,
		GoodExample: `func (s *Stream) Close() {
	s.closeOnce.Do(func() {
		close(s.ch)
	})
}`,
		MinimalFix: "Guard channel closes with sync.Once or an atomic/locked boolean, check the closed flag in operational methods, reset all mutable fields in Reset(), and initialize map fields in constructors or lazily.",
	})

	register(RuleDoc{
		ID:              "SYUBIL036",
		Title:           "Deviant-Behavior Statistical Outlier",
		Category:        "correctness",
		DefaultSeverity: "warning",
		CWE:             "CWE-754",
		Summary:         "Mines implicit codebase invariants across methods and call sites (lock protection of struct fields, error and nil return checks, paired method calls, and precondition guards) and flags low-frequency outliers.",
		RootCause:       "When a codebase consistently locks a struct field, checks a function's error or pointer return, pairs two lifecycle methods, or guards an argument in >= 80% of sites, an isolated unguarded or unchecked outlier almost always indicates a forgotten lock, missed error check, or race condition.",
		ProofTrace:      "Statistical belief miner (`pkg/deviance`) aggregated access and call-site observations across packages, established high-confidence beliefs (>= min_samples and >= min_confidence), and flagged deviating outlier sites.",
		BadExample: `func (c *Cache) BuggyPeek(k string) int {
	return c.items[k] // unlocked outlier: 4/5 other methods lock c.mu
}`,
		GoodExample: `func (c *Cache) Peek(k string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.items[k]
}`,
		MinimalFix: "Align the outlier site with the established lock, error-check, nil-check, pairing, or guard invariant, or add the symbol to `[deviance].ignore_symbols` if intentionally exempt.",
	})

	register(RuleDoc{
		ID:              "SYUBIL037",
		Title:           "Logic, Symmetry, Copy-Paste, or Enum Exhaustiveness Defect",
		Category:        "correctness",
		DefaultSeverity: "error",
		CWE:             "CWE-570",
		Summary:         "Flags structural logic defects requiring zero domain knowledge: identical if/else branches, duplicate conditions/switch cases, self-comparisons and self-assignments, contradictory boolean expressions, copy-paste symmetry typos, impossible range checks, non-exhaustive iota enum switches, lost value-receiver mutations, and dead struct fields.",
		RootCause:       "Copy-paste edits, inverted operators, missing enum switch arms, and accidental value receivers silently compile in Go while producing unreachable code, lost state mutations, or corrupted comparisons at runtime.",
		ProofTrace:      "Structural logic prover (`pkg/logiccheck`) compared canonical AST forms across conditional branches, boolean operands, numeric interval bounds, typed iota enum declarations, receiver mutability, and unexported struct field read/write sets.",
		BadExample: `func eq(a, b Point) bool {
	return a.X == b.X && a.Y == b.X // copy-paste typo: compares a.Y with b.X
}`,
		GoodExample: `func eq(a, b Point) bool {
	return a.X == b.X && a.Y == b.Y
}`,
		MinimalFix: "Correct the duplicated or inverted condition, handle all enum variants (or add a default case), switch mutating methods to pointer receivers, and remove dead struct fields.",
	})

	register(RuleDoc{
		ID:              "SYUBIL038",
		Title:           "Universal Typestate or Resource Protocol Violation",
		Category:        "safety",
		DefaultSeverity: "error",
		CWE:             "CWE-404",
		Summary:         "Automatically discovers resource and protocol types defining cleanup or paired methods (Close, Release, Free, Stop, Cancel, Shutdown, Unlock, Begin/Commit/Rollback, or custom pairs) and proves path-sensitive resource safety against early-return leaks, double-release, use-after-release, and unbalanced pairs.",
		RootCause:       "Acquiring a handle or starting a protocol without releasing it on every early return leaks file descriptors, locks, transactions, or memory, while calling release twice or using a handle after release causes panics or silent corruption.",
		ProofTrace:      "Universal typestate automaton (`pkg/typestate`) discovered resource constructors, cleanup methods, and custom protocol pairs, then tracked per-variable open/closed/deferred/escaped states across control-flow branches.",
		BadExample: `func load(flag bool) error {
	h, err := NewHandle()
	if err != nil {
		return err
	}
	if flag {
		return nil // leaks h on early return
	}
	h.Release()
	return nil
}`,
		GoodExample: `func load(flag bool) error {
	h, err := NewHandle()
	if err != nil {
		return err
	}
	defer h.Release()
	if flag {
		return nil
	}
	return nil
}`,
		MinimalFix: "Schedule `defer res.Close()` (or the matching release method) immediately after checking the acquisition error, avoid redundant explicit closes, and never use a resource after releasing it.",
	})

	register(RuleDoc{
		ID:              "SYUBIL039",
		Title:           "Subtle Go Semantics or Niche Runtime Pitfall",
		Category:        "correctness",
		DefaultSeverity: "error",
		CWE:             "CWE-704",
		Summary:         "Detects high-impact Go runtime and stdlib pitfalls: copy into zero-length slice, strings/bytes TrimLeft/TrimRight cutset mistakes, http.Error/Redirect missing return, os.Exit/log.Fatal skipping active defers, misplaced recover(), non-pointer errors.As or json.Unmarshal targets, non-strict sort.Slice comparators, JSON struct tag traps, append backing-array aliasing, busy-spin select loops, nil channel deadlocks, invalid constant regexes, fmt verb count mismatches, and eager defer argument capture.",
		RootCause:       "These idioms compile cleanly under the Go compiler yet fail silently, panic, deadlock, burn 100% CPU, or leak HTTP responses at runtime.",
		ProofTrace:      "Go pitfall verifier (`pkg/pitfall`) analyzed slice allocations, defer scopes, HTTP control flow, struct tags, constant regular expressions, format strings, channel initializers, and sort/select AST patterns.",
		BadExample: `dst := make([]byte, 0, len(src))
copy(dst, src) // copies 0 bytes because len(dst) == 0`,
		GoodExample: `dst := make([]byte, len(src))
copy(dst, src)`,
		MinimalFix: "Fix the Go semantic trap directly (allocate copy destinations with len(src), use TrimPrefix/TrimSuffix for literal strings, return after http.Error, wrap recover() in a deferred closure, and pass pointers to errors.As/json.Unmarshal).",
	})

	register(RuleDoc{
		ID:              "SYUBIL040",
		Title:           "CFG Dataflow Anomaly",
		Category:        "correctness",
		DefaultSeverity: "error",
		CWE:             "CWE-476",
		Summary:         "Detects general control-flow and dataflow anomalies without domain-specific rules: pointer use before nil check, overwritten unchecked error values, single-iteration loops, truncating integer division cast to float, defer-shadowed named return errors, and ascending loop index skips during in-place slice deletion.",
		RootCause:       "Dereferencing a pointer before checking it for nil panics before the guard is reached; overwriting an unchecked error silently drops failures; truncating int division before float conversion loses precision; and shadowing a named error return inside a deferred closure prevents cleanup errors from propagating.",
		ProofTrace:      "CFG dataflow prover (`pkg/stateflow`) tracked straight-line pointer dereferences versus subsequent nil guards, error variable def-use chains, loop exit paths, integer division expressions inside float casts, deferred closure short-variable declarations, and slice-shrinking index loops.",
		BadExample: `func greet(u *User) string {
	n := u.Name
	if u == nil { // too late: u was already dereferenced
		return ""
	}
	return n
}`,
		GoodExample: `func greet(u *User) string {
	if u == nil {
		return ""
	}
	return u.Name
}`,
		MinimalFix: "Check pointers for nil before dereferencing, handle each error before overwriting it, convert operands to float before dividing, use `=` instead of `:=` when assigning named returns in defers, and decrement the loop index when shrinking a slice in place.",
	})
}
