package benchgate

import (
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
)

// Budget enforces hard allocation or latency caps on matching benchmarks.
type Budget struct {
	Pattern        string   `json:"pattern"`
	MaxAllocsPerOp *float64 `json:"max_allocs_per_op,omitempty"`
	MaxBytesPerOp  *float64 `json:"max_bytes_per_op,omitempty"`
	MaxNsPerOp     *float64 `json:"max_ns_per_op,omitempty"`
}

// Policy configures regression thresholds and per-benchmark budgets.
type Policy struct {
	MaxRegressionPct   float64  `json:"max_regression_pct"`
	Alpha              float64  `json:"alpha"`
	MinSamplesForTTest int      `json:"min_samples_for_ttest"`
	IgnoreCPUSuffix    bool     `json:"ignore_cpu_suffix"`
	Budgets            []Budget `json:"budgets,omitempty"`
}

// DefaultPolicy returns sensible, low-noise benchmark gating defaults.
func DefaultPolicy() Policy {
	return Policy{
		MaxRegressionPct:   10.0,
		Alpha:              0.05,
		MinSamplesForTTest: 2,
		IgnoreCPUSuffix:    true,
	}
}

// Violation describes a single failed budget or regression check.
type Violation struct {
	Benchmark string  `json:"benchmark"`
	Kind      string  `json:"kind"` // "alloc_budget", "bytes_budget", "ns_budget", "regression"
	Message   string  `json:"message"`
	Observed  float64 `json:"observed"`
	Limit     float64 `json:"limit"`
	PValue    float64 `json:"p_value,omitempty"`
}

// BenchOutcome summarizes one benchmark's metrics and gate verdict.
type BenchOutcome struct {
	Name          string      `json:"name"`
	BaseMedianNs  float64     `json:"base_median_ns,omitempty"`
	CurrMedianNs  float64     `json:"curr_median_ns"`
	DeltaPct      float64     `json:"delta_pct,omitempty"`
	PValue        float64     `json:"p_value,omitempty"`
	HasTTest      bool        `json:"has_ttest,omitempty"`
	HasBaseline   bool        `json:"has_baseline,omitempty"`
	CurrAllocs    float64     `json:"curr_allocs,omitempty"`
	CurrBytes     float64     `json:"curr_bytes,omitempty"`
	HasMem        bool        `json:"has_mem,omitempty"`
	Passed        bool        `json:"passed"`
	Violations    []Violation `json:"violations,omitempty"`
}

// Result aggregates outcomes across all evaluated benchmarks.
type Result struct {
	Passed     bool           `json:"passed"`
	Benchmarks []BenchOutcome `json:"benchmarks"`
	Violations []Violation    `json:"violations,omitempty"`
}

// Evaluate compares current benchmark series against optional baseline series
// and enforces all Policy budgets and statistical regression thresholds.
func Evaluate(baseline, current map[string]*Series, policy Policy) *Result {
	if policy.MaxRegressionPct <= 0 {
		policy.MaxRegressionPct = 10.0
	}
	if policy.Alpha <= 0 || policy.Alpha >= 1 {
		policy.Alpha = 0.05
	}
	if policy.MinSamplesForTTest <= 0 {
		policy.MinSamplesForTTest = 2
	}

	normMap := func(in map[string]*Series) map[string]*Series {
		out := make(map[string]*Series, len(in))
		for k, v := range in {
			key := k
			if policy.IgnoreCPUSuffix {
				key = BaseName(k)
			}
			dst := out[key]
			if dst == nil {
				dst = &Series{Name: key}
				out[key] = dst
			}
			dst.Samples = append(dst.Samples, v.Samples...)
			dst.NsValues = append(dst.NsValues, v.NsValues...)
			dst.BytesValues = append(dst.BytesValues, v.BytesValues...)
			dst.AllocsValues = append(dst.AllocsValues, v.AllocsValues...)
		}
		return out
	}

	baseMap := normMap(baseline)
	currMap := normMap(current)

	names := make([]string, 0, len(currMap))
	for name := range currMap {
		names = append(names, name)
	}
	sort.Strings(names)

	res := &Result{Passed: true}
	for _, name := range names {
		curr := currMap[name]
		oc := BenchOutcome{
			Name:         name,
			CurrMedianNs: Median(curr.NsValues),
			Passed:       true,
		}
		if len(curr.AllocsValues) > 0 {
			oc.HasMem = true
			oc.CurrAllocs = Median(curr.AllocsValues)
			oc.CurrBytes = Median(curr.BytesValues)
		}

		// 1. Enforce matching allocation / latency budgets.
		for _, b := range policy.Budgets {
			if !matchBudgetPattern(b.Pattern, name) {
				continue
			}
			if b.MaxAllocsPerOp != nil && oc.HasMem {
				// Use max observed allocs across samples so a flaky 1-alloc spike cannot hide behind median.
				obs := MaxFloat(curr.AllocsValues)
				if obs > *b.MaxAllocsPerOp {
					v := Violation{
						Benchmark: name,
						Kind:      "alloc_budget",
						Observed:  obs,
						Limit:     *b.MaxAllocsPerOp,
						Message:   fmt.Sprintf("%s allocs/op %.2f exceeds budget %.2f", name, obs, *b.MaxAllocsPerOp),
					}
					oc.Violations = append(oc.Violations, v)
				}
			}
			if b.MaxBytesPerOp != nil && oc.HasMem {
				obs := MaxFloat(curr.BytesValues)
				if obs > *b.MaxBytesPerOp {
					v := Violation{
						Benchmark: name,
						Kind:      "bytes_budget",
						Observed:  obs,
						Limit:     *b.MaxBytesPerOp,
						Message:   fmt.Sprintf("%s B/op %.2f exceeds budget %.2f", name, obs, *b.MaxBytesPerOp),
					}
					oc.Violations = append(oc.Violations, v)
				}
			}
			if b.MaxNsPerOp != nil {
				if oc.CurrMedianNs > *b.MaxNsPerOp {
					v := Violation{
						Benchmark: name,
						Kind:      "ns_budget",
						Observed:  oc.CurrMedianNs,
						Limit:     *b.MaxNsPerOp,
						Message:   fmt.Sprintf("%s median %.2f ns/op exceeds budget %.2f ns/op", name, oc.CurrMedianNs, *b.MaxNsPerOp),
					}
					oc.Violations = append(oc.Violations, v)
				}
			}
		}

		// 2. Compare against baseline with median delta + Welch t-test.
		if base, ok := baseMap[name]; ok && len(base.NsValues) > 0 {
			oc.HasBaseline = true
			oc.BaseMedianNs = Median(base.NsValues)
			if oc.BaseMedianNs > 0 {
				oc.DeltaPct = ((oc.CurrMedianNs - oc.BaseMedianNs) / oc.BaseMedianNs) * 100.0
			}
			if len(base.NsValues) >= policy.MinSamplesForTTest && len(curr.NsValues) >= policy.MinSamplesForTTest {
				_, _, p, ok := WelchTTest(base.NsValues, curr.NsValues)
				if ok {
					oc.HasTTest = true
					oc.PValue = p
				}
			}
			if oc.DeltaPct > policy.MaxRegressionPct {
				significant := !oc.HasTTest || oc.PValue < policy.Alpha
				if significant {
					msg := fmt.Sprintf("%s regressed +%.2f%% (%.2f -> %.2f ns/op, max +%.2f%%)",
						name, oc.DeltaPct, oc.BaseMedianNs, oc.CurrMedianNs, policy.MaxRegressionPct)
					if oc.HasTTest {
						msg += fmt.Sprintf(" [Welch p=%.4f < %.3f]", oc.PValue, policy.Alpha)
					}
					oc.Violations = append(oc.Violations, Violation{
						Benchmark: name,
						Kind:      "regression",
						Observed:  oc.DeltaPct,
						Limit:     policy.MaxRegressionPct,
						PValue:    oc.PValue,
						Message:   msg,
					})
				}
			}
		}

		if len(oc.Violations) > 0 {
			oc.Passed = false
			res.Passed = false
			res.Violations = append(res.Violations, oc.Violations...)
		}
		res.Benchmarks = append(res.Benchmarks, oc)
	}
	return res
}

func matchBudgetPattern(pattern, name string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	if pattern == name {
		return true
	}
	ok, err := path.Match(pattern, name)
	return err == nil && ok
}

// ParseTOMLPolicy parses `[benchgate]` and `[[benchgate.budget]]` sections
// from a `syubil.toml` file without external TOML dependencies.
func ParseTOMLPolicy(tomlText string) (Policy, error) {
	pol := DefaultPolicy()
	section := ""
	var curBudget *Budget

	flushBudget := func() {
		if curBudget != nil {
			pol.Budgets = append(pol.Budgets, *curBudget)
			curBudget = nil
		}
	}

	for lineNo, raw := range strings.Split(tomlText, "\n") {
		line := stripTOMLComment(raw)
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]]") {
			flushBudget()
			section = strings.TrimSpace(line[2 : len(line)-2])
			if section == "benchgate.budget" {
				curBudget = &Budget{}
			}
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flushBudget()
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])

		switch section {
		case "benchgate":
			switch key {
			case "max_regression_pct":
				f, err := strconv.ParseFloat(val, 64)
				if err != nil {
					return pol, fmt.Errorf("line %d: invalid max_regression_pct: %w", lineNo+1, err)
				}
				pol.MaxRegressionPct = f
			case "alpha":
				f, err := strconv.ParseFloat(val, 64)
				if err != nil {
					return pol, fmt.Errorf("line %d: invalid alpha: %w", lineNo+1, err)
				}
				pol.Alpha = f
			case "min_samples_for_ttest":
				n, err := strconv.Atoi(val)
				if err != nil {
					return pol, fmt.Errorf("line %d: invalid min_samples_for_ttest: %w", lineNo+1, err)
				}
				pol.MinSamplesForTTest = n
			case "ignore_cpu_suffix":
				b, err := strconv.ParseBool(val)
				if err != nil {
					return pol, fmt.Errorf("line %d: invalid ignore_cpu_suffix: %w", lineNo+1, err)
				}
				pol.IgnoreCPUSuffix = b
			}
		case "benchgate.budget":
			if curBudget == nil {
				curBudget = &Budget{}
			}
			switch key {
			case "pattern":
				curBudget.Pattern = strings.Trim(val, `"'`)
			case "max_allocs_per_op":
				f, err := strconv.ParseFloat(val, 64)
				if err != nil {
					return pol, fmt.Errorf("line %d: invalid max_allocs_per_op: %w", lineNo+1, err)
				}
				curBudget.MaxAllocsPerOp = &f
			case "max_bytes_per_op":
				f, err := strconv.ParseFloat(val, 64)
				if err != nil {
					return pol, fmt.Errorf("line %d: invalid max_bytes_per_op: %w", lineNo+1, err)
				}
				curBudget.MaxBytesPerOp = &f
			case "max_ns_per_op":
				f, err := strconv.ParseFloat(val, 64)
				if err != nil {
					return pol, fmt.Errorf("line %d: invalid max_ns_per_op: %w", lineNo+1, err)
				}
				curBudget.MaxNsPerOp = &f
			}
		}
	}
	flushBudget()
	return pol, nil
}

func stripTOMLComment(line string) string {
	inQuote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote != 0 {
			if c == inQuote && (i == 0 || line[i-1] != '\\') {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
		} else if c == '#' {
			return line[:i]
		}
	}
	return line
}

// FormatTerminal renders a concise summary table of benchmark gate outcomes.
func (r *Result) FormatTerminal() string {
	var b strings.Builder
	verdict := "PASS"
	if !r.Passed {
		verdict = "FAIL"
	}
	fmt.Fprintf(&b, "Syubil Benchmark Gate: %s (%d benchmarks, %d violations)\n", verdict, len(r.Benchmarks), len(r.Violations))
	b.WriteString(strings.Repeat("-", 72) + "\n")
	for _, oc := range r.Benchmarks {
		status := "OK"
		if !oc.Passed {
			status = "FAIL"
		}
		line := fmt.Sprintf("[%s] %-32s %10.2f ns/op", status, oc.Name, oc.CurrMedianNs)
		if oc.HasMem {
			line += fmt.Sprintf("  %7.1f B/op  %4.1f allocs/op", oc.CurrBytes, oc.CurrAllocs)
		}
		if oc.HasBaseline {
			line += fmt.Sprintf("  (%+.2f%%", oc.DeltaPct)
			if oc.HasTTest {
				line += fmt.Sprintf(", p=%.4f", oc.PValue)
			}
			line += ")"
		}
		b.WriteString(line + "\n")
	}
	if len(r.Violations) > 0 {
		b.WriteString("\nViolations:\n")
		for _, v := range r.Violations {
			fmt.Fprintf(&b, "  - [%s] %s\n", v.Kind, v.Message)
		}
	}
	return b.String()
}

// FormatJSON renders the Result as pretty-printed JSON.
func (r *Result) FormatJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}
