// SPDX-License-Identifier: Apache-2.0

// Package htmlreport renders Syubil verification reports (*prover.Report and
// []report.Finding) into a self-contained, Precision-Dark interactive HTML5
// audit report with zero external CDN dependencies and strict HTML escaping.
package htmlreport

import (
	"bytes"
	"fmt"
	"html"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/prover"
	"github.com/NullPunktsystems/syubil/pkg/report"
)

// RenderBytes renders a self-contained interactive HTML audit report into a byte slice.
func RenderBytes(title string, rep *prover.Report, findings []report.Finding) ([]byte, error) {
	var buf bytes.Buffer
	if err := Render(&buf, title, rep, findings); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Render writes a self-contained Precision-Dark interactive HTML audit report to w.
// All dynamic values (title, file paths, symbols, snippets, messages, suggestions,
// and counterexamples) are strictly escaped via html.EscapeString to prevent XSS.
func Render(w io.Writer, title string, rep *prover.Report, findings []report.Finding) error {
	if w == nil {
		return fmt.Errorf("htmlreport: nil writer")
	}
	if strings.TrimSpace(title) == "" {
		title = "Syubil Verification Audit Report"
	}

	sorted := make([]report.Finding, len(findings))
	copy(sorted, findings)
	sortFindings(sorted)

	// Aggregate counters and rule IDs.
	var errCount, warnCount, provedCount, noteCount int
	ruleCounts := make(map[string]int)
	for _, f := range sorted {
		sev := effectiveSeverity(f)
		switch {
		case f.Status == report.StatusProved:
			provedCount++
		case sev == report.SeverityError:
			errCount++
		case sev == report.SeverityWarning:
			warnCount++
		default:
			noteCount++
		}
		if f.RuleID != "" {
			ruleCounts[f.RuleID]++
		}
	}

	proverProved := 0
	proverFailed := 0
	proverTotal := 0
	var proverDur time.Duration
	if rep != nil {
		proverProved = rep.ProvedContracts
		proverFailed = rep.FailedContracts
		proverTotal = rep.TotalContracts
		proverDur = rep.Duration
	}

	ruleIDs := make([]string, 0, len(ruleCounts))
	for id := range ruleCounts {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)

	var b strings.Builder
	b.Grow(16384)

	escTitle := html.EscapeString(title)

	b.WriteString("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n")
	b.WriteString("<meta charset=\"utf-8\">\n")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	b.WriteString("<title>" + escTitle + "</title>\n")
	b.WriteString("<style>\n")
	b.WriteString(reportCSS)
	b.WriteString("\n</style>\n</head>\n<body>\n")

	// Header
	b.WriteString("<header class=\"topbar\">\n")
	b.WriteString("  <div class=\"brand\">\n")
	b.WriteString("    <span class=\"brand-mark\">SYUBIL</span>\n")
	b.WriteString("    <h1>" + escTitle + "</h1>\n")
	b.WriteString("  </div>\n")
	b.WriteString("  <div class=\"meta\">\n")
	if proverDur > 0 {
		b.WriteString(fmt.Sprintf("    <span class=\"meta-chip\">Duration: %s</span>\n", html.EscapeString(proverDur.Round(time.Microsecond).String())))
	}
	b.WriteString(fmt.Sprintf("    <span class=\"meta-chip\">Findings: %d</span>\n", len(sorted)))
	b.WriteString("  </div>\n")
	b.WriteString("</header>\n")

	b.WriteString("<main class=\"container\">\n")

	// KPI Summary strip
	b.WriteString("<section class=\"kpi-grid\" aria-label=\"Verification summary\">\n")
	writeKPICard(&b, "Errors", errCount+proverFailed, "kpi-err")
	writeKPICard(&b, "Warnings", warnCount, "kpi-warn")
	writeKPICard(&b, "Proved", provedCount+proverProved, "kpi-ok")
	writeKPICard(&b, "Contracts", proverTotal, "kpi-neutral")
	writeKPICard(&b, "Rules Triggered", len(ruleIDs), "kpi-neutral")
	b.WriteString("</section>\n")

	// Filter controls
	b.WriteString("<section class=\"controls\" aria-label=\"Filters\">\n")
	b.WriteString("  <div class=\"pill-row\" id=\"sev-filters\">\n")
	writeSevPill(&b, "all", fmt.Sprintf("All (%d)", len(sorted)), true)
	writeSevPill(&b, "error", fmt.Sprintf("Error (%d)", errCount), false)
	writeSevPill(&b, "warning", fmt.Sprintf("Warning (%d)", warnCount), false)
	writeSevPill(&b, "proved", fmt.Sprintf("Proved (%d)", provedCount), false)
	if noteCount > 0 {
		writeSevPill(&b, "note", fmt.Sprintf("Note (%d)", noteCount), false)
	}
	b.WriteString("  </div>\n")

	if len(ruleIDs) > 0 {
		b.WriteString("  <div class=\"pill-row\" id=\"rule-filters\">\n")
		writeRulePill(&b, "all", "All Rules", true)
		for _, id := range ruleIDs {
			writeRulePill(&b, id, fmt.Sprintf("%s (%d)", id, ruleCounts[id]), false)
		}
		b.WriteString("  </div>\n")
	}

	b.WriteString("  <div class=\"search-row\">\n")
	b.WriteString("    <input id=\"search-box\" type=\"search\" placeholder=\"Filter by file, function, rule ID, or message...\" aria-label=\"Filter findings\">\n")
	b.WriteString("    <span id=\"visible-count\" class=\"visible-count\"></span>\n")
	b.WriteString("  </div>\n")
	b.WriteString("</section>\n")

	// Findings list
	b.WriteString("<section class=\"section\">\n")
	b.WriteString("  <h2 class=\"section-title\">Diagnostic Findings</h2>\n")
	if len(sorted) == 0 {
		b.WriteString("  <div class=\"empty-state\">Zero diagnostic findings. All static checks passed.</div>\n")
	} else {
		b.WriteString("  <div id=\"findings-list\" class=\"findings-list\">\n")
		for _, f := range sorted {
			writeFindingCard(&b, f)
		}
		b.WriteString("  </div>\n")
	}
	b.WriteString("</section>\n")

	// Collapsible Prover Proof Traces
	if rep != nil && len(rep.Packages) > 0 {
		writeProverSection(&b, rep)
	}

	b.WriteString("</main>\n")
	b.WriteString("<footer class=\"footer\">Generated by Syubil static verification engine (self-contained HTML report, zero external assets).</footer>\n")
	b.WriteString("<script>\n")
	b.WriteString(reportJS)
	b.WriteString("\n</script>\n</body>\n</html>\n")

	_, err := io.WriteString(w, b.String())
	return err
}

func writeKPICard(b *strings.Builder, label string, value int, cls string) {
	b.WriteString("  <div class=\"kpi-card " + cls + "\">\n")
	b.WriteString("    <div class=\"kpi-label\">" + html.EscapeString(label) + "</div>\n")
	b.WriteString(fmt.Sprintf("    <div class=\"kpi-value\">%d</div>\n", value))
	b.WriteString("  </div>\n")
}

func writeSevPill(b *strings.Builder, sev, label string, active bool) {
	cls := "pill"
	if active {
		cls += " active"
	}
	b.WriteString("    <button type=\"button\" class=\"" + cls + "\" data-sev=\"" + html.EscapeString(sev) + "\">" + html.EscapeString(label) + "</button>\n")
}

func writeRulePill(b *strings.Builder, ruleID, label string, active bool) {
	cls := "pill pill-rule"
	if active {
		cls += " active"
	}
	b.WriteString("    <button type=\"button\" class=\"" + cls + "\" data-rule=\"" + html.EscapeString(ruleID) + "\">" + html.EscapeString(label) + "</button>\n")
}

func writeFindingCard(b *strings.Builder, f report.Finding) {
	sevKey := "note"
	badgeText := "NOTE"
	badgeCls := "badge-note"
	if f.Status == report.StatusProved {
		sevKey = "proved"
		badgeText = "PROVED"
		badgeCls = "badge-ok"
	} else {
		switch effectiveSeverity(f) {
		case report.SeverityError:
			sevKey = "error"
			badgeText = "ERROR"
			badgeCls = "badge-err"
		case report.SeverityWarning:
			sevKey = "warning"
			badgeText = "WARNING"
			badgeCls = "badge-warn"
		}
	}

	loc := f.File
	if f.Line > 0 {
		if f.Col > 0 {
			loc = fmt.Sprintf("%s:%d:%d", f.File, f.Line, f.Col)
		} else {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
	}

	searchBlob := strings.ToLower(strings.Join([]string{
		f.RuleID, f.Kind, f.Package, f.Function, f.File, f.Message, f.Suggestion,
	}, " "))

	b.WriteString("    <article class=\"finding-card\" data-sev=\"" + html.EscapeString(sevKey) + "\" data-rule=\"" + html.EscapeString(f.RuleID) + "\" data-search=\"" + html.EscapeString(searchBlob) + "\">\n")
	b.WriteString("      <div class=\"finding-head\">\n")
	b.WriteString("        <span class=\"badge " + badgeCls + "\">" + badgeText + "</span>\n")
	if f.RuleID != "" {
		b.WriteString("        <span class=\"rule-tag\">" + html.EscapeString(f.RuleID) + "</span>\n")
	}
	if f.Kind != "" {
		b.WriteString("        <span class=\"kind-tag\">" + html.EscapeString(f.Kind) + "</span>\n")
	}
	if loc != "" {
		b.WriteString("        <span class=\"loc-tag\">" + html.EscapeString(loc) + "</span>\n")
	}
	if f.Function != "" {
		b.WriteString("        <span class=\"fn-tag\">" + html.EscapeString(f.Function) + "</span>\n")
	}
	b.WriteString("      </div>\n")
	b.WriteString("      <p class=\"finding-msg\">" + html.EscapeString(f.Message) + "</p>\n")

	hasDetails := f.Snippet != "" || f.Suggestion != "" || f.Contract != "" || len(f.Counterexample) > 0
	if hasDetails {
		b.WriteString("      <details class=\"trace-box\">\n")
		b.WriteString("        <summary>Proof details and remediation</summary>\n")
		if f.Contract != "" {
			b.WriteString("        <div class=\"detail-row\"><span class=\"detail-k\">Contract:</span> <code>" + html.EscapeString(f.Contract) + "</code></div>\n")
		}
		if f.Snippet != "" {
			b.WriteString("        <pre class=\"code-block\"><code>" + html.EscapeString(f.Snippet) + "</code></pre>\n")
		}
		if len(f.Counterexample) > 0 {
			keys := make([]string, 0, len(f.Counterexample))
			for k := range f.Counterexample {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			b.WriteString("        <div class=\"detail-row\"><span class=\"detail-k\">Counterexample:</span> ")
			parts := make([]string, 0, len(keys))
			for _, k := range keys {
				parts = append(parts, fmt.Sprintf("%s=%s", html.EscapeString(k), html.EscapeString(f.Counterexample[k])))
			}
			b.WriteString("<code>" + strings.Join(parts, ", ") + "</code></div>\n")
		}
		if f.Suggestion != "" {
			b.WriteString("        <div class=\"detail-row\"><span class=\"detail-k\">Suggestion:</span> " + html.EscapeString(f.Suggestion) + "</div>\n")
		}
		b.WriteString("      </details>\n")
	}
	b.WriteString("    </article>\n")
}

func writeProverSection(b *strings.Builder, rep *prover.Report) {
	b.WriteString("<section class=\"section\">\n")
	b.WriteString("  <h2 class=\"section-title\">Formal Proof Traces</h2>\n")
	for _, pkg := range rep.Packages {
		b.WriteString("  <details class=\"pkg-trace\" open>\n")
		b.WriteString(fmt.Sprintf("    <summary><span class=\"pkg-name\">%s</span> <span class=\"pkg-meta\">%d functions (%s)</span></summary>\n",
			html.EscapeString(pkg.PkgPath), len(pkg.Functions), html.EscapeString(pkg.Duration.Round(time.Microsecond).String())))
		b.WriteString("    <div class=\"fn-list\">\n")
		for _, fn := range pkg.Functions {
			badgeCls := "badge-ok"
			badgeTxt := "PROVED"
			if !fn.Proved || len(fn.Findings) > 0 {
				badgeCls = "badge-err"
				badgeTxt = "FAILED"
			}
			b.WriteString("      <details class=\"fn-trace\">\n")
			b.WriteString(fmt.Sprintf("        <summary><span class=\"badge %s\">%s</span> <code>%s</code> <span class=\"loc-tag\">%s:%d</span> <span class=\"pkg-meta\">%d checks</span></summary>\n",
				badgeCls, badgeTxt, html.EscapeString(fn.FuncName), html.EscapeString(fn.File), fn.Line, fn.Checks))
			if len(fn.Findings) == 0 {
				b.WriteString("        <div class=\"detail-row\">All formal contract obligations discharged by SMT solver.</div>\n")
			} else {
				for _, pf := range fn.Findings {
					b.WriteString("        <div class=\"prover-finding\">\n")
					b.WriteString(fmt.Sprintf("          <div><span class=\"kind-tag\">%s</span> <span class=\"loc-tag\">%s:%d</span> %s</div>\n",
						html.EscapeString(pf.Kind), html.EscapeString(pf.File), pf.Line, html.EscapeString(pf.Message)))
					if pf.Counterexample != "" {
						b.WriteString("          <div class=\"detail-row\"><span class=\"detail-k\">Counterexample:</span> <code>" + html.EscapeString(pf.Counterexample) + "</code></div>\n")
					}
					b.WriteString("        </div>\n")
				}
			}
			b.WriteString("      </details>\n")
		}
		b.WriteString("    </div>\n")
		b.WriteString("  </details>\n")
	}
	b.WriteString("</section>\n")
}

func effectiveSeverity(f report.Finding) report.Severity {
	if f.Severity != "" {
		return f.Severity
	}
	switch f.Status {
	case report.StatusFailed:
		return report.SeverityError
	case report.StatusWarning:
		return report.SeverityWarning
	default:
		return report.SeverityNote
	}
}

func sortFindings(findings []report.Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Col != b.Col {
			return a.Col < b.Col
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Message < b.Message
	})
}

const reportCSS = `:root {
  --bg: #0e0e10;
  --surface: #17171b;
  --surface-2: #1e1e24;
  --border: #2a2a32;
  --ink: #ececef;
  --muted: #9898a6;
  --accent: #d97757;
  --ok: #4ade80;
  --err: #f87171;
  --warn: #fbbf24;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--ink);
  font-family: var(--sans);
  font-size: 14px;
  line-height: 1.5;
}
.topbar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  padding: 14px 24px;
  background: var(--surface);
  border-bottom: 1px solid var(--border);
}
.brand { display: flex; align-items: center; gap: 12px; }
.brand-mark {
  font-family: var(--mono);
  font-size: 12px;
  font-weight: 700;
  letter-spacing: 0.08em;
  color: var(--bg);
  background: var(--accent);
  padding: 3px 8px;
  border-radius: 4px;
}
.topbar h1 { margin: 0; font-size: 16px; font-weight: 600; }
.meta { display: flex; gap: 8px; }
.meta-chip {
  font-family: var(--mono);
  font-size: 12px;
  color: var(--muted);
  background: var(--surface-2);
  border: 1px solid var(--border);
  padding: 3px 8px;
  border-radius: 4px;
}
.container { max-width: 1180px; margin: 0 auto; padding: 20px 24px 40px; }
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px;
  margin-bottom: 20px;
}
.kpi-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 12px 14px;
}
.kpi-label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
.kpi-value { font-family: var(--mono); font-size: 24px; font-weight: 700; font-variant-numeric: tabular-nums; margin-top: 4px; }
.kpi-err .kpi-value { color: var(--err); }
.kpi-warn .kpi-value { color: var(--warn); }
.kpi-ok .kpi-value { color: var(--ok); }
.controls {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 12px 14px;
  margin-bottom: 20px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.pill-row { display: flex; flex-wrap: wrap; gap: 6px; }
.pill {
  font-family: var(--mono);
  font-size: 12px;
  color: var(--muted);
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 999px;
  padding: 4px 10px;
  cursor: pointer;
}
.pill:hover { border-color: var(--accent); color: var(--ink); }
.pill.active { background: var(--accent); border-color: var(--accent); color: var(--bg); font-weight: 600; }
.search-row { display: flex; align-items: center; gap: 12px; }
#search-box {
  flex: 1;
  background: var(--bg);
  color: var(--ink);
  border: 1px solid var(--border);
  border-radius: 5px;
  padding: 7px 10px;
  font-family: var(--mono);
  font-size: 13px;
}
#search-box:focus { outline: 1px solid var(--accent); border-color: var(--accent); }
.visible-count { font-family: var(--mono); font-size: 12px; color: var(--muted); white-space: nowrap; }
.section { margin-bottom: 24px; }
.section-title { font-size: 14px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin: 0 0 12px; }
.findings-list { display: flex; flex-direction: column; gap: 10px; }
.finding-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 12px 14px;
}
.finding-card.hidden { display: none; }
.finding-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 6px; }
.badge {
  font-family: var(--mono);
  font-size: 11px;
  font-weight: 700;
  padding: 2px 7px;
  border-radius: 4px;
}
.badge-err { background: rgba(248, 113, 113, 0.16); color: var(--err); border: 1px solid rgba(248, 113, 113, 0.35); }
.badge-warn { background: rgba(251, 191, 36, 0.16); color: var(--warn); border: 1px solid rgba(251, 191, 36, 0.35); }
.badge-ok { background: rgba(74, 222, 128, 0.16); color: var(--ok); border: 1px solid rgba(74, 222, 128, 0.35); }
.badge-note { background: var(--surface-2); color: var(--muted); border: 1px solid var(--border); }
.rule-tag { font-family: var(--mono); font-size: 12px; font-weight: 600; color: var(--accent); }
.kind-tag { font-family: var(--mono); font-size: 12px; color: var(--muted); background: var(--surface-2); padding: 1px 6px; border-radius: 4px; }
.loc-tag { font-family: var(--mono); font-size: 12px; color: var(--ink); }
.fn-tag { font-family: var(--mono); font-size: 12px; color: var(--muted); }
.finding-msg { margin: 4px 0 0; }
.trace-box, .pkg-trace, .fn-trace {
  margin-top: 8px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 5px;
  padding: 8px 10px;
}
.trace-box summary, .pkg-trace summary, .fn-trace summary {
  cursor: pointer;
  font-size: 12px;
  color: var(--muted);
  user-select: none;
}
.pkg-name { font-family: var(--mono); font-weight: 600; color: var(--ink); }
.pkg-meta { font-family: var(--mono); font-size: 12px; color: var(--muted); margin-left: 6px; }
.fn-list { display: flex; flex-direction: column; gap: 6px; margin-top: 8px; }
.detail-row { margin-top: 6px; font-size: 13px; }
.detail-k { color: var(--muted); font-weight: 600; }
.code-block {
  margin: 8px 0 0;
  padding: 8px 10px;
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 4px;
  overflow-x: auto;
  font-family: var(--mono);
  font-size: 12px;
}
.prover-finding { margin-top: 8px; padding-top: 6px; border-top: 1px solid var(--border); }
.empty-state {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 20px;
  color: var(--ok);
  font-family: var(--mono);
}
.footer {
  text-align: center;
  color: var(--muted);
  font-size: 12px;
  padding: 16px;
  border-top: 1px solid var(--border);
}`

const reportJS = `(function() {
  var activeSev = "all";
  var activeRule = "all";
  var cards = Array.prototype.slice.call(document.querySelectorAll(".finding-card"));
  var searchBox = document.getElementById("search-box");
  var countEl = document.getElementById("visible-count");

  function applyFilters() {
    var q = searchBox ? searchBox.value.trim().toLowerCase() : "";
    var visible = 0;
    for (var i = 0; i < cards.length; i++) {
      var c = cards[i];
      var sevOk = activeSev === "all" || c.dataset.sev === activeSev;
      var ruleOk = activeRule === "all" || c.dataset.rule === activeRule;
      var qOk = q === "" || (c.dataset.search || "").indexOf(q) !== -1;
      if (sevOk && ruleOk && qOk) {
        c.classList.remove("hidden");
        visible++;
      } else {
        c.classList.add("hidden");
      }
    }
    if (countEl) {
      countEl.textContent = "Showing " + visible + " of " + cards.length;
    }
  }

  function bindPills(containerId, setter) {
    var box = document.getElementById(containerId);
    if (!box) return;
    box.addEventListener("click", function(ev) {
      var btn = ev.target.closest("button.pill");
      if (!btn) return;
      var all = box.querySelectorAll("button.pill");
      for (var i = 0; i < all.length; i++) all[i].classList.remove("active");
      btn.classList.add("active");
      setter(btn);
      applyFilters();
    });
  }

  bindPills("sev-filters", function(btn) { activeSev = btn.dataset.sev || "all"; });
  bindPills("rule-filters", function(btn) { activeRule = btn.dataset.rule || "all"; });
  if (searchBox) searchBox.addEventListener("input", applyFilters);
  applyFilters();
})();`
