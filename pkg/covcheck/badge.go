package covcheck

import (
	"fmt"
	"strings"
)

// RenderBadgeSVG generates a crisp, zero-dependency shields-style SVG badge
// displaying Syubil Proof-Backed Assurance %.
func RenderBadgeSVG(label string, assurancePct float64) string {
	if strings.TrimSpace(label) == "" {
		label = "syubil assurance"
	}
	if assurancePct < 0 {
		assurancePct = 0
	}
	if assurancePct > 100 {
		assurancePct = 100
	}
	valText := fmt.Sprintf("%.1f%%", assurancePct)
	color := badgeColor(assurancePct)

	labelW := len(label)*6 + 16
	valW := len(valText)*7 + 14
	totalW := labelW + valW
	labelX := labelW / 2
	valX := labelW + valW/2

	escLabel := xmlEscape(label)
	escVal := xmlEscape(valText)

	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="20" role="img" aria-label="%s: %s">
  <title>%s: %s</title>
  <linearGradient id="s" x2="0" y2="100%%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r">
    <rect width="%d" height="20" rx="3" fill="#fff"/>
  </clipPath>
  <g clip-path="url(#r)">
    <rect width="%d" height="20" fill="#2c2b29"/>
    <rect x="%d" width="%d" height="20" fill="%s"/>
    <rect width="%d" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="11">
    <text x="%d" y="15" fill="#010101" fill-opacity=".3">%s</text>
    <text x="%d" y="14" fill="#fff">%s</text>
    <text x="%d" y="15" fill="#010101" fill-opacity=".3">%s</text>
    <text x="%d" y="14" fill="#fff">%s</text>
  </g>
</svg>
`,
		totalW, escLabel, escVal,
		escLabel, escVal,
		totalW,
		labelW,
		labelW, valW, color,
		totalW,
		labelX, escLabel,
		labelX, escLabel,
		valX, escVal,
		valX, escVal,
	)
}

func badgeColor(pct float64) string {
	switch {
	case pct >= 90.0:
		return "#2e8b57" // emerald green
	case pct >= 70.0:
		return "#c87d20" // amber
	default:
		return "#c43c35" // crimson
	}
}

func xmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&#39;",
	)
	return r.Replace(s)
}
