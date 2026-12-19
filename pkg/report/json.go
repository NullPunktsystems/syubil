package report

import (
	"encoding/json"
	"io"
)

// WriteJSON serializes the report as deterministic JSON.
func WriteJSON(w io.Writer, r *Report, indent bool) error {
	if r == nil {
		r = New("")
	}
	r.Normalize()

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if indent {
		enc.SetIndent("", "  ")
	}
	return enc.Encode(r)
}
