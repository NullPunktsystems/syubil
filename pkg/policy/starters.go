// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"fmt"
)

// StarterJSON returns a clean, valid syubil.rules.json v1 template for `syubil policy init`.
func StarterJSON() []byte {
	return []byte(`{
  "version": "1",
  "import_rules": [
    {
      "id": "forbid-internal-from-pkg",
      "scope_globs": ["pkg/**"],
      "forbid": ["**/internal/**"],
      "except_globs": ["**/*_test.go"],
      "message": "Public packages under pkg/ must not import internal/ packages.",
      "severity": "error"
    }
  ],
  "forbid_calls": [
    {
      "id": "no-fmt-println-in-pkg",
      "scope_globs": ["pkg/**"],
      "except_globs": ["**/*_test.go"],
      "pkg": "fmt",
      "func": "Println",
      "message": "Use structured logging instead of fmt.Println in library packages.",
      "severity": "warning"
    },
    {
      "id": "no-os-exit-outside-cmd",
      "scope_globs": ["**/*.go"],
      "except_globs": ["cmd/**", "**/*_test.go"],
      "pkg": "os",
      "func": "Exit",
      "message": "Return errors instead of calling os.Exit outside cmd/.",
      "severity": "error"
    },
    {
      "id": "no-panic-in-prod",
      "scope_globs": ["**/*.go"],
      "except_globs": ["**/*_test.go"],
      "func": "panic",
      "message": "Return an error instead of calling panic in production code.",
      "severity": "error"
    }
  ],
  "forbid_patterns": [
    {
      "id": "no-gomod-replace",
      "file_globs": ["go.mod"],
      "regex": "^\\s*replace\\s+",
      "message": "Local replace directives are forbidden in go.mod.",
      "severity": "error"
    }
  ],
  "file_rules": [
    {
      "id": "spdx-and-length-limits",
      "file_globs": ["**/*.go"],
      "except_globs": ["vendor/**", "**/*_generated.go"],
      "max_lines": 1000,
      "max_func_lines": 150,
      "require_header": "// SPDX-License-Identifier:",
      "message": "Go files must stay concise and carry an SPDX license header.",
      "severity": "error"
    }
  ],
  "layer_dag": {
    "layers": [
      "pkg/core",
      "pkg/service",
      "cmd"
    ],
    "forbid_cycles": true,
    "message": "Imports must respect the declared architectural layer order.",
    "severity": "error"
  }
}
`)
}

// StarterV2JSON returns a syubil.rules.json v2 template for `syubil policy init --v2`.
func StarterV2JSON(presets []string) []byte {
	if len(presets) == 0 {
		presets = []string{"preset:go-strict", "preset:security-hardened"}
	}
	extBytes, _ := json.Marshal(presets)
	return []byte(fmt.Sprintf(`{
  "version": "2",
  "extends": %s,
  "forbid_types": [
    {
      "id": "no-float32-in-pkg",
      "scope_globs": ["pkg/**"],
      "exempt_globs": ["**/*_test.go"],
      "types": ["float32"],
      "message": "Use float64 for numeric precision in pkg/.",
      "autofix_hint": "Replace float32 with float64.",
      "rationale": "Avoids silent precision loss in calculations.",
      "severity": "warning"
    }
  ],
  "required_files": [
    {
      "id": "require-go-mod",
      "paths": ["go.mod"],
      "message": "Repository root must contain go.mod.",
      "severity": "error"
    }
  ],
  "naming_rules": [
    {
      "id": "exported-errors-prefix",
      "scope_globs": ["pkg/**"],
      "except_globs": ["**/*_test.go"],
      "target": "error",
      "pattern": "^Err[A-Z]",
      "message": "Exported sentinel errors must start with Err.",
      "autofix_hint": "Rename sentinel error variable to Err<Name>.",
      "severity": "warning"
    },
    {
      "id": "no-vague-packages",
      "scope_globs": ["**/*.go"],
      "target": "package",
      "forbid_names": ["util", "utils", "misc", "helpers", "common"],
      "message": "Avoid vague package names; name packages by what they provide.",
      "severity": "warning"
    }
  ],
  "struct_tag_rules": [
    {
      "id": "redact-sensitive-json-fields",
      "scope_globs": ["**/*.go"],
      "except_globs": ["**/*_test.go"],
      "field_regex": "(?i)(password|secret|token|apikey|privatekey)",
      "require_tag_value": {"json": "-"},
      "message": "Sensitive struct fields must carry json:\"-\" to prevent accidental serialization.",
      "autofix_hint": "Add ` + "`json:\\\"-\\\"`" + ` struct tag to the sensitive field.",
      "severity": "error"
    }
  ],
  "forbid_directives": [
    {
      "id": "no-unsafe-directives",
      "scope_globs": ["**/*.go"],
      "except_globs": ["**/*_test.go"],
      "directives": ["go:linkname", "go:noescape", "syubil:ignore"],
      "message": "Unsafe compiler or bypass directives are forbidden.",
      "severity": "error"
    },
    {
      "id": "nolint-requires-reason",
      "scope_globs": ["**/*.go"],
      "directives": ["nolint"],
      "require_reason": true,
      "message": "Every //nolint directive must include an explicit // reason comment.",
      "autofix_hint": "Append '// <reason>' after the //nolint directive.",
      "severity": "warning"
    }
  ],
  "complexity_limits": [
    {
      "id": "pkg-complexity-caps",
      "scope_globs": ["pkg/**"],
      "except_globs": ["**/*_test.go"],
      "max_func_lines": 150,
      "max_cyclomatic": 25,
      "max_params": 8,
      "max_nesting": 6,
      "max_file_lines": 1200,
      "message": "Keep functions and files bounded for maintainability.",
      "severity": "warning"
    }
  ]
}
`, string(extBytes)))
}

// StarterV3JSON returns a syubil.rules.json v3 template for `syubil policy init --v3`.
func StarterV3JSON(presets []string) []byte {
	if len(presets) == 0 {
		presets = []string{"preset:nullpunkt", "preset:zero-boilerplate"}
	}
	extBytes, _ := json.Marshal(presets)
	return []byte(fmt.Sprintf(`{
  "version": "3",
  "extends": %s,
  "custom_typestates": [
    {
      "id": "tx-must-finish",
      "scope_globs": ["**/*.go"],
      "except_globs": ["**/*_test.go"],
      "type": "Tx",
      "acquire": "Begin",
      "release": "Rollback",
      "message": "Database transactions opened with Begin must be paired with Rollback or Commit.",
      "autofix_hint": "Add ` + "`defer tx.Rollback()`" + ` immediately after Begin.",
      "severity": "error"
    }
  ],
  "must_follow": [
    {
      "id": "lock-must-unlock",
      "scope_globs": ["**/*.go"],
      "except_globs": ["**/*_test.go"],
      "first_func": "Lock",
      "then_func": "Unlock",
      "message": "Every Lock() call must be paired with Unlock() in the same function.",
      "autofix_hint": "Add ` + "`defer mu.Unlock()`" + ` right after mu.Lock().",
      "severity": "error"
    }
  ]
}
`, string(extBytes)))
}
