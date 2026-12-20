// SPDX-License-Identifier: Apache-2.0

package config

// JSONSchema returns a valid JSON Schema Draft 2020-12 document describing
// syubil.toml v2 for editor autocomplete, CI validation, and tooling.
func JSONSchema() []byte {
	return []byte(`{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/NullPunktsystems/syubil/schemas/syubil.toml.v2.schema.json",
  "title": "Syubil Configuration (syubil.toml v2)",
  "description": "Configuration schema for Syubil v0.10+ static verification, prover, typestate, deviance, taint, auto-test, and verification pipelines.",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "extends": {
      "oneOf": [
        { "type": "string", "minLength": 1 },
        { "type": "array", "items": { "type": "string", "minLength": 1 } }
      ],
      "description": "Relative syubil.toml paths or preset:<profile> base configurations."
    },
    "profile": { "$ref": "#/$defs/profile" },
    "fail_on": { "type": "string", "enum": ["error", "warning"] },
    "max_workers": { "type": "integer", "minimum": 0 },
    "timeout_ms": { "type": "integer", "minimum": 0 },
    "cache_dir": { "type": "string" },
    "no_cache": { "type": "boolean" },
    "baseline": { "type": "string" },
    "baseline_ratchet": { "type": "boolean" },
    "include_tests": { "type": "boolean" },
    "exclude": { "$ref": "#/$defs/stringArray" },
    "check": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "profile": { "$ref": "#/$defs/profile" },
        "fail_on": { "type": "string", "enum": ["error", "warning"] },
        "max_workers": { "type": "integer", "minimum": 0 },
        "timeout_ms": { "type": "integer", "minimum": 0 },
        "cache_dir": { "type": "string" },
        "no_cache": { "type": "boolean" },
        "baseline": { "type": "string" },
        "baseline_ratchet": { "type": "boolean" },
        "include_tests": { "type": "boolean" },
        "exclude": { "$ref": "#/$defs/stringArray" }
      }
    },
    "rules": {
      "type": "object",
      "description": "Per-rule configuration for SYUBIL001..SYUBIL040.",
      "additionalProperties": { "$ref": "#/$defs/ruleConfig" }
    },
    "override": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["paths"],
        "properties": {
          "paths": { "$ref": "#/$defs/stringArray" },
          "exclude": { "type": "boolean" }
        },
        "additionalProperties": { "$ref": "#/$defs/ruleConfig" }
      }
    },
    "test": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "race": { "type": "boolean" },
        "repeat": { "type": "integer", "minimum": 0 },
        "proptest": { "type": "boolean" },
        "fail_fast_static": { "type": "boolean" }
      }
    },
    "autotest": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "enabled": { "type": "boolean" },
        "batch_overlay": { "type": "boolean" },
        "cache": { "type": "boolean" },
        "max_cases_per_func": { "type": "integer", "minimum": 0 },
        "timeout_sec": { "type": "integer", "minimum": 0 },
        "race": { "type": "boolean" },
        "smt_branches": { "type": "boolean" },
        "round_trip": { "type": "boolean" },
        "algebraic": { "type": "boolean" },
        "zero_value": { "type": "boolean" },
        "lifecycle": { "type": "boolean" },
        "exclude_paths": { "$ref": "#/$defs/stringArray" }
      }
    },
    "perf": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "max_workers": { "type": "integer", "minimum": 0 },
        "use_fast_parse": { "type": "boolean" },
        "cache_version": { "type": "integer", "minimum": 0, "maximum": 2 },
        "mtime_shortcut": { "type": "boolean" },
        "dep_invalidation": { "type": "boolean" },
        "share_workspace": { "type": "boolean" },
        "profile_cpu": { "type": "string" },
        "profile_mem": { "type": "string" }
      }
    },
    "prover": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "max_path_depth": { "type": "integer", "minimum": 0 },
        "fuel_limit": { "type": "integer", "minimum": 0 },
        "cross_pkg_infer": { "type": "boolean" },
        "typed_mode": { "type": "boolean" },
        "smt_timeout_ms": { "type": "integer", "minimum": 0 },
        "strict_contracts": { "type": "boolean" }
      }
    },
    "deviance": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "enabled": { "type": "boolean" },
        "min_samples": { "type": "integer", "minimum": 0 },
        "min_confidence": { "type": "number", "minimum": 0, "maximum": 1 },
        "check_locks": { "type": "boolean" },
        "check_errors": { "type": "boolean" },
        "check_nil": { "type": "boolean" },
        "check_guards": { "type": "boolean" },
        "ignore_symbols": { "$ref": "#/$defs/stringArray" }
      }
    },
    "typestate": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "enabled": { "type": "boolean" },
        "auto_discover": { "type": "boolean" },
        "check_double_close": { "type": "boolean" },
        "check_use_after_close": { "type": "boolean" },
        "check_leaks": { "type": "boolean" },
        "pair": {
          "type": "array",
          "items": {
            "type": "object",
            "required": ["acquire", "release"],
            "additionalProperties": false,
            "properties": {
              "type": { "type": "string" },
              "acquire": { "type": "string", "minLength": 1 },
              "release": { "type": "string", "minLength": 1 },
              "use": { "$ref": "#/$defs/stringArray" }
            }
          }
        }
      }
    },
    "taint": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "enabled": { "type": "boolean" },
        "max_depth": { "type": "integer", "minimum": 0 },
        "sources": { "$ref": "#/$defs/stringArray" },
        "sinks": { "$ref": "#/$defs/stringArray" },
        "sanitizers": { "$ref": "#/$defs/stringArray" },
        "rule": {
          "type": "array",
          "items": {
            "type": "object",
            "required": ["id"],
            "additionalProperties": false,
            "properties": {
              "id": { "type": "string", "minLength": 1 },
              "sources": { "$ref": "#/$defs/stringArray" },
              "sinks": { "$ref": "#/$defs/stringArray" },
              "sanitizers": { "$ref": "#/$defs/stringArray" },
              "severity": { "$ref": "#/$defs/severity" },
              "message": { "type": "string" }
            }
          }
        }
      }
    },
    "diff": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "base_ref": { "type": "string" },
        "equiv_check": { "type": "boolean" },
        "only_changed": { "type": "boolean" },
        "context_lines": { "type": "integer", "minimum": 0 },
        "fail_on_new_only": { "type": "boolean" }
      }
    },
    "fuzz": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "duration_sec": { "type": "integer", "minimum": 0 },
        "workers": { "type": "integer", "minimum": 0 },
        "seed_dir": { "type": "string" },
        "max_corpus_size": { "type": "integer", "minimum": 0 },
        "minimize": { "type": "boolean" }
      }
    },
    "mutate": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "enabled": { "type": "boolean" },
        "min_score": { "type": "number", "minimum": 0, "maximum": 100 },
        "timeout_sec": { "type": "integer", "minimum": 0 },
        "workers": { "type": "integer", "minimum": 0 },
        "operators": { "$ref": "#/$defs/stringArray" },
        "exclude_paths": { "$ref": "#/$defs/stringArray" }
      }
    },
    "report": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "format": { "type": "string", "enum": ["terminal", "json", "sarif", "markdown", "compact"] },
        "output": { "type": "string" },
        "show_snippets": { "type": "boolean" },
        "color": { "type": "string", "enum": ["auto", "always", "never"] },
        "max_findings": { "type": "integer", "minimum": 0 },
        "group_by": { "type": "string", "enum": ["file", "rule", "severity"] },
        "sarif_category": { "type": "string" }
      }
    },
    "verify": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "stages": { "$ref": "#/$defs/stringArray" },
        "fail_fast": { "type": "boolean" },
        "require_clean_git": { "type": "boolean" },
        "write_stamp": { "type": "boolean" },
        "stamp_path": { "type": "string" },
        "run_auto_test": { "type": "boolean" },
        "run_tests": { "type": "boolean" }
      }
    },
    "suppress": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "require_reason": { "type": "boolean" },
        "forbid_rules": { "$ref": "#/$defs/stringArray" },
        "max_per_file": { "type": "integer", "minimum": 0 },
        "report_unused": { "type": "boolean" }
      }
    },
    "workspace": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "members": { "$ref": "#/$defs/stringArray" },
        "shared_cache": { "type": "boolean" },
        "fail_fast_repo": { "type": "boolean" }
      }
    },
    "lsp": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "debounce_ms": { "type": "integer", "minimum": 0 },
        "hover_proofs": { "type": "boolean" },
        "code_actions": { "type": "boolean" },
        "inlay_contracts": { "type": "boolean" }
      }
    },
    "git": { "type": "object" },
    "lineguard": { "type": "object" },
    "secrets": { "type": "object" },
    "arch": { "type": "object" },
    "binary_audit": { "type": "object" },
    "binary": { "type": "array", "items": { "type": "object" } },
    "gate": { "type": "object" }
  },
  "$defs": {
    "profile": {
      "type": "string",
      "enum": ["balanced", "strict", "fast", "ci", "security", "zero-test", "aerospace", "microservice", "library"]
    },
    "severity": {
      "type": "string",
      "enum": ["error", "warning", "note", "off"]
    },
    "stringArray": {
      "type": "array",
      "items": { "type": "string" }
    },
    "ruleConfig": {
      "oneOf": [
        { "type": "boolean" },
        { "$ref": "#/$defs/severity" },
        {
          "type": "object",
          "additionalProperties": false,
          "properties": {
            "enabled": { "type": "boolean" },
            "severity": { "$ref": "#/$defs/severity" },
            "params": { "type": "object" },
            "exclude_paths": { "$ref": "#/$defs/stringArray" },
            "ignore_funcs": { "$ref": "#/$defs/stringArray" },
            "max_findings": { "type": "integer", "minimum": 0 },
            "tags": { "$ref": "#/$defs/stringArray" }
          }
        }
      ]
    }
  }
}
`)
}
