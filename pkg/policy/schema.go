// SPDX-License-Identifier: Apache-2.0

package policy

// JSONSchema returns a valid JSON Schema Draft 2020-12 document describing
// syubil.rules.json v1 and v2 for IDE autocomplete and validation.
func JSONSchema() []byte {
	return []byte(`{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/NullPunktsystems/syubil/schemas/syubil.rules.v3.schema.json",
  "title": "Syubil Policy Rules (syubil.rules.json)",
  "description": "Declarative project-wide hard-rules policy for Syubil (SYUBIL032), supporting v1, v2, and v3.",
  "type": "object",
  "required": ["version"],
  "additionalProperties": false,
  "properties": {
    "$schema": {
      "type": "string",
      "description": "Optional JSON Schema reference for editor autocomplete."
    },
    "version": {
      "type": "string",
      "enum": ["1", "2", "3"],
      "description": "Policy schema version. Use \"3\" for custom_typestates, custom_taint, must_follow, forbid_ast_patterns, and v3 presets."
    },
    "extends": {
      "type": "array",
      "description": "Relative policy file paths or built-in presets (preset:go-strict, preset:zero-cgo, preset:security-hardened, preset:facade-boundary, preset:nullpunkt, preset:web-api, preset:systems-cgo, preset:zero-boilerplate).",
      "items": {
        "type": "string",
        "minLength": 1
      }
    },
    "import_rules": {
      "type": "array",
      "items": { "$ref": "#/$defs/importRule" }
    },
    "forbid_calls": {
      "type": "array",
      "items": { "$ref": "#/$defs/forbidCallRule" }
    },
    "forbid_types": {
      "type": "array",
      "items": { "$ref": "#/$defs/typeRule" }
    },
    "forbid_patterns": {
      "type": "array",
      "items": { "$ref": "#/$defs/forbidPatternRule" }
    },
    "require_patterns": {
      "type": "array",
      "items": { "$ref": "#/$defs/requirePatternRule" }
    },
    "required_files": {
      "type": "array",
      "items": { "$ref": "#/$defs/requiredFileRule" }
    },
    "naming_rules": {
      "type": "array",
      "items": { "$ref": "#/$defs/namingRule" }
    },
    "doc_rules": {
      "type": "array",
      "items": { "$ref": "#/$defs/docRule" }
    },
    "complexity_limits": {
      "type": "array",
      "items": { "$ref": "#/$defs/complexityRule" }
    },
    "struct_tag_rules": {
      "type": "array",
      "items": { "$ref": "#/$defs/structTagRule" }
    },
    "forbid_directives": {
      "type": "array",
      "items": { "$ref": "#/$defs/directiveRule" }
    },
    "file_rules": {
      "type": "array",
      "items": { "$ref": "#/$defs/fileRule" }
    },
    "layer_dag": {
      "$ref": "#/$defs/layerDAG"
    },
    "custom_typestates": {
      "type": "array",
      "items": { "$ref": "#/$defs/customTypestateRule" }
    },
    "custom_taint": {
      "type": "array",
      "items": { "$ref": "#/$defs/customTaintRule" }
    },
    "must_follow": {
      "type": "array",
      "items": { "$ref": "#/$defs/mustFollowRule" }
    },
    "forbid_ast_patterns": {
      "type": "array",
      "items": { "$ref": "#/$defs/forbidASTPatternRule" }
    }
  },
  "$defs": {
    "severity": {
      "type": "string",
      "enum": ["error", "warning", "note"]
    },
    "globList": {
      "type": "array",
      "items": { "type": "string", "minLength": 1 }
    },
    "importRule": {
      "type": "object",
      "required": ["id"],
      "additionalProperties": false,
      "properties": {
        "id": { "type": "string", "minLength": 1 },
        "scope_globs": { "$ref": "#/$defs/globList" },
        "allow_only": { "$ref": "#/$defs/globList" },
        "forbid": { "$ref": "#/$defs/globList" },
        "except_globs": { "$ref": "#/$defs/globList" },
        "message": { "type": "string" },
        "severity": { "$ref": "#/$defs/severity" },
        "autofix_hint": { "type": "string" },
        "rationale": { "type": "string" }
      }
    },
    "forbidCallRule": {
      "type": "object",
      "required": ["id", "func"],
      "additionalProperties": false,
      "properties": {
        "id": { "type": "string", "minLength": 1 },
        "scope_globs": { "$ref": "#/$defs/globList" },
        "except_globs": { "$ref": "#/$defs/globList" },
        "pkg": { "type": "string" },
        "func": { "type": "string", "minLength": 1 },
        "message": { "type": "string" },
        "severity": { "$ref": "#/$defs/severity" },
        "autofix_hint": { "type": "string" },
        "rationale": { "type": "string" }
      }
    },
    "typeRule": {
      "type": "object",
      "required": ["id", "types"],
      "additionalProperties": false,
      "properties": {
        "id": { "type": "string", "minLength": 1 },
        "scope_globs": { "$ref": "#/$defs/globList" },
        "except_globs": { "$ref": "#/$defs/globList" },
        "exempt_globs": { "$ref": "#/$defs/globList" },
        "types": {
          "type": "array",
          "minItems": 1,
          "items": { "type": "string", "minLength": 1 }
        },
        "contexts": {
          "type": "array",
          "items": { "type": "string", "enum": ["field", "param", "return", "var"] }
        },
        "message": { "type": "string" },
        "severity": { "$ref": "#/$defs/severity" },
        "autofix_hint": { "type": "string" },
        "rationale": { "type": "string" }
      }
    },
    "forbidPatternRule": {
      "type": "object",
      "required": ["id", "regex"],
      "additionalProperties": false,
      "properties": {
        "id": { "type": "string", "minLength": 1 },
        "file_globs": { "$ref": "#/$defs/globList" },
        "except_globs": { "$ref": "#/$defs/globList" },
        "regex": { "type": "string", "minLength": 1 },
        "message": { "type": "string" },
        "severity": { "$ref": "#/$defs/severity" },
        "autofix_hint": { "type": "string" },
        "rationale": { "type": "string" }
      }
    },
    "requirePatternRule": {
      "type": "object",
      "required": ["id", "regex"],
      "additionalProperties": false,
      "properties": {
        "id": { "type": "string", "minLength": 1 },
        "file_globs": { "$ref": "#/$defs/globList" },
        "scope_globs": { "$ref": "#/$defs/globList" },
        "except_globs": { "$ref": "#/$defs/globList" },
        "regex": { "type": "string", "minLength": 1 },
        "message": { "type": "string" },
        "severity": { "$ref": "#/$defs/severity" },
        "autofix_hint": { "type": "string" },
        "rationale": { "type": "string" }
      }
    },
    "requiredFileRule": {
      "type": "object",
      "required": ["id"],
      "additionalProperties": false,
      "properties": {
        "id": { "type": "string", "minLength": 1 },
        "paths": { "$ref": "#/$defs/globList" },
        "any_of": { "$ref": "#/$defs/globList" },
        "min_bytes": { "type": "integer", "minimum": 0 },
        "message": { "type": "string" },
        "severity": { "$ref": "#/$defs/severity" },
        "autofix_hint": { "type": "string" },
        "rationale": { "type": "string" }
      }
    },
    "namingRule": {
      "type": "object",
      "required": ["id", "target"],
      "additionalProperties": false,
      "properties": {
        "id": { "type": "string", "minLength": 1 },
        "scope_globs": { "$ref": "#/$defs/globList" },
        "except_globs": { "$ref": "#/$defs/globList" },
        "target": {
          "type": "string",
          "enum": ["error", "package", "file", "func", "exported_func", "exported_type", "interface"]
        },
        "pattern": { "type": "string" },
        "forbid_pattern": { "type": "string" },
        "forbid_names": { "$ref": "#/$defs/globList" },
        "message": { "type": "string" },
        "severity": { "$ref": "#/$defs/severity" },
        "autofix_hint": { "type": "string" },
        "rationale": { "type": "string" }
      }
    },
    "docRule": {
      "type": "object",
      "required": ["id"],
      "additionalProperties": false,
      "properties": {
        "id": { "type": "string", "minLength": 1 },
        "scope_globs": { "$ref": "#/$defs/globList" },
        "except_globs": { "$ref": "#/$defs/globList" },
        "require_package_doc": { "type": "boolean" },
        "require_exported_funcs": { "type": "boolean" },
        "require_exported_types": { "type": "boolean" },
        "require_exported_vars": { "type": "boolean" },
        "require_exported_consts": { "type": "boolean" },
        "min_comment_words": { "type": "integer", "minimum": 0 },
        "message": { "type": "string" },
        "severity": { "$ref": "#/$defs/severity" },
        "autofix_hint": { "type": "string" },
        "rationale": { "type": "string" }
      }
    },
    "complexityRule": {
      "type": "object",
      "required": ["id"],
      "additionalProperties": false,
      "properties": {
        "id": { "type": "string", "minLength": 1 },
        "scope_globs": { "$ref": "#/$defs/globList" },
        "except_globs": { "$ref": "#/$defs/globList" },
        "max_func_lines": { "type": "integer", "minimum": 0 },
        "max_cyclomatic": { "type": "integer", "minimum": 0 },
        "max_params": { "type": "integer", "minimum": 0 },
        "max_nesting": { "type": "integer", "minimum": 0 },
        "max_file_lines": { "type": "integer", "minimum": 0 },
        "message": { "type": "string" },
        "severity": { "$ref": "#/$defs/severity" },
        "autofix_hint": { "type": "string" },
        "rationale": { "type": "string" }
      }
    },
    "structTagRule": {
      "type": "object",
      "required": ["id"],
      "additionalProperties": false,
      "properties": {
        "id": { "type": "string", "minLength": 1 },
        "scope_globs": { "$ref": "#/$defs/globList" },
        "except_globs": { "$ref": "#/$defs/globList" },
        "struct_regex": { "type": "string" },
        "field_regex": { "type": "string" },
        "exported_only": { "type": "boolean" },
        "require_tags": { "$ref": "#/$defs/globList" },
        "require_tag_value": {
          "type": "object",
          "additionalProperties": { "type": "string" }
        },
        "forbid_tag_value": {
          "type": "object",
          "additionalProperties": { "type": "string" }
        },
        "message": { "type": "string" },
        "severity": { "$ref": "#/$defs/severity" },
        "autofix_hint": { "type": "string" },
        "rationale": { "type": "string" }
      }
    },
    "directiveRule": {
      "type": "object",
      "required": ["id", "directives"],
      "additionalProperties": false,
      "properties": {
        "id": { "type": "string", "minLength": 1 },
        "scope_globs": { "$ref": "#/$defs/globList" },
        "except_globs": { "$ref": "#/$defs/globList" },
        "directives": {
          "type": "array",
          "minItems": 1,
          "items": { "type": "string", "minLength": 1 }
        },
        "require_reason": { "type": "boolean" },
        "message": { "type": "string" },
        "severity": { "$ref": "#/$defs/severity" },
        "autofix_hint": { "type": "string" },
        "rationale": { "type": "string" }
      }
    },
    "fileRule": {
      "type": "object",
      "required": ["id"],
      "additionalProperties": false,
      "properties": {
        "id": { "type": "string", "minLength": 1 },
        "file_globs": { "$ref": "#/$defs/globList" },
        "except_globs": { "$ref": "#/$defs/globList" },
        "max_lines": { "type": "integer", "minimum": 0 },
        "max_func_lines": { "type": "integer", "minimum": 0 },
        "require_header": { "type": "string" },
        "require_contracts_on_exported": { "type": "boolean" },
        "message": { "type": "string" },
        "severity": { "$ref": "#/$defs/severity" },
        "autofix_hint": { "type": "string" },
        "rationale": { "type": "string" }
      }
    },
    "layerDAG": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "layers": { "$ref": "#/$defs/globList" },
        "forbid_cycles": { "type": "boolean" },
        "message": { "type": "string" },
        "severity": { "$ref": "#/$defs/severity" },
        "autofix_hint": { "type": "string" },
        "rationale": { "type": "string" }
      }
    },
    "customTypestateRule": {
      "type": "object",
      "required": ["id", "acquire", "release"],
      "additionalProperties": false,
      "properties": {
        "id": { "type": "string", "minLength": 1 },
        "scope_globs": { "$ref": "#/$defs/globList" },
        "except_globs": { "$ref": "#/$defs/globList" },
        "type": { "type": "string" },
        "acquire": { "type": "string", "minLength": 1 },
        "release": { "type": "string", "minLength": 1 },
        "use": { "$ref": "#/$defs/globList" },
        "message": { "type": "string" },
        "severity": { "$ref": "#/$defs/severity" },
        "autofix_hint": { "type": "string" },
        "rationale": { "type": "string" }
      }
    },
    "customTaintRule": {
      "type": "object",
      "required": ["id", "sources", "sinks"],
      "additionalProperties": false,
      "properties": {
        "id": { "type": "string", "minLength": 1 },
        "scope_globs": { "$ref": "#/$defs/globList" },
        "except_globs": { "$ref": "#/$defs/globList" },
        "sources": { "$ref": "#/$defs/globList" },
        "sinks": { "$ref": "#/$defs/globList" },
        "sanitizers": { "$ref": "#/$defs/globList" },
        "message": { "type": "string" },
        "severity": { "$ref": "#/$defs/severity" },
        "autofix_hint": { "type": "string" },
        "rationale": { "type": "string" }
      }
    },
    "mustFollowRule": {
      "type": "object",
      "required": ["id", "first_func", "then_func"],
      "additionalProperties": false,
      "properties": {
        "id": { "type": "string", "minLength": 1 },
        "scope_globs": { "$ref": "#/$defs/globList" },
        "except_globs": { "$ref": "#/$defs/globList" },
        "first_pkg": { "type": "string" },
        "first_func": { "type": "string", "minLength": 1 },
        "then_pkg": { "type": "string" },
        "then_func": { "type": "string", "minLength": 1 },
        "allow_defer": { "type": "boolean" },
        "message": { "type": "string" },
        "severity": { "$ref": "#/$defs/severity" },
        "autofix_hint": { "type": "string" },
        "rationale": { "type": "string" }
      }
    },
    "forbidASTPatternRule": {
      "type": "object",
      "required": ["id", "pattern"],
      "additionalProperties": false,
      "properties": {
        "id": { "type": "string", "minLength": 1 },
        "scope_globs": { "$ref": "#/$defs/globList" },
        "except_globs": { "$ref": "#/$defs/globList" },
        "pattern": {
          "type": "string",
          "enum": ["defer_in_loop", "empty_branch", "naked_return", "global_mutable_var", "init_func", "goroutine_no_recover", "interface_any"]
        },
        "message": { "type": "string" },
        "severity": { "$ref": "#/$defs/severity" },
        "autofix_hint": { "type": "string" },
        "rationale": { "type": "string" }
      }
    }
  }
}
`)
}
