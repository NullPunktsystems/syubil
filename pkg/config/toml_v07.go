package config

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/archcheck"
	"github.com/NullPunktsystems/syubil/pkg/elfcheck"
	"github.com/NullPunktsystems/syubil/pkg/extgate"
	"github.com/NullPunktsystems/syubil/pkg/gitguard"
	"github.com/NullPunktsystems/syubil/pkg/lineguard"
	"github.com/NullPunktsystems/syubil/pkg/report"
	"github.com/NullPunktsystems/syubil/pkg/secretscan"
)

type v07ParseState struct {
	curLineOverride  int
	curSecretRule    int
	curBinary        int
	curExternalGate  int
	curArchForbidden int
	curArchLayer     int
	curArchIsolation int
}

func (s *v07ParseState) beginArrayTable(cfg *Config, name string) (string, bool) {
	switch name {
	case "lineguard.override":
		cfg.LineGuard.Overrides = append(cfg.LineGuard.Overrides, lineguard.Override{})
		s.curLineOverride = len(cfg.LineGuard.Overrides) - 1
		return "lineguard.override", true
	case "secrets.rule":
		cfg.Secrets.CustomRules = append(cfg.Secrets.CustomRules, secretscan.CustomRule{})
		s.curSecretRule = len(cfg.Secrets.CustomRules) - 1
		return "secrets.rule", true
	case "binary":
		cfg.BinaryAudit.Targets = append(cfg.BinaryAudit.Targets, elfcheck.Target{})
		s.curBinary = len(cfg.BinaryAudit.Targets) - 1
		return "binary", true
	case "gate.external":
		cfg.ExternalGates = append(cfg.ExternalGates, extgate.ExternalGate{})
		s.curExternalGate = len(cfg.ExternalGates) - 1
		return "gate.external", true
	case "arch.forbidden":
		cfg.Arch.Forbidden = append(cfg.Arch.Forbidden, archcheck.ForbiddenRule{})
		s.curArchForbidden = len(cfg.Arch.Forbidden) - 1
		return "arch.forbidden", true
	case "arch.layer":
		cfg.Arch.Layers = append(cfg.Arch.Layers, archcheck.Layer{})
		s.curArchLayer = len(cfg.Arch.Layers) - 1
		return "arch.layer", true
	case "arch.isolation":
		cfg.Arch.Isolation = append(cfg.Arch.Isolation, archcheck.IsolationRule{})
		s.curArchIsolation = len(cfg.Arch.Isolation) - 1
		return "arch.isolation", true
	default:
		return "", false
	}
}

func applyV07SectionKey(cfg *Config, section string, st *v07ParseState, key, val string, lineNum int) (bool, error) {
	switch section {
	case "git":
		return true, applyGitKey(&cfg.Git, key, val, lineNum)
	case "lineguard":
		return true, applyLineGuardKey(&cfg.LineGuard, key, val, lineNum)
	case "lineguard.overrides":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return true, fmt.Errorf("line %d: lineguard.overrides.%s: %w", lineNum, key, err)
		}
		cfg.LineGuard.Overrides = append(cfg.LineGuard.Overrides, lineguard.Override{
			Pattern:  key,
			MaxLines: n,
		})
		return true, nil
	case "lineguard.override":
		if st.curLineOverride < 0 || st.curLineOverride >= len(cfg.LineGuard.Overrides) {
			return true, fmt.Errorf("line %d: key outside [[lineguard.override]]", lineNum)
		}
		return true, applyLineGuardOverrideKey(&cfg.LineGuard.Overrides[st.curLineOverride], key, val, lineNum)
	case "secrets":
		return true, applySecretsKey(&cfg.Secrets, key, val, lineNum)
	case "arch":
		return true, applyArchKey(&cfg.Arch, key, val, lineNum)
	case "arch.forbidden":
		if st.curArchForbidden < 0 || st.curArchForbidden >= len(cfg.Arch.Forbidden) {
			return true, fmt.Errorf("line %d: key outside [[arch.forbidden]]", lineNum)
		}
		return true, applyArchForbiddenKey(&cfg.Arch.Forbidden[st.curArchForbidden], key, val, lineNum)
	case "arch.layer":
		if st.curArchLayer < 0 || st.curArchLayer >= len(cfg.Arch.Layers) {
			return true, fmt.Errorf("line %d: key outside [[arch.layer]]", lineNum)
		}
		return true, applyArchLayerKey(&cfg.Arch.Layers[st.curArchLayer], key, val, lineNum)
	case "arch.isolation":
		if st.curArchIsolation < 0 || st.curArchIsolation >= len(cfg.Arch.Isolation) {
			return true, fmt.Errorf("line %d: key outside [[arch.isolation]]", lineNum)
		}
		return true, applyArchIsolationKey(&cfg.Arch.Isolation[st.curArchIsolation], key, val, lineNum)
	case "baseline":
		return true, applyBaselineKey(cfg, key, val, lineNum)
	case "secrets.rule":
		if st.curSecretRule < 0 || st.curSecretRule >= len(cfg.Secrets.CustomRules) {
			return true, fmt.Errorf("line %d: key outside [[secrets.rule]]", lineNum)
		}
		return true, applySecretRuleKey(&cfg.Secrets.CustomRules[st.curSecretRule], key, val, lineNum)
	case "binary_audit":
		return true, applyBinaryAuditKey(&cfg.BinaryAudit, key, val, lineNum)
	case "binary":
		if st.curBinary < 0 || st.curBinary >= len(cfg.BinaryAudit.Targets) {
			return true, fmt.Errorf("line %d: key outside [[binary]]", lineNum)
		}
		return true, applyBinaryTargetKey(&cfg.BinaryAudit.Targets[st.curBinary], key, val, lineNum)
	case "gate.external":
		if st.curExternalGate < 0 || st.curExternalGate >= len(cfg.ExternalGates) {
			return true, fmt.Errorf("line %d: key outside [[gate.external]]", lineNum)
		}
		return true, applyExternalGateKey(&cfg.ExternalGates[st.curExternalGate], key, val, lineNum)
	default:
		return false, nil
	}
}

func applyGitKey(g *gitguard.Config, key, val string, lineNum int) error {
	switch key {
	case "protected_branches":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: git.protected_branches: %w", lineNum, err)
		}
		g.ProtectedBranches = arr
	case "allowed_branch_pattern":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: git.allowed_branch_pattern: %w", lineNum, err)
		}
		g.AllowedBranchPattern = s
	case "protected_path_patterns":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: git.protected_path_patterns: %w", lineNum, err)
		}
		g.ProtectedPathPatterns = arr
	case "min_reason_length":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: git.min_reason_length: %w", lineNum, err)
		}
		g.MinReasonLength = n
	case "placeholder_reasons":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: git.placeholder_reasons: %w", lineNum, err)
		}
		g.PlaceholderReasons = arr
	case "require_stamp":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: git.require_stamp: %w", lineNum, err)
		}
		g.RequireStamp = b
	case "stamp_max_age_sec":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: git.stamp_max_age_sec: %w", lineNum, err)
		}
		g.StampMaxAgeSec = n
	case "redact_patterns":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: git.redact_patterns: %w", lineNum, err)
		}
		g.RedactPatterns = arr
	case "log_archive_dir":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: git.log_archive_dir: %w", lineNum, err)
		}
		g.LogArchiveDir = s
	default:
		return fmt.Errorf("line %d: unknown [git] key %q", lineNum, key)
	}
	return nil
}

func applyLineGuardKey(lg *lineguard.Config, key, val string, lineNum int) error {
	switch key {
	case "max_lines":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: lineguard.max_lines: %w", lineNum, err)
		}
		lg.MaxLines = n
	case "extensions":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: lineguard.extensions: %w", lineNum, err)
		}
		lg.Extensions = arr
	case "exclude_paths":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: lineguard.exclude_paths: %w", lineNum, err)
		}
		lg.ExcludePaths = arr
	case "skip_generated":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: lineguard.skip_generated: %w", lineNum, err)
		}
		lg.SkipGenerated = b
	default:
		return fmt.Errorf("line %d: unknown [lineguard] key %q", lineNum, key)
	}
	return nil
}

func applyLineGuardOverrideKey(ov *lineguard.Override, key, val string, lineNum int) error {
	switch key {
	case "pattern", "path":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: lineguard.override.%s: %w", lineNum, key, err)
		}
		ov.Pattern = s
	case "max_lines":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: lineguard.override.max_lines: %w", lineNum, err)
		}
		ov.MaxLines = n
	default:
		return fmt.Errorf("line %d: unknown [[lineguard.override]] key %q", lineNum, key)
	}
	return nil
}

func applySecretsKey(sc *secretscan.Config, key, val string, lineNum int) error {
	switch key {
	case "disable_builtins":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: secrets.disable_builtins: %w", lineNum, err)
		}
		sc.DisableBuiltins = b
	case "disabled_rules":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: secrets.disabled_rules: %w", lineNum, err)
		}
		sc.DisabledRuleIDs = arr
	case "allowlist_paths":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: secrets.allowlist_paths: %w", lineNum, err)
		}
		sc.AllowlistPaths = arr
	case "max_file_size_bytes":
		n, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
		if err != nil {
			return fmt.Errorf("line %d: secrets.max_file_size_bytes: %w", lineNum, err)
		}
		sc.MaxFileSizeBytes = n
	default:
		return fmt.Errorf("line %d: unknown [secrets] key %q", lineNum, key)
	}
	return nil
}

func applySecretRuleKey(r *secretscan.CustomRule, key, val string, lineNum int) error {
	switch key {
	case "id":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: secrets.rule.id: %w", lineNum, err)
		}
		r.ID = s
	case "description":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: secrets.rule.description: %w", lineNum, err)
		}
		r.Description = s
	case "pattern":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: secrets.rule.pattern: %w", lineNum, err)
		}
		r.Pattern = s
	case "severity":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: secrets.rule.severity: %w", lineNum, err)
		}
		r.Severity = report.Severity(strings.ToLower(s))
	default:
		return fmt.Errorf("line %d: unknown [[secrets.rule]] key %q", lineNum, key)
	}
	return nil
}

func applyArchKey(a *archcheck.ArchRules, key, val string, lineNum int) error {
	switch key {
	case "check_cycles":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: arch.check_cycles: %w", lineNum, err)
		}
		a.CheckCycles = b
	case "forbid_replace":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: arch.forbid_replace: %w", lineNum, err)
		}
		a.ForbidReplace = b
	case "allowed_replaces":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: arch.allowed_replaces: %w", lineNum, err)
		}
		a.AllowedReplaces = arr
	default:
		return fmt.Errorf("line %d: unknown [arch] key %q", lineNum, key)
	}
	return nil
}

func applyArchForbiddenKey(r *archcheck.ForbiddenRule, key, val string, lineNum int) error {
	switch key {
	case "name":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: arch.forbidden.name: %w", lineNum, err)
		}
		r.Name = s
	case "from":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: arch.forbidden.from: %w", lineNum, err)
		}
		r.From = arr
	case "import":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: arch.forbidden.import: %w", lineNum, err)
		}
		r.Import = arr
	case "exceptions":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: arch.forbidden.exceptions: %w", lineNum, err)
		}
		r.Exceptions = arr
	case "reason":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: arch.forbidden.reason: %w", lineNum, err)
		}
		r.Reason = s
	default:
		return fmt.Errorf("line %d: unknown [[arch.forbidden]] key %q", lineNum, key)
	}
	return nil
}

func applyArchLayerKey(l *archcheck.Layer, key, val string, lineNum int) error {
	switch key {
	case "name":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: arch.layer.name: %w", lineNum, err)
		}
		l.Name = s
	case "patterns":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: arch.layer.patterns: %w", lineNum, err)
		}
		l.Patterns = arr
	case "allow_layers":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: arch.layer.allow_layers: %w", lineNum, err)
		}
		l.AllowLayers = arr
	default:
		return fmt.Errorf("line %d: unknown [[arch.layer]] key %q", lineNum, key)
	}
	return nil
}

func applyArchIsolationKey(iso *archcheck.IsolationRule, key, val string, lineNum int) error {
	switch key {
	case "name":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: arch.isolation.name: %w", lineNum, err)
		}
		iso.Name = s
	case "restricted_imports":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: arch.isolation.restricted_imports: %w", lineNum, err)
		}
		iso.RestrictedImports = arr
	case "allowed_importers":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: arch.isolation.allowed_importers: %w", lineNum, err)
		}
		iso.AllowedImporters = arr
	case "reason":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: arch.isolation.reason: %w", lineNum, err)
		}
		iso.Reason = s
	default:
		return fmt.Errorf("line %d: unknown [[arch.isolation]] key %q", lineNum, key)
	}
	return nil
}

func applyBaselineKey(cfg *Config, key, val string, lineNum int) error {
	switch key {
	case "file", "path":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: baseline.%s: %w", lineNum, key, err)
		}
		cfg.Baseline = s
	case "ratchet":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: baseline.ratchet: %w", lineNum, err)
		}
		cfg.BaselineRatchet = b
	default:
		return fmt.Errorf("line %d: unknown [baseline] key %q", lineNum, key)
	}
	return nil
}

func applyBinaryAuditKey(ba *elfcheck.Config, key, val string, lineNum int) error {
	switch key {
	case "timeout_sec":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: binary_audit.timeout_sec: %w", lineNum, err)
		}
		ba.TimeoutSec = n
	default:
		return fmt.Errorf("line %d: unknown [binary_audit] key %q", lineNum, key)
	}
	return nil
}

func applyBinaryTargetKey(t *elfcheck.Target, key, val string, lineNum int) error {
	switch key {
	case "name":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: binary.name: %w", lineNum, err)
		}
		t.Name = s
	case "pkg":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: binary.pkg: %w", lineNum, err)
		}
		t.Pkg = s
	case "trimpath":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: binary.trimpath: %w", lineNum, err)
		}
		t.Trimpath = b
	case "cgo_enabled":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: binary.cgo_enabled: %w", lineNum, err)
		}
		t.CGOEnabled = boolPtr(b)
	case "ldflags":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: binary.ldflags: %w", lineNum, err)
		}
		t.LDFlags = s
	case "tags":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: binary.tags: %w", lineNum, err)
		}
		t.Tags = arr
	case "required_strings":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: binary.required_strings: %w", lineNum, err)
		}
		t.RequiredStrings = arr
	case "forbidden_strings":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: binary.forbidden_strings: %w", lineNum, err)
		}
		t.ForbiddenStrings = arr
	case "forbidden_regexes":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: binary.forbidden_regexes: %w", lineNum, err)
		}
		t.ForbiddenRegexes = arr
	case "check_home_path":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: binary.check_home_path: %w", lineNum, err)
		}
		t.CheckHomePath = b
	default:
		return fmt.Errorf("line %d: unknown [[binary]] key %q", lineNum, key)
	}
	return nil
}

func applyExternalGateKey(g *extgate.ExternalGate, key, val string, lineNum int) error {
	switch key {
	case "name":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: gate.external.name: %w", lineNum, err)
		}
		g.Name = s
	case "command":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: gate.external.command: %w", lineNum, err)
		}
		g.Command = s
	case "args":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: gate.external.args: %w", lineNum, err)
		}
		g.Args = arr
	case "path_regex":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: gate.external.path_regex: %w", lineNum, err)
		}
		g.PathRegex = s
	case "modes":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: gate.external.modes: %w", lineNum, err)
		}
		g.Modes = arr
	case "timeout_sec":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: gate.external.timeout_sec: %w", lineNum, err)
		}
		g.TimeoutSec = n
	default:
		return fmt.Errorf("line %d: unknown [[gate.external]] key %q", lineNum, key)
	}
	return nil
}
