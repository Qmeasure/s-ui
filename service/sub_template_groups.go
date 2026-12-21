package service

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"

	"github.com/alireza0/s-ui/logger"
	"gopkg.in/yaml.v3"
)

const (
	// maxGroupTemplates caps the number of distinct per-group overrides so an
	// accidental bulk paste cannot bloat the settings row or subscription path.
	maxGroupTemplates = 200
	// maxGroupTemplateBytes caps each individual group template at 512 KiB.
	maxGroupTemplateBytes = 512 * 1024
	// maxGroupMapBytes caps the serialized settings value as a whole at 4 MiB.
	maxGroupMapBytes = 4 * 1024 * 1024
)

type cachedGroupTemplates struct {
	raw      string
	parseErr error
	valid    map[string]string
	invalid  map[string]error
}

var (
	groupTemplateCacheMu sync.RWMutex
	groupTemplateCache   = map[string]cachedGroupTemplates{}
)

// parseGroupTemplateMap decodes a JSON object mapping client.Group names to
// per-group subscription templates. Empty/whitespace input returns (nil, nil).
func parseGroupTemplateMap(raw string) (map[string]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}

	var decoded map[string]string
	dec := json.NewDecoder(strings.NewReader(trimmed))
	if err := dec.Decode(&decoded); err != nil {
		return nil, fmt.Errorf("expected a JSON object mapping group names to template strings: %w", err)
	}
	if decoded == nil {
		return nil, fmt.Errorf("expected a JSON object mapping group names to template strings, got null")
	}
	// Reject trailing tokens after the JSON object so accidental garbage is
	// caught on save rather than silently ignored.
	var extra interface{}
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing data after JSON object")
	}
	return decoded, nil
}

// normalizeGroupTemplateMap validates and canonicalizes a per-group template
// setting before it is written to the database.
//
// Keys are processed in sorted order so validation errors are deterministic.
// Group names are trimmed (and matched case-sensitively, mirroring
// client.Group); empty or colliding group names are rejected even when one of
// the colliding values is blank. Whitespace-only template values are omitted so
// clearing a group falls back cleanly to the global template. Every remaining
// template is trimmed and checked with validateTemplate so broken YAML/JSON is
// caught at save time rather than breaking client subscriptions later.
func normalizeGroupTemplateMap(settingKey, raw string, validateTemplate func(string) error) (string, error) {
	if len(raw) > maxGroupMapBytes {
		return "", fmt.Errorf("invalid %s: exceeds maximum size of %d bytes", settingKey, maxGroupMapBytes)
	}
	entries, err := parseGroupTemplateMap(raw)
	if err != nil {
		return "", fmt.Errorf("invalid %s: %w", settingKey, err)
	}
	if len(entries) == 0 {
		return "", nil
	}

	rawKeys := make([]string, 0, len(entries))
	for k := range entries {
		rawKeys = append(rawKeys, k)
	}
	sort.Strings(rawKeys)

	seen := make(map[string]struct{}, len(entries))
	cleaned := make(map[string]string, len(entries))
	for _, rawGroup := range rawKeys {
		group := strings.TrimSpace(rawGroup)
		if group == "" {
			return "", fmt.Errorf("invalid %s: group name cannot be empty", settingKey)
		}
		if _, dup := seen[group]; dup {
			return "", fmt.Errorf("invalid %s: duplicate group name %q", settingKey, group)
		}
		seen[group] = struct{}{}

		tmpl := strings.TrimSpace(entries[rawGroup])
		if tmpl == "" {
			continue
		}
		if len(tmpl) > maxGroupTemplateBytes {
			return "", fmt.Errorf("invalid %s template for group %q: exceeds %d bytes", settingKey, group, maxGroupTemplateBytes)
		}
		if err := validateTemplate(tmpl); err != nil {
			return "", fmt.Errorf("invalid %s template for group %q: %w", settingKey, group, err)
		}
		cleaned[group] = tmpl
	}

	if len(cleaned) > maxGroupTemplates {
		return "", fmt.Errorf("invalid %s: too many groups (%d > %d)", settingKey, len(cleaned), maxGroupTemplates)
	}
	if len(cleaned) == 0 {
		return "", nil
	}
	out, err := json.Marshal(cleaned)
	if err != nil {
		return "", err
	}
	if len(out) > maxGroupMapBytes {
		return "", fmt.Errorf("invalid %s: exceeds maximum size of %d bytes", settingKey, maxGroupMapBytes)
	}
	return string(out), nil
}

func validateClashTemplate(tmpl string) error {
	var parsed map[string]interface{}
	if err := yaml.Unmarshal([]byte(tmpl), &parsed); err != nil {
		return fmt.Errorf("invalid YAML: %w", err)
	}
	if parsed == nil {
		return fmt.Errorf("expected a YAML mapping")
	}
	return nil
}

func validateJsonTemplate(tmpl string) error {
	var parsed map[string]interface{}
	dec := json.NewDecoder(bytes.NewReader([]byte(tmpl)))
	if err := dec.Decode(&parsed); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if parsed == nil {
		return fmt.Errorf("expected a JSON object")
	}
	var extra interface{}
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("unexpected trailing data after JSON object")
	}
	return nil
}

// loadValidatedGroupTemplates returns a cached parse/validation snapshot for
// rawMap, re-parsing only when the stored string changes. Malformed maps or
// invalid per-group entries are recorded so lookups for non-empty client groups
// fail closed instead of silently falling back to the global template, while
// logging only once per distinct raw value.
func loadValidatedGroupTemplates(settingKey, rawMap string, validateTemplate func(string) error) cachedGroupTemplates {
	groupTemplateCacheMu.RLock()
	if entry, ok := groupTemplateCache[settingKey]; ok && entry.raw == rawMap {
		groupTemplateCacheMu.RUnlock()
		return entry
	}
	groupTemplateCacheMu.RUnlock()

	result := cachedGroupTemplates{
		raw:     rawMap,
		valid:   make(map[string]string),
		invalid: make(map[string]error),
	}
	entries, err := parseGroupTemplateMap(rawMap)
	if err != nil {
		result.parseErr = fmt.Errorf("invalid %s: %w", settingKey, err)
		logger.Warningf("sub: %v", result.parseErr)
	} else if len(entries) > 0 {
		rawKeys := make([]string, 0, len(entries))
		for k := range entries {
			rawKeys = append(rawKeys, k)
		}
		sort.Strings(rawKeys)
		seen := make(map[string]struct{}, len(entries))
		for _, k := range rawKeys {
			g := strings.TrimSpace(k)
			if g == "" {
				continue
			}
			if _, dup := seen[g]; dup {
				delete(result.valid, g)
				dupErr := fmt.Errorf("duplicate %s entry for group %q", settingKey, g)
				result.invalid[g] = dupErr
				logger.Warningf("sub: %v", dupErr)
				continue
			}
			seen[g] = struct{}{}

			tmpl := strings.TrimSpace(entries[k])
			if tmpl == "" {
				blankErr := fmt.Errorf("empty %s template for group %q", settingKey, g)
				result.invalid[g] = blankErr
				logger.Warningf("sub: %v", blankErr)
				continue
			}
			if err := validateTemplate(tmpl); err != nil {
				entryErr := fmt.Errorf("invalid %s template for group %q: %w", settingKey, g, err)
				result.invalid[g] = entryErr
				logger.Warningf("sub: %v", entryErr)
				continue
			}
			result.valid[g] = tmpl
		}
	}

	groupTemplateCacheMu.Lock()
	groupTemplateCache[settingKey] = result
	groupTemplateCacheMu.Unlock()
	return result
}

// lookupGroupTemplate returns the validated template configured for a non-empty
// client group (case-sensitive after trimming surrounding whitespace).
//
// Fail-closed invariant: once a client belongs to a non-empty group, it MUST
// resolve to a valid explicit template in rawMap. A missing, wiped, malformed,
// or unmapped group map returns an error rather than silently downgrading the
// client to the global template.
func lookupGroupTemplate(settingKey, rawMap, group string, validateTemplate func(string) error) (string, error) {
	g := strings.TrimSpace(group)
	if g == "" {
		return "", nil
	}
	if strings.TrimSpace(rawMap) == "" {
		return "", fmt.Errorf("no %s configured for client group %q", settingKey, g)
	}
	snap := loadValidatedGroupTemplates(settingKey, rawMap, validateTemplate)
	if snap.parseErr != nil {
		return "", snap.parseErr
	}
	if entryErr, bad := snap.invalid[g]; bad {
		return "", entryErr
	}
	tmpl, ok := snap.valid[g]
	if !ok {
		return "", fmt.Errorf("no %s template configured for client group %q", settingKey, g)
	}
	return tmpl, nil
}
