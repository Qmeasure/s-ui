package service

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/alireza0/s-ui/database/model"
)

func TestSaveValidatesSubExtGroups(t *testing.T) {
	db := settingTestDB(t)
	s := &SettingService{}

	// Valid Clash per-group templates: whitespace around group keys is trimmed,
	// whitespace-only templates are dropped, and valid YAML mappings are kept.
	validClash, _ := json.Marshal(map[string]string{
		" vip ":  "  mode: rule\nrules:\n  - MATCH,Proxy\n  ",
		"empty":  "   \n\t ",
		"normal": "mode: global\n",
	})
	payload, _ := json.Marshal(map[string]string{"subClashExtGroups": string(validClash)})
	if err := s.Save(db, payload); err != nil {
		t.Fatalf("Save valid subClashExtGroups: %v", err)
	}

	raw, err := s.GetSubClashExtGroups()
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]string
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		t.Fatalf("stored subClashExtGroups is not valid JSON: %v", err)
	}
	if len(stored) != 2 {
		t.Fatalf("expected 2 cleaned groups, got %d (%v)", len(stored), stored)
	}
	if stored["vip"] != "mode: rule\nrules:\n  - MATCH,Proxy" {
		t.Fatalf("expected trimmed key & template for 'vip', got %q", stored["vip"])
	}
	if _, ok := stored["empty"]; ok {
		t.Fatalf("expected whitespace-only entry 'empty' to be dropped, got %v", stored)
	}

	// Clearing with "{}" or "" normalizes to "".
	for _, clearVal := range []string{"{}", "  ", ""} {
		p, _ := json.Marshal(map[string]string{"subClashExtGroups": clearVal})
		if err := s.Save(db, p); err != nil {
			t.Fatalf("Save(%q): %v", clearVal, err)
		}
		got, err := s.GetSubClashExtGroups()
		if err != nil {
			t.Fatal(err)
		}
		if got != "" {
			t.Fatalf("Save(%q) stored %q, want empty string", clearVal, got)
		}
	}

	// Valid JSON per-group templates (including explicit empty object "{}" override).
	validJson, _ := json.Marshal(map[string]string{
		"vip":      `{"final":"proxy","rules":[{"protocol":"dns","action":"hijack-dns"}]}`,
		"explicit": `{}`,
	})
	payload, _ = json.Marshal(map[string]string{"subJsonExtGroups": string(validJson)})
	if err := s.Save(db, payload); err != nil {
		t.Fatalf("Save valid subJsonExtGroups: %v", err)
	}

	// Oversized template must be rejected.
	oversized, _ := json.Marshal(map[string]string{
		"big": "mode: rule\n# " + strings.Repeat("a", maxGroupTemplateBytes+1),
	})
	pOversized, _ := json.Marshal(map[string]string{"subClashExtGroups": string(oversized)})
	if err := s.Save(db, pOversized); err == nil {
		t.Fatal("Save accepted oversized group template")
	}

	// Invalid payloads must be rejected on Save.
	badClash := []string{
		"not-json",
		"null",
		`["vip"]`,
		`{"vip": 123}`,
		`{"vip": "mode: rule"} trailing`,
		`{"": "mode: rule"}`,
		`{"   ": "mode: rule"}`,
		`{"vip": "mode: rule", " vip ": "mode: global"}`,
		`{"vip": "mode: rule", " vip ": ""}`, // duplicate even when one value is blank
		`{"vip": "# comment only"}`,
		`{"vip": "just a scalar string"}`,
		`{"vip": ":\n  - [unterminated"}`,
	}
	for _, bad := range badClash {
		// Repeat duplicate-with-blank check to verify deterministic rejection
		// regardless of Go map iteration order.
		iters := 1
		if strings.Contains(bad, `" vip ": ""`) {
			iters = 20
		}
		for i := 0; i < iters; i++ {
			p, _ := json.Marshal(map[string]string{"subClashExtGroups": bad})
			if err := s.Save(db, p); err == nil {
				t.Fatalf("Save accepted invalid subClashExtGroups %q on iteration %d", bad, i)
			}
		}
	}

	badJson := []string{
		"not-json",
		"null",
		`{"vip": "not-json"}`,
		`{"vip": "[]"}`,
		`{"vip": "null"}`,
		`{"vip": "{\"a\":1} trailing"}`,
		`{"": "{}"}`,
		`{"vip": "{}", " vip ": "{}"}`,
		`{"vip": "{}", " vip ": ""}`,
	}
	for _, bad := range badJson {
		p, _ := json.Marshal(map[string]string{"subJsonExtGroups": bad})
		if err := s.Save(db, p); err == nil {
			t.Errorf("Save accepted invalid subJsonExtGroups %q", bad)
		}
	}
}

func TestGetSubExtForGroupFailClosedAndCorruptData(t *testing.T) {
	db := settingTestDB(t)
	s := &SettingService{}

	globalClash := "mode: rule\nrules:\n  - MATCH,GlobalGroup"
	vipClash := "mode: rule\nrules:\n  - MATCH,VipGroup"
	clashMap, _ := json.Marshal(map[string]string{"vip": vipClash})

	globalJson := `{"final":"global-out"}`
	vipJson := `{"final":"vip-out"}`
	jsonMap, _ := json.Marshal(map[string]string{"vip": vipJson})

	payload, _ := json.Marshal(map[string]string{
		"subClashExt":       globalClash,
		"subClashExtGroups": string(clashMap),
		"subJsonExt":        globalJson,
		"subJsonExtGroups":  string(jsonMap),
	})
	if err := s.Save(db, payload); err != nil {
		t.Fatal(err)
	}

	// Matched group gets override; trimmed match works; matching is case-sensitive.
	for _, grp := range []string{"vip", " vip "} {
		got, err := s.GetSubClashExtForGroup(grp)
		if err != nil || got != vipClash {
			t.Fatalf("GetSubClashExtForGroup(%q) = (%q, %v), want %q", grp, got, err, vipClash)
		}
		gotJ, err := s.GetSubJsonExtForGroup(grp)
		if err != nil || gotJ != vipJson {
			t.Fatalf("GetSubJsonExtForGroup(%q) = (%q, %v), want %q", grp, gotJ, err, vipJson)
		}
	}

	// Ungrouped clients (empty or whitespace-only) use the global template.
	for _, grp := range []string{"", "   "} {
		got, err := s.GetSubClashExtForGroup(grp)
		if err != nil || got != globalClash {
			t.Fatalf("GetSubClashExtForGroup(%q) = (%q, %v), want global", grp, got, err)
		}
		gotJ, err := s.GetSubJsonExtForGroup(grp)
		if err != nil || gotJ != globalJson {
			t.Fatalf("GetSubJsonExtForGroup(%q) = (%q, %v), want global", grp, gotJ, err)
		}
	}

	// Unmapped or wrongly-cased non-empty groups fail closed (never silently downgrade to global).
	for _, grp := range []string{"standard", "VIP", "residential"} {
		if got, err := s.GetSubClashExtForGroup(grp); err == nil {
			t.Fatalf("GetSubClashExtForGroup(%q) succeeded with %q, want fail-closed error", grp, got)
		}
		if gotJ, err := s.GetSubJsonExtForGroup(grp); err == nil {
			t.Fatalf("GetSubJsonExtForGroup(%q) succeeded with %q, want fail-closed error", grp, gotJ)
		}
	}

	// Corrupt map JSON in DB fails closed for grouped clients while ungrouped clients still work.
	if err := db.Model(&model.Setting{}).Where("key = ?", "subClashExtGroups").Update("value", "{corrupt").Error; err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetSubClashExtForGroup("vip"); err == nil {
		t.Fatalf("corrupt subClashExtGroups should fail closed, got %q", got)
	}
	if got, err := s.GetSubClashExtForGroup(""); err != nil || got != globalClash {
		t.Fatalf("ungrouped client should still get global template, got (%q, %v)", got, err)
	}

	// Corrupt template string inside a valid JSON map fails closed for that group.
	badInnerJson, _ := json.Marshal(map[string]string{"vip": "{not-valid-json", "ok": `{"final":"direct"}`})
	if err := db.Model(&model.Setting{}).Where("key = ?", "subJsonExtGroups").Update("value", string(badInnerJson)).Error; err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetSubJsonExtForGroup("vip"); err == nil {
		t.Fatalf("corrupt per-group JSON template should fail closed, got %q", got)
	}
	if got, err := s.GetSubJsonExtForGroup("ok"); err != nil || got != `{"final":"direct"}` {
		t.Fatalf("healthy sibling group 'ok' should still resolve, got (%q, %v)", got, err)
	}

	// Duplicate trimmed keys or blank entries written directly to DB fail closed for that group.
	dupClash := `{"vip":"mode: rule"," vip ":"mode: global"}`
	if err := db.Model(&model.Setting{}).Where("key = ?", "subClashExtGroups").Update("value", dupClash).Error; err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetSubClashExtForGroup("vip"); err == nil {
		t.Fatalf("duplicate trimmed group key in DB should fail closed, got %q", got)
	}

	// Missing/wiped rows (e.g., after ResetSettings or restoring older DB) fail closed for grouped clients.
	if err := db.Where("key IN ?", []string{"subClashExtGroups", "subJsonExtGroups"}).Delete(&model.Setting{}).Error; err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetSubClashExtForGroup("vip"); err == nil {
		t.Fatalf("wiped subClashExtGroups should fail closed for grouped client, got %q", got)
	}
	if got, err := s.GetSubJsonExtForGroup("vip"); err == nil {
		t.Fatalf("wiped subJsonExtGroups should fail closed for grouped client, got %q", got)
	}
	if got, err := s.GetSubClashExtForGroup(""); err != nil || got != globalClash {
		t.Fatalf("ungrouped client should still get global template after wipe, got (%q, %v)", got, err)
	}
}
