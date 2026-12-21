package cmd

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
)

func TestRunSubCheckOfflineAndAssertions(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "subcheck.db")); err != nil {
		t.Fatal(err)
	}
	db := database.GetDB()
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	inbounds := []model.Inbound{
		{
			Type: "vless", Tag: "dc-1", Enable: true, Addrs: json.RawMessage(`[]`),
			OutJson: json.RawMessage(`{"type":"vless","tag":"dc-1","server":"192.0.2.1","server_port":443}`),
		},
		{
			Type: "vless", Tag: "res-1", Enable: true, Addrs: json.RawMessage(`[]`),
			OutJson: json.RawMessage(`{"type":"vless","tag":"res-1","server":"192.0.2.2","server_port":443}`),
		},
	}
	if err := db.Create(&inbounds).Error; err != nil {
		t.Fatal(err)
	}

	stdTpl := "mode: rule\nproxy-groups:\n  - name: Main\n    type: select\n    proxies:\n      - dc-1\nrules:\n  - MATCH,Main\n"
	resTpl := "mode: rule\nproxy-groups:\n  - name: Protected\n    type: select\n    proxies:\n      - res-1\n      - REJECT\n  - name: Main\n    type: select\n    proxies:\n      - dc-1\nrules:\n  - DOMAIN-SUFFIX,example.com,Protected\n  - MATCH,Main\n"
	groupMap, _ := json.Marshal(map[string]string{"residential": resTpl})
	settings := []model.Setting{
		{Key: "subClashExt", Value: stdTpl},
		{Key: "subClashExtGroups", Value: string(groupMap)},
		{Key: "subClashNoDefGrp", Value: "true"},
	}
	if err := db.Create(&settings).Error; err != nil {
		t.Fatal(err)
	}

	clients := []model.Client{
		{
			Name:     "secret-sub-id-res",
			Desc:     "private-desc-res",
			Group:    "residential",
			Enable:   true,
			Config:   json.RawMessage(`{"vless":{"uuid":"11111111-1111-1111-1111-111111111111"}}`),
			Inbounds: json.RawMessage(`[1,2]`),
		},
		{
			Name:     "secret-sub-id-std",
			Desc:     "private-desc-std",
			Group:    "",
			Enable:   true,
			Config:   json.RawMessage(`{"vless":{"uuid":"22222222-2222-2222-2222-222222222222"}}`),
			Inbounds: json.RawMessage(`[1]`),
		},
		{
			Name:     "secret-sub-id-disabled",
			Desc:     "private-desc-disabled",
			Group:    "missing-group",
			Enable:   false,
			Config:   json.RawMessage(`{"vless":{"uuid":"33333333-3333-3333-3333-333333333333"}}`),
			Inbounds: json.RawMessage(`[1]`),
		},
	}
	if err := db.Create(&clients).Error; err != nil {
		t.Fatal(err)
	}

	allowRule, err := parseGroupAllowAssertion("residential:Protected=res-1|REJECT:1")
	if err != nil {
		t.Fatal(err)
	}
	forbidRule, err := parseGroupForbidAssertion(":Protected")
	if err != nil {
		t.Fatal(err)
	}

	opts := subCheckOptions{
		WantedGroups:   []string{"Protected"},
		ShowProxies:    false,
		ShowDesc:       false,
		RequireClients: true,
		Assertions:     []groupAllowAssertion{allowRule},
		Forbids:        []groupForbidAssertion{forbidRule},
	}

	reports, globalErrs, ok := runSubCheck(opts)
	if !ok || len(globalErrs) > 0 {
		t.Fatalf("expected all enabled clients OK, got reports=%+v globalErrs=%v", reports, globalErrs)
	}
	if len(reports) != 2 {
		t.Fatalf("expected 2 enabled client reports, got %d", len(reports))
	}

	var buf bytes.Buffer
	if err := writeSubCheckReport(&buf, reports, globalErrs, false); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	// Default output must never leak secret client.Name, Desc, UUID, or server IPs.
	for _, forbidden := range []string{"secret-sub-id", "private-desc", "11111111-1111", "192.0.2."} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("subcheck report leaked sensitive string %q:\n%s", forbidden, out)
		}
	}
	if !strings.Contains(out, "Protected:[res-1 REJECT]") {
		t.Fatalf("expected Protected members in report, got:\n%s", out)
	}

	// 1. Corrupt JSON in subClashExtGroups triggers logger.Warningf: must NOT panic and must fail closed.
	if err := db.Model(&model.Setting{}).Where("key = ?", "subClashExtGroups").Update("value", "{corrupt-json").Error; err != nil {
		t.Fatal(err)
	}
	corruptReports, _, corruptOK := runSubCheck(opts)
	if corruptOK || corruptReports[0].OK || !corruptReports[1].OK {
		t.Fatalf("corrupt subClashExtGroups should fail residential without panic, got ok=%v reports=%+v", corruptOK, corruptReports)
	}

	// 2. Restore valid map, then verify MATCH with unknown target is caught.
	badMatchTpl := "mode: rule\nproxy-groups:\n  - name: Protected\n    type: select\n    proxies:\n      - res-1\n      - REJECT\nrules:\n  - MATCH,GhostGroup\n"
	badMatchMap, _ := json.Marshal(map[string]string{"residential": badMatchTpl})
	if err := db.Model(&model.Setting{}).Where("key = ?", "subClashExtGroups").Update("value", string(badMatchMap)).Error; err != nil {
		t.Fatal(err)
	}
	matchReports, _, matchOK := runSubCheck(opts)
	if matchOK || len(matchReports[0].UnknownRules) == 0 {
		t.Fatalf("expected MATCH,GhostGroup to fail UnknownRules check, got ok=%v reports=%+v", matchOK, matchReports)
	}

	// 3. Degraded residential client (loses res-1 inbound -> Protected becomes [REJECT]) fails minNonReject=1 assertion.
	if err := db.Model(&model.Setting{}).Where("key = ?", "subClashExtGroups").Update("value", string(groupMap)).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&model.Client{}).Where("name = ?", "secret-sub-id-res").Update("inbounds", json.RawMessage(`[1]`)).Error; err != nil {
		t.Fatal(err)
	}
	degReports, degGlobalErrs, degOK := runSubCheck(opts)
	if degOK || len(degReports) != 2 || len(degReports[0].AssertionErrors) == 0 {
		t.Fatalf("expected REJECT-only degraded residential group to fail minNonReject=1 assertion, got ok=%v global=%v reports=%+v", degOK, degGlobalErrs, degReports)
	}

	// 4. Renamed client group (no clients match "residential") fails global assertion check.
	if err := db.Model(&model.Client{}).Where("name = ?", "secret-sub-id-res").Update("group", "").Error; err != nil {
		t.Fatal(err)
	}
	_, renamedErrs, renamedOK := runSubCheck(opts)
	if renamedOK || len(renamedErrs) == 0 {
		t.Fatalf("expected zero clients matching residential assertion to fail globally, got ok=%v errs=%v", renamedOK, renamedErrs)
	}
}
