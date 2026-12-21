package sub

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"
)

func TestPerGroupSubscriptionTemplates(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "test.db")); err != nil {
		t.Fatal(err)
	}
	db := database.GetDB()
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	// External subscription carrying a node named "VipOnlyGroup" to verify
	// clashTakenNames uses the resolved per-group template rather than the
	// global template alone.
	extServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("socks://203.0.113.9:1080#VipOnlyGroup\n"))
	}))
	t.Cleanup(extServer.Close)

	inbounds := []model.Inbound{
		{
			Type: "vless", Tag: "base-in", Enable: true, Addrs: json.RawMessage(`[]`),
			OutJson: json.RawMessage(`{"type":"vless","tag":"base-in","server":"192.0.2.1","server_port":443}`),
		},
		{
			Type: "vless", Tag: "res-in", Enable: true, Addrs: json.RawMessage(`[]`),
			OutJson: json.RawMessage(`{"type":"vless","tag":"res-in","server":"192.0.2.2","server_port":443}`),
		},
	}
	if err := db.Create(&inbounds).Error; err != nil {
		t.Fatal(err)
	}

	globalClash := `mode: rule
proxy-groups:
  - name: StandardGroup
    type: select
    proxies:
      - base-in
rules:
  - MATCH,StandardGroup
`
	vipClash := `mode: rule
proxy-groups:
  - name: VipOnlyGroup
    type: select
    proxies:
      - res-in
      - base-in
rules:
  - MATCH,VipOnlyGroup
`
	clashGroups, _ := json.Marshal(map[string]string{
		"vip": vipClash,
		"家宽组": vipClash,
	})

	globalJson := `{"final":"proxy","rules":[{"domain_suffix":["example.org"],"outbound":"proxy"}]}`
	vipJson := `{"final":"direct","rules":[{"domain_suffix":["vip.example"],"outbound":"proxy"}]}`
	jsonGroups, _ := json.Marshal(map[string]string{"vip": vipJson})

	settings := []model.Setting{
		{Key: "subClashExt", Value: globalClash},
		{Key: "subClashExtGroups", Value: string(clashGroups)},
		{Key: "subClashNoDefGrp", Value: "true"},
		{Key: "subJsonExt", Value: globalJson},
		{Key: "subJsonExtGroups", Value: string(jsonGroups)},
	}
	if err := db.Create(&settings).Error; err != nil {
		t.Fatal(err)
	}

	linksJSON, _ := json.Marshal([]map[string]string{{"type": "sub", "uri": extServer.URL}})
	clients := []model.Client{
		{
			Name:     "alice",
			Group:    "vip",
			Enable:   true,
			Config:   json.RawMessage(`{"vless":{"uuid":"11111111-1111-1111-1111-111111111111"}}`),
			Inbounds: json.RawMessage(`[1,2]`),
			Links:    linksJSON,
		},
		{
			Name:     "bob",
			Group:    "unmapped-group",
			Enable:   true,
			Config:   json.RawMessage(`{"vless":{"uuid":"22222222-2222-2222-2222-222222222222"}}`),
			Inbounds: json.RawMessage(`[1]`),
		},
		{
			Name:     "carol",
			Group:    "",
			Enable:   true,
			Config:   json.RawMessage(`{"vless":{"uuid":"33333333-3333-3333-3333-333333333333"}}`),
			Inbounds: json.RawMessage(`[1]`),
		},
		{
			Name:     "dave",
			Group:    " 家宽组 ",
			Enable:   true,
			Config:   json.RawMessage(`{"vless":{"uuid":"44444444-4444-4444-4444-444444444444"}}`),
			Inbounds: json.RawMessage(`[1,2]`),
		},
	}
	if err := db.Create(&clients).Error; err != nil {
		t.Fatal(err)
	}

	clashSvc := ClashService{}

	// 1. VIP client gets vipClash, and external node colliding with VipOnlyGroup is renamed.
	aliceYAML, _, err := clashSvc.GetClash("alice")
	if err != nil {
		t.Fatalf("GetClash(alice): %v", err)
	}
	var aliceDoc map[string]interface{}
	if err := yaml.Unmarshal([]byte(*aliceYAML), &aliceDoc); err != nil {
		t.Fatalf("unmarshal alice Clash YAML: %v", err)
	}
	aliceGroups := proxyGroupList(aliceDoc["proxy-groups"])
	if len(aliceGroups) != 1 || aliceGroups[0]["name"] != "VipOnlyGroup" {
		t.Fatalf("alice got groups %v, want only VipOnlyGroup", aliceGroups)
	}
	var aliceProxyNames []string
	for _, p := range proxyGroupList(aliceDoc["proxies"]) {
		if n, ok := p["name"].(string); ok {
			aliceProxyNames = append(aliceProxyNames, n)
		}
	}
	foundRenamed := false
	for _, n := range aliceProxyNames {
		if n == "VipOnlyGroup" {
			t.Fatalf("external node collided with per-group Clash template group name 'VipOnlyGroup': %v", aliceProxyNames)
		}
		if n == "VipOnlyGroup-2" {
			foundRenamed = true
		}
	}
	if !foundRenamed {
		t.Fatalf("expected colliding external node to be renamed to VipOnlyGroup-2, got %v", aliceProxyNames)
	}

	// 2. Ungrouped client ("") uses global subClashExt; unmapped non-empty group fails closed.
	carolYAML, _, err := clashSvc.GetClash("carol")
	if err != nil {
		t.Fatalf("GetClash(carol): %v", err)
	}
	var carolDoc map[string]interface{}
	if err := yaml.Unmarshal([]byte(*carolYAML), &carolDoc); err != nil {
		t.Fatalf("unmarshal carol Clash YAML: %v", err)
	}
	if groups := proxyGroupList(carolDoc["proxy-groups"]); len(groups) != 1 || groups[0]["name"] != "StandardGroup" {
		t.Fatalf("carol got groups %v, want StandardGroup", groups)
	}
	if _, _, err := clashSvc.GetClash("bob"); err == nil {
		t.Fatal("GetClash(bob) with unmapped non-empty group succeeded, want fail-closed error")
	}

	// 2b. Unicode group name with surrounding whitespace resolves to its override.
	daveYAML, _, err := clashSvc.GetClash("dave")
	if err != nil {
		t.Fatalf("GetClash(dave): %v", err)
	}
	var daveDoc map[string]interface{}
	if err := yaml.Unmarshal([]byte(*daveYAML), &daveDoc); err != nil {
		t.Fatalf("unmarshal dave Clash YAML: %v", err)
	}
	if groups := proxyGroupList(daveDoc["proxy-groups"]); len(groups) != 1 || groups[0]["name"] != "VipOnlyGroup" {
		t.Fatalf("dave got groups %v, want VipOnlyGroup", groups)
	}

	// 3. Sing-Box JSON subscription respects subJsonExtGroups, fails closed on
	// unmapped non-empty groups, and uses global subJsonExt for ungrouped clients.
	jsonSvc := JsonService{}
	aliceJSON, _, err := jsonSvc.GetJson("alice", "")
	if err != nil {
		t.Fatalf("GetJson(alice): %v", err)
	}
	var aliceCfg map[string]interface{}
	if err := json.Unmarshal([]byte(*aliceJSON), &aliceCfg); err != nil {
		t.Fatal(err)
	}
	if route, _ := aliceCfg["route"].(map[string]interface{}); route["final"] != "direct" {
		t.Fatalf("alice JSON route.final = %v, want direct (from vip group template)", route["final"])
	}

	if _, _, err := jsonSvc.GetJson("bob", ""); err == nil {
		t.Fatal("GetJson(bob) with unmapped non-empty group succeeded, want fail-closed error")
	}

	carolJSON, _, err := jsonSvc.GetJson("carol", "")
	if err != nil {
		t.Fatalf("GetJson(carol): %v", err)
	}
	var carolCfg map[string]interface{}
	if err := json.Unmarshal([]byte(*carolJSON), &carolCfg); err != nil {
		t.Fatal(err)
	}
	if route, _ := carolCfg["route"].(map[string]interface{}); route["final"] != "proxy" {
		t.Fatalf("carol JSON route.final = %v, want proxy (from global template)", route["final"])
	}
}

// TestThreeTierSafetyInvariants verifies the production three-tier isolation
// invariants: residential (Claude-protected with REJECT sentinel), ungrouped
// standard (no Claude group / no residential nodes), and jp-only (external link
// only), plus HTTP 400 fail-closed behavior when group templates are wiped or
// corrupted.
func TestThreeTierSafetyInvariants(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "invariants.db")); err != nil {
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
			Type: "vless", Tag: "dc-node-1", Enable: true, Addrs: json.RawMessage(`[]`),
			OutJson: json.RawMessage(`{"type":"vless","tag":"dc-node-1","server":"192.0.2.10","server_port":443}`),
		},
		{
			Type: "vless", Tag: "dc-node-2", Enable: true, Addrs: json.RawMessage(`[]`),
			OutJson: json.RawMessage(`{"type":"vless","tag":"dc-node-2","server":"192.0.2.11","server_port":443}`),
		},
		{
			Type: "vless", Tag: "res-node-1", Enable: true, Addrs: json.RawMessage(`[]`),
			OutJson: json.RawMessage(`{"type":"vless","tag":"res-node-1","server":"192.0.2.20","server_port":443}`),
		},
		{
			Type: "vless", Tag: "res-node-2", Enable: true, Addrs: json.RawMessage(`[]`),
			OutJson: json.RawMessage(`{"type":"vless","tag":"res-node-2","server":"192.0.2.21","server_port":443}`),
		},
	}
	if err := db.Create(&inbounds).Error; err != nil {
		t.Fatal(err)
	}

	standardClash := `mode: rule
proxy-groups:
  - name: Overseas
    type: select
    proxies:
      - dc-node-1
      - dc-node-2
rules:
  - DOMAIN-SUFFIX,anthropic.com,Overseas
  - MATCH,Overseas
`
	residentialClash := `mode: rule
proxy-groups:
  - name: ProtectedAI
    type: select
    proxies:
      - res-node-1
      - res-node-2
      - REJECT
  - name: Overseas
    type: select
    proxies:
      - dc-node-1
      - dc-node-2
rules:
  - DOMAIN-SUFFIX,anthropic.com,ProtectedAI
  - DOMAIN-SUFFIX,claude.ai,ProtectedAI
  - IP-CIDR,160.79.104.0/21,ProtectedAI,no-resolve
  - IP-CIDR,153.61.224.0/22,ProtectedAI,no-resolve
  - MATCH,Overseas
`
	jpOnlyClash := `mode: rule
proxy-groups:
  - name: JapanOnly
    type: select
    proxies:
      - jp-direct-node
rules:
  - MATCH,JapanOnly
`
	clashGroups, _ := json.Marshal(map[string]string{
		"residential": residentialClash,
		"jp-only":     jpOnlyClash,
	})

	settings := []model.Setting{
		{Key: "subClashExt", Value: standardClash},
		{Key: "subClashExtGroups", Value: string(clashGroups)},
		{Key: "subClashNoDefGrp", Value: "true"},
	}
	if err := db.Create(&settings).Error; err != nil {
		t.Fatal(err)
	}

	jpLink, _ := json.Marshal([]map[string]string{
		{"type": "external", "uri": "socks://198.51.100.7:1080#jp-direct-node"},
	})
	clients := []model.Client{
		{
			Name:     "res-full",
			Group:    "residential",
			Enable:   true,
			Config:   json.RawMessage(`{"vless":{"uuid":"10000000-0000-0000-0000-000000000001"}}`),
			Inbounds: json.RawMessage(`[1,2,3,4]`),
		},
		{
			Name:     "res-one",
			Group:    "residential",
			Enable:   true,
			Config:   json.RawMessage(`{"vless":{"uuid":"10000000-0000-0000-0000-000000000002"}}`),
			Inbounds: json.RawMessage(`[1,2,4]`),
		},
		{
			Name:     "res-none",
			Group:    "residential",
			Enable:   true,
			Config:   json.RawMessage(`{"vless":{"uuid":"10000000-0000-0000-0000-000000000003"}}`),
			Inbounds: json.RawMessage(`[1,2]`),
		},
		{
			Name:     "std-user",
			Group:    "",
			Enable:   true,
			Config:   json.RawMessage(`{"vless":{"uuid":"10000000-0000-0000-0000-000000000004"}}`),
			Inbounds: json.RawMessage(`[1,2]`),
		},
		{
			Name:     "jp-user",
			Group:    "jp-only",
			Enable:   true,
			Config:   json.RawMessage(`{"vless":{"uuid":"10000000-0000-0000-0000-000000000005"}}`),
			Inbounds: json.RawMessage(`[]`),
			Links:    jpLink,
		},
	}
	if err := db.Create(&clients).Error; err != nil {
		t.Fatal(err)
	}

	clashSvc := ClashService{}

	parseClash := func(t *testing.T, subID string) (map[string][]string, []string, []string) {
		t.Helper()
		raw, _, err := clashSvc.GetClash(subID)
		if err != nil {
			t.Fatalf("GetClash(%s): %v", subID, err)
		}
		var doc struct {
			Proxies []map[string]interface{} `yaml:"proxies"`
			Groups  []map[string]interface{} `yaml:"proxy-groups"`
			Rules   []string                 `yaml:"rules"`
		}
		if err := yaml.Unmarshal([]byte(*raw), &doc); err != nil {
			t.Fatalf("unmarshal %s: %v", subID, err)
		}
		groups := make(map[string][]string, len(doc.Groups))
		for _, g := range doc.Groups {
			name, _ := g["name"].(string)
			groups[name] = proxyNames(g["proxies"])
		}
		var pNames []string
		for _, p := range doc.Proxies {
			if n, ok := p["name"].(string); ok {
				pNames = append(pNames, n)
			}
		}
		return groups, pNames, doc.Rules
	}

	wantProtectedRules := []string{
		"DOMAIN-SUFFIX,anthropic.com,ProtectedAI",
		"DOMAIN-SUFFIX,claude.ai,ProtectedAI",
		"IP-CIDR,160.79.104.0/21,ProtectedAI,no-resolve",
		"IP-CIDR,153.61.224.0/22,ProtectedAI,no-resolve",
		"MATCH,Overseas",
	}

	// 1. Full residential user: ProtectedAI has both residential nodes + REJECT, no DC nodes, rules intact.
	groups, _, rules := parseClash(t, "res-full")
	wantFull := []string{"res-node-1", "res-node-2", "REJECT"}
	if !reflect.DeepEqual(groups["ProtectedAI"], wantFull) {
		t.Fatalf("res-full ProtectedAI = %v, want %v", groups["ProtectedAI"], wantFull)
	}
	if !reflect.DeepEqual(rules, wantProtectedRules) {
		t.Fatalf("res-full rules = %v, want %v", rules, wantProtectedRules)
	}

	// 1b. Degraded residential user (only 1 residential inbound left + 2 DC inbounds):
	// v1.6.12 drops the missing residential proxy, keeps the surviving residential node + REJECT,
	// never adds DC proxies or DIRECT, and keeps all ProtectedAI rules intact.
	oneGroups, _, oneRules := parseClash(t, "res-one")
	wantOne := []string{"res-node-2", "REJECT"}
	if !reflect.DeepEqual(oneGroups["ProtectedAI"], wantOne) {
		t.Fatalf("res-one ProtectedAI = %v, want %v", oneGroups["ProtectedAI"], wantOne)
	}
	if !reflect.DeepEqual(oneRules, wantProtectedRules) {
		t.Fatalf("res-one rules = %v, want %v", oneRules, wantProtectedRules)
	}

	// 1c. Total residential loss (0 residential inbounds + 2 DC inbounds):
	// With the REJECT sentinel in the template, v1.6.12 keeps ["REJECT"] so the
	// empty-group backfill (which would otherwise inject DC proxies or DIRECT) is unreachable.
	noneGroups, _, noneRules := parseClash(t, "res-none")
	wantNone := []string{"REJECT"}
	if !reflect.DeepEqual(noneGroups["ProtectedAI"], wantNone) {
		t.Fatalf("res-none ProtectedAI = %v, want %v", noneGroups["ProtectedAI"], wantNone)
	}
	if !reflect.DeepEqual(noneRules, wantProtectedRules) {
		t.Fatalf("res-none rules = %v, want %v", noneRules, wantProtectedRules)
	}

	// 2. Standard (ungrouped) user: no ProtectedAI group and no residential proxies.
	stdGroups, stdProxies, _ := parseClash(t, "std-user")
	if _, hasProtected := stdGroups["ProtectedAI"]; hasProtected {
		t.Fatalf("std-user unexpectedly received ProtectedAI group: %v", stdGroups)
	}
	for _, p := range stdProxies {
		if p == "res-node-1" || p == "res-node-2" {
			t.Fatalf("std-user unexpectedly received residential proxy %q", p)
		}
	}

	// 3. jp-only user: zero DC/residential proxies, only jp-direct-node.
	jpGroups, jpProxies, _ := parseClash(t, "jp-user")
	if !reflect.DeepEqual(jpProxies, []string{"jp-direct-node"}) {
		t.Fatalf("jp-user proxies = %v, want [jp-direct-node]", jpProxies)
	}
	if !reflect.DeepEqual(jpGroups["JapanOnly"], []string{"jp-direct-node"}) {
		t.Fatalf("jp-user JapanOnly = %v, want [jp-direct-node]", jpGroups["JapanOnly"])
	}

	// 4. Verify HTTP handler returns 400 when subClashExtGroups is wiped (e.g. ResetSettings)
	// or corrupted in DB, while ungrouped standard user keeps getting 200.
	gin.SetMode(gin.TestMode)
	router := gin.New()
	NewSubHandler(router.Group("/sub"))

	if err := db.Model(&model.Setting{}).Where("key = ?", "subClashExtGroups").Update("value", "").Error; err != nil {
		t.Fatal(err)
	}
	for _, blocked := range []string{"res-full", "jp-user"} {
		req := httptest.NewRequest(http.MethodGet, "/sub/"+blocked+"?format=clash", nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET /sub/%s after wiping subClashExtGroups = HTTP %d, want 400", blocked, rec.Code)
		}
	}
	reqStd := httptest.NewRequest(http.MethodGet, "/sub/std-user?format=clash", nil)
	recStd := httptest.NewRecorder()
	router.ServeHTTP(recStd, reqStd)
	if recStd.Code != http.StatusOK {
		t.Fatalf("GET /sub/std-user after wiping subClashExtGroups = HTTP %d, want 200", recStd.Code)
	}

	// Also verify JSON endpoint fails closed with HTTP 400 for residential client when no JSON group map exists.
	reqJson := httptest.NewRequest(http.MethodGet, "/sub/res-full?format=json", nil)
	recJson := httptest.NewRecorder()
	router.ServeHTTP(recJson, reqJson)
	if recJson.Code != http.StatusBadRequest {
		t.Fatalf("GET /sub/res-full?format=json without subJsonExtGroups = HTTP %d, want 400", recJson.Code)
	}
}
