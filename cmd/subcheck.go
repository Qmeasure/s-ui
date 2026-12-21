package cmd

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/alireza0/s-ui/config"
	"github.com/alireza0/s-ui/database"
	"github.com/alireza0/s-ui/database/model"
	"github.com/alireza0/s-ui/logger"
	"github.com/alireza0/s-ui/sub"
	"github.com/op/go-logging"
	"gopkg.in/yaml.v3"
)

type subCheckClientReport struct {
	ID              uint                `json:"id"`
	Desc            string              `json:"desc,omitempty"`
	Group           string              `json:"group"`
	OK              bool                `json:"ok"`
	ProxyCount      int                 `json:"proxy_count"`
	ProxyNames      []string            `json:"proxy_names,omitempty"`
	GroupCount      int                 `json:"group_count"`
	RuleCount       int                 `json:"rule_count"`
	ShownGroups     map[string][]string `json:"shown_groups,omitempty"`
	EmptyGroups     []string            `json:"empty_groups,omitempty"`
	UnknownRefs     []string            `json:"unknown_refs,omitempty"`
	UnknownRules    []string            `json:"unknown_rules,omitempty"`
	AssertionErrors []string            `json:"assertion_errors,omitempty"`
	Error           string              `json:"error,omitempty"`
}

type groupAllowAssertion struct {
	ClientGroup  string
	ProxyGroup   string
	Allowed      map[string]bool
	MinNonReject int
}

type groupForbidAssertion struct {
	ClientGroup string
	ProxyGroup  string
}

type subCheckOptions struct {
	WantedGroups   []string
	ShowProxies    bool
	ShowDesc       bool
	RequireClients bool
	Assertions     []groupAllowAssertion
	Forbids        []groupForbidAssertion
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

var (
	subCheckLoggerOnce     sync.Once
	subCheckBuiltinTargets = map[string]bool{
		"DIRECT": true, "REJECT": true, "REJECT-DROP": true, "PASS": true, "COMPATIBLE": true, "GLOBAL": true,
	}
)

func parseGroupAllowAssertion(spec string) (groupAllowAssertion, error) {
	// Format: <clientGroup>:<proxyGroup>=<allowed1>|<allowed2>[:minNonReject]
	colonIdx := strings.IndexByte(spec, ':')
	if colonIdx < 0 {
		return groupAllowAssertion{}, fmt.Errorf("invalid -assert-group %q: expected <clientGroup>:<proxyGroup>=<allowed1|allowed2>[:minNonReject]", spec)
	}
	clientGrp := strings.TrimSpace(spec[:colonIdx])
	rest := spec[colonIdx+1:]

	eqIdx := strings.IndexByte(rest, '=')
	if eqIdx <= 0 {
		return groupAllowAssertion{}, fmt.Errorf("invalid -assert-group %q: missing '=' after proxy-group name", spec)
	}
	proxyGrp := strings.TrimSpace(rest[:eqIdx])
	rhs := rest[eqIdx+1:]

	minNonReject := 1
	allowedSpec := rhs
	if minIdx := strings.LastIndexByte(rhs, ':'); minIdx >= 0 {
		n, err := strconv.Atoi(strings.TrimSpace(rhs[minIdx+1:]))
		if err != nil || n < 0 {
			return groupAllowAssertion{}, fmt.Errorf("invalid -assert-group %q: invalid minNonReject", spec)
		}
		minNonReject = n
		allowedSpec = rhs[:minIdx]
	}

	allowed := make(map[string]bool)
	for _, tok := range strings.Split(allowedSpec, "|") {
		if t := strings.TrimSpace(tok); t != "" {
			allowed[t] = true
		}
	}
	if proxyGrp == "" || len(allowed) == 0 {
		return groupAllowAssertion{}, fmt.Errorf("invalid -assert-group %q: proxy-group and allowlist must be non-empty", spec)
	}
	return groupAllowAssertion{
		ClientGroup:  clientGrp,
		ProxyGroup:   proxyGrp,
		Allowed:      allowed,
		MinNonReject: minNonReject,
	}, nil
}

func parseGroupForbidAssertion(spec string) (groupForbidAssertion, error) {
	// Format: <clientGroup>:<proxyGroup> (empty clientGroup means ungrouped clients)
	colonIdx := strings.IndexByte(spec, ':')
	if colonIdx < 0 {
		return groupForbidAssertion{}, fmt.Errorf("invalid -forbid-group %q: expected <clientGroup>:<proxyGroup>", spec)
	}
	clientGrp := strings.TrimSpace(spec[:colonIdx])
	proxyGrp := strings.TrimSpace(spec[colonIdx+1:])
	if proxyGrp == "" {
		return groupForbidAssertion{}, fmt.Errorf("invalid -forbid-group %q: proxy-group name cannot be empty", spec)
	}
	return groupForbidAssertion{ClientGroup: clientGrp, ProxyGroup: proxyGrp}, nil
}

func subCheckCmd(args []string) {
	fs := flag.NewFlagSet("subcheck", flag.ContinueOnError)
	var showGroups string
	var showProxies bool
	var showDesc bool
	var requireClients bool
	var jsonOut bool
	var assertSpecs stringSliceFlag
	var forbidSpecs stringSliceFlag

	fs.StringVar(&showGroups, "show-group", "", "comma-separated Clash proxy-group names whose resolved members should be printed")
	fs.BoolVar(&showProxies, "show-proxies", false, "include proxy tag names (no credentials or servers) in the report")
	fs.BoolVar(&showDesc, "show-desc", false, "include client desc field in the report (omitted by default to keep logs minimal)")
	fs.BoolVar(&requireClients, "require-clients", false, "fail if zero enabled clients exist in the database")
	fs.Var(&assertSpecs, "assert-group", "repeatable invariant: <clientGroup>:<proxyGroup>=<allowed1|allowed2>[:minNonReject]")
	fs.Var(&forbidSpecs, "forbid-group", "repeatable invariant: <clientGroup>:<proxyGroup> (must not exist for matching clients)")
	fs.BoolVar(&jsonOut, "json", false, "emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}

	opts := subCheckOptions{
		ShowProxies:    showProxies,
		ShowDesc:       showDesc,
		RequireClients: requireClients,
	}
	for _, g := range strings.Split(showGroups, ",") {
		if t := strings.TrimSpace(g); t != "" {
			opts.WantedGroups = append(opts.WantedGroups, t)
		}
	}
	for _, spec := range assertSpecs {
		a, err := parseGroupAllowAssertion(spec)
		if err != nil {
			fmt.Fprintln(os.Stderr, "subcheck:", err)
			os.Exit(2)
		}
		opts.Assertions = append(opts.Assertions, a)
	}
	for _, spec := range forbidSpecs {
		f, err := parseGroupForbidAssertion(spec)
		if err != nil {
			fmt.Fprintln(os.Stderr, "subcheck:", err)
			os.Exit(2)
		}
		opts.Forbids = append(opts.Forbids, f)
	}

	if err := database.OpenDB(config.GetDBPath()); err != nil {
		fmt.Fprintf(os.Stderr, "subcheck: unable to open database: %v\n", err)
		os.Exit(1)
	}

	reports, globalErrs, ok := runSubCheck(opts)
	if err := writeSubCheckReport(os.Stdout, reports, globalErrs, jsonOut); err != nil {
		fmt.Fprintf(os.Stderr, "subcheck: write output failed: %v\n", err)
		os.Exit(1)
	}
	if !ok {
		os.Exit(1)
	}
}

func runSubCheck(opts subCheckOptions) ([]subCheckClientReport, []string, bool) {
	// Ensure package logger is initialized in CLI context so any warning logged
	// during subscription resolution (e.g. corrupt template map) never panics on
	// a nil logger pointer.
	subCheckLoggerOnce.Do(func() {
		logger.InitLogger(logging.ERROR)
	})

	db := database.GetDB()
	var clients []model.Client
	if err := db.Where("enable = ?", true).Order("id asc").Find(&clients).Error; err != nil {
		return nil, []string{fmt.Sprintf("query clients: %v", err)}, false
	}

	var globalErrs []string
	allOK := true
	if opts.RequireClients && len(clients) == 0 {
		globalErrs = append(globalErrs, "no enabled clients found in database")
		allOK = false
	}

	assertMatches := make([]int, len(opts.Assertions))
	clashSvc := sub.ClashService{}
	reports := make([]subCheckClientReport, 0, len(clients))

	for _, c := range clients {
		rep := subCheckClientReport{
			ID:    c.Id,
			Group: strings.TrimSpace(c.Group),
			OK:    true,
		}
		if opts.ShowDesc {
			rep.Desc = c.Desc
		}
		raw, _, err := clashSvc.GetClash(c.Name)
		if err != nil {
			rep.OK = false
			rep.Error = err.Error()
			allOK = false
			reports = append(reports, rep)
			continue
		}
		if raw == nil || strings.TrimSpace(*raw) == "" {
			rep.OK = false
			rep.Error = "empty rendered Clash YAML"
			allOK = false
			reports = append(reports, rep)
			continue
		}
		if err := auditRenderedClashYAML(*raw, opts, rep.Group, assertMatches, &rep); err != nil {
			rep.OK = false
			rep.Error = err.Error()
		}
		if !rep.OK {
			allOK = false
		}
		reports = append(reports, rep)
	}

	for i, a := range opts.Assertions {
		if assertMatches[i] == 0 {
			globalErrs = append(globalErrs, fmt.Sprintf("assert-group %q:%q matched zero enabled clients (group renamed or missing?)", a.ClientGroup, a.ProxyGroup))
			allOK = false
		}
	}

	return reports, globalErrs, allOK
}

func auditRenderedClashYAML(raw string, opts subCheckOptions, clientGroup string, assertMatches []int, rep *subCheckClientReport) error {
	var doc struct {
		Proxies  []map[string]interface{} `yaml:"proxies"`
		Groups   []map[string]interface{} `yaml:"proxy-groups"`
		Rules    []string                 `yaml:"rules"`
		SubRules map[string][]string      `yaml:"sub-rules"`
	}
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return fmt.Errorf("invalid Clash YAML: %w", err)
	}

	known := make(map[string]bool, len(doc.Proxies)+len(doc.Groups))
	for _, p := range doc.Proxies {
		if name, ok := p["name"].(string); ok && name != "" {
			known[name] = true
			if opts.ShowProxies {
				rep.ProxyNames = append(rep.ProxyNames, name)
			}
		}
	}

	groupByName := make(map[string]map[string]interface{}, len(doc.Groups))
	for _, g := range doc.Groups {
		if name, ok := g["name"].(string); ok && name != "" {
			known[name] = true
			groupByName[name] = g
		}
	}

	wantedSet := make(map[string]bool, len(opts.WantedGroups))
	for _, w := range opts.WantedGroups {
		wantedSet[w] = true
	}

	rep.ProxyCount = len(doc.Proxies)
	rep.GroupCount = len(doc.Groups)
	rep.RuleCount = len(doc.Rules)

	for _, g := range doc.Groups {
		gName, _ := g["name"].(string)
		members := subCheckStringList(g["proxies"])
		if wantedSet[gName] {
			if rep.ShownGroups == nil {
				rep.ShownGroups = make(map[string][]string)
			}
			rep.ShownGroups[gName] = members
		}
		if len(members) == 0 && !subCheckHasProxySource(g) {
			rep.EmptyGroups = append(rep.EmptyGroups, gName)
		}
		for _, m := range members {
			if !subCheckIsKnown(m, known) {
				rep.UnknownRefs = append(rep.UnknownRefs, fmt.Sprintf("%s->%s", gName, m))
			}
		}
	}

	checkRules := func(rules []string) {
		for _, rule := range rules {
			if target := subCheckRuleTarget(rule); target != "" && !subCheckIsKnown(target, known) {
				rep.UnknownRules = append(rep.UnknownRules, fmt.Sprintf("%s (target=%s)", rule, target))
			}
		}
	}
	checkRules(doc.Rules)
	for _, subList := range doc.SubRules {
		checkRules(subList)
	}

	for i, a := range opts.Assertions {
		if clientGroup != a.ClientGroup {
			continue
		}
		assertMatches[i]++
		g, exists := groupByName[a.ProxyGroup]
		if !exists {
			rep.AssertionErrors = append(rep.AssertionErrors, fmt.Sprintf("missing required proxy-group %q", a.ProxyGroup))
			continue
		}
		if subCheckHasProxySource(g) {
			rep.AssertionErrors = append(rep.AssertionErrors, fmt.Sprintf("proxy-group %q uses external provider/include-all source", a.ProxyGroup))
		}
		if f, _ := g["filter"].(string); strings.TrimSpace(f) != "" {
			rep.AssertionErrors = append(rep.AssertionErrors, fmt.Sprintf("proxy-group %q defines filter %q", a.ProxyGroup, f))
		}
		members := subCheckStringList(g["proxies"])
		nonRejectCount := 0
		for _, m := range members {
			if !a.Allowed[m] {
				rep.AssertionErrors = append(rep.AssertionErrors, fmt.Sprintf("proxy-group %q contains disallowed member %q", a.ProxyGroup, m))
			}
			upper := strings.ToUpper(m)
			if upper != "REJECT" && upper != "REJECT-DROP" {
				nonRejectCount++
			}
		}
		if nonRejectCount < a.MinNonReject {
			rep.AssertionErrors = append(rep.AssertionErrors, fmt.Sprintf("proxy-group %q has %d non-REJECT members, want >= %d", a.ProxyGroup, nonRejectCount, a.MinNonReject))
		}
	}

	for _, f := range opts.Forbids {
		if clientGroup != f.ClientGroup {
			continue
		}
		if _, exists := groupByName[f.ProxyGroup]; exists {
			rep.AssertionErrors = append(rep.AssertionErrors, fmt.Sprintf("forbidden proxy-group %q present for client group %q", f.ProxyGroup, clientGroup))
		}
	}

	if len(rep.EmptyGroups) > 0 || len(rep.UnknownRefs) > 0 || len(rep.UnknownRules) > 0 || len(rep.AssertionErrors) > 0 {
		rep.OK = false
	}
	return nil
}

func subCheckIsKnown(name string, known map[string]bool) bool {
	return known[name] || subCheckBuiltinTargets[strings.ToUpper(name)]
}

func subCheckStringList(v interface{}) []string {
	switch list := v.(type) {
	case []interface{}:
		out := make([]string, 0, len(list))
		for _, item := range list {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return append([]string(nil), list...)
	default:
		return nil
	}
}

func subCheckHasProxySource(g map[string]interface{}) bool {
	if use, ok := g["use"].([]interface{}); ok && len(use) > 0 {
		return true
	}
	for _, key := range []string{"include-all", "include-all-proxies", "include-all-providers"} {
		if b, ok := g[key].(bool); ok && b {
			return true
		}
	}
	return false
}

func subCheckRuleTarget(rule string) string {
	fields := strings.Split(rule, ",")
	if len(fields) < 2 {
		return ""
	}
	ruleType := strings.ToUpper(strings.TrimSpace(fields[0]))
	if ruleType == "MATCH" {
		return strings.TrimSpace(fields[1])
	}
	if len(fields) < 3 || ruleType == "SUB-RULE" {
		return ""
	}
	for i := len(fields) - 1; i >= 2; i-- {
		f := strings.TrimSpace(fields[i])
		if strings.EqualFold(f, "no-resolve") || strings.EqualFold(f, "src") {
			continue
		}
		return f
	}
	return ""
}

func writeSubCheckReport(w io.Writer, reports []subCheckClientReport, globalErrs []string, jsonOut bool) error {
	if jsonOut {
		payload := struct {
			Clients      []subCheckClientReport `json:"clients"`
			GlobalErrors []string               `json:"global_errors,omitempty"`
		}{
			Clients:      reports,
			GlobalErrors: globalErrs,
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}
	for _, r := range reports {
		status := "OK"
		if !r.OK {
			status = "FAIL"
		}
		grp := r.Group
		if grp == "" {
			grp = "<global>"
		}
		fmt.Fprintf(w, "[%s] id=%d", status, r.ID)
		if r.Desc != "" {
			fmt.Fprintf(w, " desc=%q", r.Desc)
		}
		fmt.Fprintf(w, " group=%s proxies=%d groups=%d rules=%d",
			grp, r.ProxyCount, r.GroupCount, r.RuleCount)
		if len(r.ProxyNames) > 0 {
			fmt.Fprintf(w, " proxy_names=%v", r.ProxyNames)
		}
		if len(r.ShownGroups) > 0 {
			fmt.Fprintf(w, " shown_groups=%v", r.ShownGroups)
		}
		if len(r.EmptyGroups) > 0 {
			fmt.Fprintf(w, " empty_groups=%v", r.EmptyGroups)
		}
		if len(r.UnknownRefs) > 0 {
			fmt.Fprintf(w, " unknown_refs=%v", r.UnknownRefs)
		}
		if len(r.UnknownRules) > 0 {
			fmt.Fprintf(w, " unknown_rules=%v", r.UnknownRules)
		}
		if len(r.AssertionErrors) > 0 {
			fmt.Fprintf(w, " assertion_errors=%v", r.AssertionErrors)
		}
		if r.Error != "" {
			fmt.Fprintf(w, " err=%q", r.Error)
		}
		fmt.Fprintln(w)
	}
	for _, ge := range globalErrs {
		fmt.Fprintf(w, "[FAIL] global: %s\n", ge)
	}
	return nil
}
