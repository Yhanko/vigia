// Package openapi_test keeps api/openapi.yaml and docs/api/error-catalog.md
// equal to what the API really serves (CTO #113).
package openapi_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/collectors"
	"github.com/Yhanko/vigia/internal/modules/incidents"
	"github.com/Yhanko/vigia/internal/modules/oncall"
	"github.com/Yhanko/vigia/internal/modules/sso"
	"github.com/Yhanko/vigia/internal/modules/stream"
)

const root = "../../../"

type schema struct {
	Required   []string             `yaml:"required"`
	Properties map[string]yaml.Node `yaml:"properties"`
}

type document struct {
	Paths      map[string]map[string]yaml.Node `yaml:"paths"`
	Components struct {
		Schemas map[string]schema `yaml:"schemas"`
	} `yaml:"components"`
}

func load(t *testing.T) document {
	t.Helper()
	raw, err := os.ReadFile(root + "api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc document
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// sources calls f with every hand-written, non-test Go file of the server.
func sources(t *testing.T, f func(path, src string)) {
	t.Helper()
	for _, dir := range []string{"internal", "cmd/vigia"} {
		err := filepath.WalkDir(root+dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") ||
				strings.HasSuffix(path, "_test.go") || strings.HasSuffix(path, ".gen.go") {
				return err
			}
			raw, err := os.ReadFile(path)
			f(strings.TrimPrefix(path, root), string(raw))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

var (
	routeCall = regexp.MustCompile(`\.(Get|Post|Put|Patch|Delete)\("(/[^"]*)", *(?:h|func)\b`)
	pathParam = regexp.MustCompile(`\{[^}]+\}`)
	errorCall = regexp.MustCompile(`WriteError\([^,]+, [^,]+, [^,]+, "([A-Z_0-9]+)"`)
)

// TestRoutesAreDocumented covers the routes that modules mount themselves.
// The others come from the interface generated from the document.
func TestRoutesAreDocumented(t *testing.T) {
	documented := map[string]bool{}
	for path, methods := range load(t).Paths {
		for method := range methods {
			documented[method+" "+pathParam.ReplaceAllString(path, "{}")] = true
		}
	}
	found := 0
	sources(t, func(file, src string) {
		for _, m := range routeCall.FindAllStringSubmatch(src, -1) {
			path := strings.TrimPrefix(m[2], "/api/v1")
			switch {
			case strings.HasPrefix(path, "/health/"): // probes, outside the public API
				continue
			case strings.HasPrefix(path, "/api/"): // the contract of Sentry's SDKs and CLI (ADR-017, ADR-018)
				continue
			}
			found++
			if key := strings.ToLower(m[1]) + " " + pathParam.ReplaceAllString(path, "{}"); !documented[key] {
				t.Errorf("%s: %s %s is not in api/openapi.yaml", file, m[1], path)
			}
		}
	})
	if found < 40 {
		t.Fatalf("only %d routes found: the pattern no longer matches how routes are mounted", found)
	}
}

func TestErrorCodesAreInTheCatalog(t *testing.T) {
	catalog, err := os.ReadFile(root + "docs/api/error-catalog.md")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	sources(t, func(file, src string) {
		for _, m := range errorCall.FindAllStringSubmatch(src, -1) {
			found++
			if !strings.Contains(string(catalog), "| `"+m[1]+"` |") {
				t.Errorf("%s: %s is not in the error catalog", file, m[1])
			}
		}
	})
	if found < 100 {
		t.Fatalf("only %d error codes found: the pattern no longer matches", found)
	}
}

// TestSchemasMatchTheCode covers the types that are written to the response,
// or read from the request, without going through the generated ones.
func TestSchemasMatchTheCode(t *testing.T) {
	schemas := load(t).Components.Schemas
	for name, c := range map[string]struct {
		value    any
		response bool
		ignored  []string // taken from the path, whatever the body says
	}{
		"Incident":                {value: incidents.Incident{}, response: true},
		"IncidentEvent":           {value: incidents.IncidentEvent{}, response: true},
		"Silence":                 {value: incidents.Silence{}, response: true},
		"MaintenanceWindow":       {value: incidents.MaintenanceWindow{}, response: true},
		"MetricRule":              {value: alerts.MetricRule{}, response: true},
		"MetricRuleStatus":        {value: alerts.MetricRuleStatus{}, response: true},
		"MetricRuleQuery":         {value: alerts.MetricQueryDefinition{}},
		"CreateMetricRuleRequest": {value: alerts.CreateMetricRuleInput{}, ignored: []string{"project_id"}},
		"UpdateMetricRuleRequest": {value: alerts.UpdateMetricRuleInput{}},
		"MetricRuleDryRunResult":  {value: alerts.DryRunScopeResult{}, response: true},
		"Collector":               {value: collectors.Collector{}, response: true},
		"CreateCollectorRequest":  {value: collectors.CreateInput{}, ignored: []string{"project_id"}},
		"UpdateCollectorRequest":  {value: collectors.UpdateInput{}},
		"CollectorCredentials":    {value: collectors.CredentialsPayload{}},
		"CollectorHTTPConfig":     {value: collectors.HTTPGetJSONConfig{}},
		"CollectorDatabaseConfig": {value: collectors.DBReadOnlyConfig{}},
		"SSOSettings":             {value: sso.Settings{}, response: true},
		"SSOServiceProvider":      {value: sso.ServiceProvider{}, response: true},
		"SSOConnection":           {value: sso.Connection{}, response: true},
		"SSOCertificate":          {value: sso.Certificate{}, response: true},
		"SSODomain":               {value: sso.Domain{}, response: true},
		"SSORedirect":             {value: sso.RedirectResponse{}, response: true},
		"SSOConnectionRequest":    {value: sso.ConnectionRequest{}},
		"SSODomainRequest":        {value: sso.DomainRequest{}},
		"SSOStartRequest":         {value: sso.StartRequest{}},
		"SSOExchangeRequest":      {value: sso.ExchangeRequest{}},
		"EscalationPolicy":        {value: oncall.Policy{}, response: true},
		"EscalationLevel":         {value: oncall.Level{}, response: true},
		"EscalationTarget":        {value: oncall.Target{}, response: true},
		"OnCallScheduleRequest":   {value: oncall.ScheduleInput{}, response: true},
		"OnCallSchedule":          {value: oncall.Schedule{}, response: true},
		"OnCallOverrideRequest":   {value: oncall.OverrideInput{}, response: true},
		"OnCallOverride":          {value: oncall.Override{}, response: true},
		"InAppNotification":       {value: stream.InAppNotification{}, response: true},
	} {
		s, ok := schemas[name]
		if !ok {
			t.Errorf("schema %s is missing", name)
			continue
		}
		fields := map[string]bool{}
		for f := range reflect.TypeOf(c.value).Fields() {
			tag, options, _ := strings.Cut(f.Tag.Get("json"), ",")
			if tag == "" || tag == "-" || slices.Contains(c.ignored, tag) {
				continue
			}
			fields[tag] = true
			if _, ok := s.Properties[tag]; !ok {
				t.Errorf("%s: field %s is not documented", name, tag)
			}
			if always := options == ""; c.response && always != slices.Contains(s.Required, tag) {
				t.Errorf("%s: field %s: always sent %v, but required says otherwise", name, tag, always)
			}
		}
		for p := range s.Properties {
			if !fields[p] {
				t.Errorf("%s: property %s does not exist", name, p)
			}
		}
	}
}
