package dashboards_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/sinks"
)

type dashboardJSON struct {
	Panels []panelJSON `json:"panels"`
}

type panelJSON struct {
	ID          int          `json:"id"`
	Type        string       `json:"type"`
	Title       string       `json:"title"`
	Description string       `json:"description"`
	Datasource  dsRef        `json:"datasource"`
	Targets     []targetJSON `json:"targets"`
}

type dsRef struct {
	Type string `json:"type"`
	UID  string `json:"uid"`
}

type targetJSON struct {
	Expr string `json:"expr"`
}

type lokiPushCapture struct {
	Streams []struct {
		Stream map[string]string `json:"stream"`
		Values [][2]string       `json:"values"`
	} `json:"streams"`
}

var (
	promMetricSelectorRe = regexp.MustCompile(`(cloudflare_[a-zA-Z0-9_]+)(?:\{([^}]*)\})?`)
	promLabelNameRe      = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:=|!=|=~|!~)`)
	promByClauseRe       = regexp.MustCompile(`\bby\s*\(([^)]+)\)`)
	lokiFilterLabelRe    = regexp.MustCompile(`\|\s*json\s*\|\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:=|!=|=~|!~)`)
	descFieldListRe      = regexp.MustCompile(`\(([a-zA-Z0-9_, ]+)\)`)
)

// knownPrometheusMetrics defines the exact metric names and label sets emitted
// by cloudflare-telemetry sources.
var knownPrometheusMetrics = map[string]map[string]bool{
	"cloudflare_zone_requests_total": {
		"zone": true, "http_host": true, "country": true,
		"edge_status": true, "reached_origin": true, "security_action": true,
	},
	"cloudflare_zone_waf_events_total": {
		"zone": true, "http_host": true, "country": true,
		"action": true, "source": true,
	},
	"cloudflare_access_requests_total": {
		"account": true, "app_uid": true, "allowed": true, "country": true,
	},
	"cloudflare_audit_events_total": {
		"account": true, "action": true, "interface": true,
	},
	"cloudflare_tunnel_up": {
		"account": true, "tunnel_name": true,
	},
	"cloudflare_tunnel_connections": {
		"account": true, "tunnel_name": true, "colo": true, "client_version": true,
	},
	"cloudflare_zone_dns_queries_total": {
		"zone": true, "query_type": true, "response_code": true,
	},
	"cloudflare_zone_requests_1m_total": {
		"zone": true, "status": true,
	},
}

// lokiJSONNormalize mimics Loki's `| json` stage label-name normalization (replacing '.' with '_').
func lokiJSONNormalize(key string) string {
	return strings.ReplaceAll(key, ".", "_")
}

func captureLokiFieldsByDataset(t *testing.T) map[string]map[string]bool {
	t.Helper()

	var (
		mu       sync.Mutex
		captured []lokiPushCapture
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read loki body: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var push lokiPushCapture
		if err := json.Unmarshal(body, &push); err != nil {
			t.Errorf("unmarshal loki push: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		captured = append(captured, push)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	sink := sinks.NewLokiSink(config.LokiSinkConfig{
		Enabled:  true,
		Endpoint: srv.URL,
		Labels:   map[string]string{"job": "cloudflare"},
	}, srv.Client())

	ts := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	sampleEvents := []model.LogEvent{
		{
			Timestamp: ts,
			Dataset:   "firewall",
			Zone:      "example.com",
			ZoneID:    "z1",
			RayID:     "8a1b2c3d4e5f6789",
			Severity:  "warn",
			Message:   "WAF block",
			Attributes: map[string]any{
				"client.ip":        "203.0.113.10",
				"client.country":   "US",
				"client.asn":       "13335",
				"http.host":        "app.example.com",
				"http.method":      "GET",
				"http.path":        "/admin",
				"http.user_agent":  "curl/8.0",
				"security.action":  "block",
				"security.source":  "firewallCustom",
				"security.rule_id": "rule-1",
			},
		},
		{
			Timestamp: ts.Add(time.Second),
			Dataset:   "access",
			AccountID: "acc-1",
			RayID:     "aabbccddeeff0011",
			Severity:  "warn",
			Message:   "Access login",
			Attributes: map[string]any{
				"user.email":     "alice@example.com",
				"access.allowed": false,
				"access.app_uid": "app-1",
				"client.ip":      "198.51.100.5",
				"client.country": "DE",
				"access.action":  "login",
			},
		},
		{
			Timestamp: ts.Add(2 * time.Second),
			Dataset:   "audit",
			AccountID: "acc-1",
			Severity:  "info",
			Message:   "Audit update",
			Attributes: map[string]any{
				"audit.id":        "aud-1",
				"audit.action":    "update",
				"audit.interface": "API",
				"actor.email":     "admin@example.com",
				"resource.type":   "DNS_record",
				"resource.id":     "rec-42",
			},
		},
	}

	if err := sink.WriteLogs(context.Background(), sampleEvents); err != nil {
		t.Fatalf("LokiSink.WriteLogs: %v", err)
	}

	fieldsByDataset := make(map[string]map[string]bool)
	mu.Lock()
	defer mu.Unlock()
	for _, push := range captured {
		for _, st := range push.Streams {
			ds := st.Stream["dataset"]
			if ds == "" {
				continue
			}
			if fieldsByDataset[ds] == nil {
				fieldsByDataset[ds] = make(map[string]bool)
			}
			for _, pair := range st.Values {
				var raw map[string]any
				if err := json.Unmarshal([]byte(pair[1]), &raw); err != nil {
					t.Fatalf("unmarshal loki line for dataset %s: %v", ds, err)
				}
				// Verify hard invariant: formatLokiLine continues emitting raw dotted keys.
				if ds == "firewall" {
					if _, hasDotted := raw["http.host"]; !hasDotted {
						t.Fatalf("formatLokiLine must preserve raw dotted key http.host; got keys %v", raw)
					}
				}
				for k := range raw {
					fieldsByDataset[ds][lokiJSONNormalize(k)] = true
				}
			}
		}
	}
	return fieldsByDataset
}

func TestDashboardSchemaContract(t *testing.T) {
	raw, err := os.ReadFile("grafana-cloudflare-traefik.json")
	if err != nil {
		t.Fatalf("read dashboard json: %v", err)
	}
	var dash dashboardJSON
	if err := json.Unmarshal(raw, &dash); err != nil {
		t.Fatalf("parse dashboard json: %v", err)
	}
	if len(dash.Panels) == 0 {
		t.Fatal("dashboard has zero panels")
	}

	lokiFields := captureLokiFieldsByDataset(t)

	// Allowlist external Prometheus scrape label "job" and Panel 14's label_replace target "class".
	externalPromLabels := map[string]bool{"job": true}
	panel14DerivedLabels := map[string]bool{"class": true}

	for _, panel := range dash.Panels {
		for _, target := range panel.Targets {
			expr := target.Expr
			if expr == "" {
				continue
			}

			// 1. Validate Prometheus cloudflare_* metrics and labels.
			if panel.Datasource.Type == "prometheus" {
				matches := promMetricSelectorRe.FindAllStringSubmatch(expr, -1)
				for _, m := range matches {
					metricName := m[1]
					selectorBody := m[2]
					allowedLabels, ok := knownPrometheusMetrics[metricName]
					if !ok {
						t.Errorf("panel %d (%s): unknown Prometheus metric %q in expr %q", panel.ID, panel.Title, metricName, expr)
						continue
					}
					for _, lm := range promLabelNameRe.FindAllStringSubmatch(selectorBody, -1) {
						lbl := lm[1]
						if !allowedLabels[lbl] && !externalPromLabels[lbl] {
							t.Errorf("panel %d (%s): unknown label %q on metric %q in expr %q", panel.ID, panel.Title, lbl, metricName, expr)
						}
					}
					for _, bm := range promByClauseRe.FindAllStringSubmatch(expr, -1) {
						for _, rawLbl := range strings.Split(bm[1], ",") {
							lbl := strings.TrimSpace(rawLbl)
							if lbl == "" {
								continue
							}
							if allowedLabels[lbl] || externalPromLabels[lbl] {
								continue
							}
							if panel.ID == 14 && panel14DerivedLabels[lbl] {
								continue
							}
							t.Errorf("panel %d (%s): unknown group-by label %q on metric %q in expr %q", panel.ID, panel.Title, lbl, metricName, expr)
						}
					}
				}
			}

			// 2. Validate Loki `| json` filter labels for Cloudflare log panels.
			if panel.Datasource.Type == "loki" && strings.Contains(expr, `job="cloudflare"`) {
				var dataset string
				for _, ds := range []string{"firewall", "access", "audit"} {
					if strings.Contains(expr, `dataset="`+ds+`"`) {
						dataset = ds
						break
					}
				}
				if dataset != "" {
					known := lokiFields[dataset]
					for _, fm := range lokiFilterLabelRe.FindAllStringSubmatch(expr, -1) {
						lbl := fm[1]
						if !known[lbl] {
							t.Errorf("panel %d (%s): Loki | json filter label %q not emitted by dataset %q (expr: %s)", panel.ID, panel.Title, lbl, dataset, expr)
						}
					}
				}
			}
		}

		// 3. Validate parenthesized Loki | json field lists in Panels 16, 17, 18 descriptions.
		panelDataset := map[int]string{
			16: "firewall",
			17: "access",
			18: "audit",
		}
		if ds, ok := panelDataset[panel.ID]; ok {
			m := descFieldListRe.FindStringSubmatch(panel.Description)
			if len(m) < 2 {
				t.Errorf("panel %d (%s): expected parenthesized field list in description %q", panel.ID, panel.Title, panel.Description)
				continue
			}
			known := lokiFields[ds]
			for _, rawField := range strings.Split(m[1], ",") {
				f := strings.TrimSpace(rawField)
				if f == "" {
					continue
				}
				if !known[f] {
					t.Errorf("panel %d (%s): description field %q does not match Loki | json normalized keys for dataset %q", panel.ID, panel.Title, f, ds)
				}
			}
		}
	}
}
