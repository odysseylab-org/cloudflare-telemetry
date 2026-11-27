package sinks

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

func sampleSIEMEvent() model.LogEvent {
	return model.LogEvent{
		Timestamp: time.Date(2026, 11, 20, 12, 34, 56, 0, time.UTC),
		Dataset:   "firewall",
		Zone:      "example.com",
		ZoneID:    "zone-1",
		AccountID: "acct-1",
		RayID:     "8a1b2c3d4e5f6789",
		Severity:  "warn",
		Message:   "WAF block on app.example.com/admin",
		Attributes: map[string]any{
			"client.ip":       "203.0.113.10",
			"client.country":  "DE",
			"http.host":       "app.example.com",
			"http.path":       "/admin",
			"security.action": "block",
			"security.source": "firewallCustom",
		},
	}
}

func TestSyslogSink_LEEF_CEF_JSON(t *testing.T) {
	ev := sampleSIEMEvent()
	cases := []struct {
		format     string
		wantSubstr []string
	}{
		{
			format:     "leef",
			wantSubstr: []string{"LEEF:2.0|OdysseyLab|cloudflare-telemetry|0.1|", "cfRayId=8a1b2c3d4e5f6789", "src=203.0.113.10", "action=block"},
		},
		{
			format:     "cef",
			wantSubstr: []string{"CEF:0|OdysseyLab|cloudflare-telemetry|0.1|firewall|", "src=203.0.113.10", "act=block"},
		},
		{
			format:     "json",
			wantSubstr: []string{`"dataset":"firewall"`, `"ray_id":"8a1b2c3d4e5f6789"`},
		},
	}

	for _, tc := range cases {
		t.Run(tc.format, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("net.Listen: %v", err)
			}
			defer ln.Close()

			lineCh := make(chan string, 1)
			go func() {
				conn, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				defer conn.Close()
				line, _ := bufio.NewReader(conn).ReadString('\n')
				lineCh <- line
			}()

			sink, err := NewSyslogSink(config.SyslogSinkConfig{
				Enabled: true,
				Network: "tcp",
				Address: ln.Addr().String(),
				Format:  tc.format,
				Tag:     "cloudflare-telemetry",
			})
			if err != nil {
				t.Fatalf("NewSyslogSink: %v", err)
			}
			defer sink.Close()

			if sink.Name() != "syslog" {
				t.Fatalf("Name() = %q, want syslog", sink.Name())
			}
			if err := sink.WriteLogs(context.Background(), []model.LogEvent{ev}); err != nil {
				t.Fatalf("WriteLogs: %v", err)
			}

			select {
			case got := <-lineCh:
				if !strings.HasPrefix(got, "<") || !strings.Contains(got, "cloudflare-telemetry") {
					t.Fatalf("unexpected RFC5424 header: %q", got)
				}
				for _, sub := range tc.wantSubstr {
					if !strings.Contains(got, sub) {
						t.Errorf("format %s output %q missing %q", tc.format, got, sub)
					}
				}
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for syslog frame")
			}
		})
	}
}

func TestSplunkHECSink_BatchingAuthAndRetry(t *testing.T) {
	var calls atomic.Int32
	var totalEvents atomic.Int32
	var gotAuth string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		gotAuth = r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"text":"Server is busy"}`))
			return
		}
		lines := strings.Split(strings.TrimSpace(string(body)), "\n")
		for _, ln := range lines {
			var rec map[string]any
			if err := json.Unmarshal([]byte(ln), &rec); err != nil {
				t.Errorf("invalid HEC JSON line %q: %v", ln, err)
			}
			if rec["sourcetype"] != "cloudflare:telemetry" || rec["index"] != "security" {
				t.Errorf("unexpected HEC metadata: %+v", rec)
			}
			totalEvents.Add(1)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"text":"Success","code":0}`))
	}))
	defer srv.Close()

	sink := NewSplunkHECSink(config.SplunkHECSinkConfig{
		Enabled:    true,
		Endpoint:   srv.URL,
		Token:      "hec-secret-token",
		Index:      "security",
		Source:     "cloudflare-telemetry",
		SourceType: "cloudflare:telemetry",
		BatchSize:  2,
	})
	sink.retryBaseDelay = time.Millisecond

	if sink.Name() != "splunk_hec" {
		t.Fatalf("Name() = %q, want splunk_hec", sink.Name())
	}

	ev := sampleSIEMEvent()
	if err := sink.WriteLogs(context.Background(), []model.LogEvent{ev, ev, ev}); err != nil {
		t.Fatalf("WriteLogs: %v", err)
	}
	if gotAuth != "Splunk hec-secret-token" {
		t.Errorf("Authorization = %q, want Splunk hec-secret-token", gotAuth)
	}
	if calls.Load() != 3 { // batch 1 fails once (503) + succeeds + batch 2 succeeds
		t.Errorf("calls = %d, want 3", calls.Load())
	}
	if totalEvents.Load() != 3 {
		t.Errorf("totalEvents = %d, want 3", totalEvents.Load())
	}
}

func TestWebhookSink_WrapHeadersAndRetry(t *testing.T) {
	var calls atomic.Int32
	var receivedBatches atomic.Int32
	var gotHeader string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		gotHeader = r.Header.Get("X-Custom-Auth")
		body, _ := io.ReadAll(r.Body)
		if n == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		var wrapped map[string][]model.LogEvent
		if err := json.Unmarshal(body, &wrapped); err != nil {
			t.Errorf("decode wrapped payload: %v", err)
		}
		if len(wrapped["events"]) == 0 {
			t.Errorf("expected non-empty wrapped events: %s", string(body))
		}
		receivedBatches.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	sink := NewWebhookSink(config.WebhookSinkConfig{
		Enabled:   true,
		Endpoint:  srv.URL,
		Headers:   map[string]string{"X-Custom-Auth": "bearer-xyz"},
		BatchSize: 2,
		WrapField: "events",
	})
	sink.retryBaseDelay = time.Millisecond

	if sink.Name() != "webhook" {
		t.Fatalf("Name() = %q, want webhook", sink.Name())
	}

	ev := sampleSIEMEvent()
	if err := sink.WriteLogs(context.Background(), []model.LogEvent{ev, ev, ev}); err != nil {
		t.Fatalf("WriteLogs: %v", err)
	}
	if gotHeader != "bearer-xyz" {
		t.Errorf("X-Custom-Auth = %q, want bearer-xyz", gotHeader)
	}
	if calls.Load() != 3 || receivedBatches.Load() != 2 {
		t.Errorf("calls=%d batches=%d, want 3 and 2", calls.Load(), receivedBatches.Load())
	}
}

func TestSanitizeAndRedactErrors(t *testing.T) {
	gotURL := sanitizeEndpointForError("https://user:supersecret@siem.example.com/ingest?api_key=abc123#frag")
	if strings.Contains(gotURL, "supersecret") || strings.Contains(gotURL, "abc123") {
		t.Fatalf("sanitizeEndpointForError leaked secrets: %q", gotURL)
	}
	if gotURL != "https://siem.example.com/ingest" {
		t.Fatalf("sanitizeEndpointForError = %q, want https://siem.example.com/ingest", gotURL)
	}

	headers := map[string]string{
		"Authorization": "Bearer tok-secret-9999",
		"X-API-Key":     "key-secret-8888",
	}
	redacted := redactHeaderSecrets("failed with Bearer tok-secret-9999 and tok-secret-9999 and key-secret-8888", headers)
	if strings.Contains(redacted, "tok-secret-9999") || strings.Contains(redacted, "key-secret-8888") {
		t.Fatalf("redactHeaderSecrets leaked secret: %q", redacted)
	}
}

func TestSyslogSink_ControlCharStrippingAndUDPCap(t *testing.T) {
	if got := escapeLEEFHeader("a|b\tc\x00d\x1be"); strings.ContainsAny(got, "|\t\x00\x1b") {
		t.Fatalf("escapeLEEFHeader left unsafe chars: %q", got)
	}
	if got := escapeCEFExtValue("k=v\x00\x1b\n"); strings.ContainsAny(got, "\x00\x1b\n") {
		t.Fatalf("escapeCEFExtValue left unsafe chars: %q", got)
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.ListenPacket: %v", err)
	}
	defer pc.Close()

	sink, err := NewSyslogSink(config.SyslogSinkConfig{
		Enabled: true,
		Network: "udp",
		Address: pc.LocalAddr().String(),
		Format:  "json",
		Tag:     "cloudflare-telemetry",
	})
	if err != nil {
		t.Fatalf("NewSyslogSink: %v", err)
	}
	defer sink.Close()

	huge := sampleSIEMEvent()
	huge.Attributes["http.user_agent"] = strings.Repeat("A", 70*1024)
	if err := sink.WriteLogs(context.Background(), []model.LogEvent{huge}); err != nil {
		t.Fatalf("WriteLogs oversized UDP event should truncate, got error: %v", err)
	}

	buf := make([]byte, 65535)
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom UDP: %v", err)
	}
	if n > maxUDPSyslogBytes {
		t.Fatalf("UDP datagram length = %d, want <= %d", n, maxUDPSyslogBytes)
	}
	if !strings.HasSuffix(string(buf[:n]), "...[truncated]\n") {
		t.Fatalf("expected truncated suffix on oversized UDP frame")
	}
}
