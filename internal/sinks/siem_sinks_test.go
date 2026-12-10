package sinks

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/httpclient"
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
			wantSubstr: []string{"LEEF:2.0|OdysseyLab|cloudflare-telemetry|v0.3.0|", "cfRayId=8a1b2c3d4e5f6789", "src=203.0.113.10", "action=block"},
		},
		{
			format:     "cef",
			wantSubstr: []string{"CEF:0|OdysseyLab|cloudflare-telemetry|v0.3.0|firewall|", "src=203.0.113.10", "act=block"},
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
			sink.SetVersion("v0.3.0")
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
	r := httpclient.NewRedactor("tok-secret-9999", "key-secret-8888")
	gotURL := r.SanitizeEndpoint("https://user:supersecret@siem.example.com/ingest?api_key=abc123#frag")
	if strings.Contains(gotURL, "supersecret") || strings.Contains(gotURL, "abc123") {
		t.Fatalf("SanitizeEndpoint leaked secrets: %q", gotURL)
	}
	if gotURL != "https://siem.example.com/ingest" {
		t.Fatalf("SanitizeEndpoint = %q, want https://siem.example.com/ingest", gotURL)
	}

	headers := map[string]string{
		"Authorization": "Bearer tok-secret-9999",
		"X-API-Key":     "key-secret-8888",
		"X-Scope-OrgID": "tenant-secret",
	}
	redacted := r.RedactHeaders("failed with Bearer tok-secret-9999 and tok-secret-9999 and key-secret-8888 and tenant-secret", headers)
	if strings.Contains(redacted, "tok-secret-9999") || strings.Contains(redacted, "key-secret-8888") || strings.Contains(redacted, "tenant-secret") {
		t.Fatalf("RedactHeaders leaked secret: %q", redacted)
	}
}

func TestSliceBatchesAndLokiCustomHeaders(t *testing.T) {
	// Byte cap splits items and flushes oversized single item solo.
	items := []string{"aaa", "bbb", "cccccccccc", "dd"}
	batches := sliceBatches(items, 10, 6, func(s string) int { return len(s) })
	if len(batches) != 3 || len(batches[0]) != 2 || len(batches[1]) != 1 || len(batches[2]) != 1 {
		t.Fatalf("unexpected batches: %#v", batches)
	}

	var gotAuth, gotTenant string
	var pushCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pushCount.Add(1)
		gotAuth = r.Header.Get("Authorization")
		gotTenant = r.Header.Get("X-Scope-OrgID")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	sink := NewLokiSink(config.LokiSinkConfig{
		Enabled:  true,
		Endpoint: srv.URL,
		TenantID: "override-tenant",
		Headers: map[string]string{
			"Authorization": "Bearer loki-custom-secret-1234",
			"x-scope-orgid": "ignored-tenant",
		},
	}, srv.Client())
	sink.maxBatchBytes = 1024 // force multiple byte-capped pushes

	events := make([]model.LogEvent, 5)
	for i := range events {
		events[i] = model.LogEvent{
			Timestamp: time.Date(2026, 12, 10, 12, 0, i, 0, time.UTC),
			Dataset:   "firewall",
			Zone:      "example.com",
			Message:   strings.Repeat("x", 400),
		}
	}
	if err := sink.WriteLogs(context.Background(), events); err != nil {
		t.Fatalf("LokiSink WriteLogs: %v", err)
	}
	if gotAuth != "Bearer loki-custom-secret-1234" || gotTenant != "override-tenant" {
		t.Errorf("Loki headers mismatch: auth=%q tenant=%q", gotAuth, gotTenant)
	}
	if pushCount.Load() < 3 {
		t.Errorf("expected byte-cap splitting into >= 3 pushes, got %d", pushCount.Load())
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

func TestLokiSink_Default2MiBByteCapDoubleEscapedPayloads(t *testing.T) {
	const (
		eventCount    = 45
		lokiMaxBytes  = 4 << 20 // 4 MiB Loki server push limit
		rawChunkPairs = 15000   // 30,000 raw bytes of `"` and `\` per event
	)

	var (
		mu            sync.Mutex
		requestSizes  []int
		receivedLines []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var push lokiPushRequest
		if err := json.Unmarshal(body, &push); err != nil {
			t.Errorf("decode loki push request: %v", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		requestSizes = append(requestSizes, len(body))
		for _, stream := range push.Streams {
			for _, val := range stream.Values {
				receivedLines = append(receivedLines, val[1])
			}
		}
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	sink := NewLokiSink(config.LokiSinkConfig{
		Enabled:  true,
		Endpoint: srv.URL,
		Labels:   map[string]string{"job": "cloudflare"},
	}, srv.Client())
	if sink.maxBatchBytes != defaultMaxBatchBytes {
		t.Fatalf("default maxBatchBytes = %d, want %d", sink.maxBatchBytes, defaultMaxBatchBytes)
	}

	rawPayload := strings.Repeat(`"\`, rawChunkPairs)
	if rawTotal := eventCount * len(rawPayload); rawTotal >= defaultMaxBatchBytes {
		t.Fatalf("test setup error: rawTotal=%d must stay below defaultMaxBatchBytes=%d", rawTotal, defaultMaxBatchBytes)
	}

	events := make([]model.LogEvent, eventCount)
	baseTS := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for i := range events {
		events[i] = model.LogEvent{
			Timestamp: baseTS.Add(time.Duration(i) * time.Millisecond),
			Dataset:   "firewall",
			Zone:      "example.com",
			RayID:     fmt.Sprintf("ray-%02d", i),
			Message:   rawPayload,
		}
	}

	if err := sink.WriteLogs(context.Background(), events); err != nil {
		t.Fatalf("LokiSink.WriteLogs: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(requestSizes) < 3 {
		t.Fatalf("expected double-escaped 2 MiB byte cap to split into >= 3 HTTP pushes, got %d (%v)", len(requestSizes), requestSizes)
	}
	totalWireBytes := 0
	for i, sz := range requestSizes {
		totalWireBytes += sz
		if sz > defaultMaxBatchBytes {
			t.Errorf("push[%d] size = %d exceeds default 2 MiB byte cap %d", i, sz, defaultMaxBatchBytes)
		}
		if sz >= lokiMaxBytes {
			t.Errorf("push[%d] size = %d reached/exceeded Loki 4 MiB limit %d", i, sz, lokiMaxBytes)
		}
	}
	if totalWireBytes <= lokiMaxBytes {
		t.Fatalf("expected combined wire bytes (%d) > 4 MiB (%d) to prove splitting prevented 4 MiB overflow", totalWireBytes, lokiMaxBytes)
	}

	if len(receivedLines) != eventCount {
		t.Fatalf("received %d log lines, want %d", len(receivedLines), eventCount)
	}
	for i, rawLine := range receivedLines {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(rawLine), &parsed); err != nil {
			t.Fatalf("line[%d] invalid JSON: %v", i, err)
		}
		wantRay := fmt.Sprintf("ray-%02d", i)
		if parsed["ray_id"] != wantRay {
			t.Errorf("line[%d] ray_id = %v, want %s", i, parsed["ray_id"], wantRay)
		}
		if parsed["message"] != rawPayload {
			t.Errorf("line[%d] message corrupted or truncated (len=%d, want=%d)", i, len(fmt.Sprint(parsed["message"])), len(rawPayload))
		}
	}
}

type recordingTCPConn struct {
	net.Conn
	mu         sync.Mutex
	writeSizes []int
}

func (c *recordingTCPConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.mu.Lock()
	c.writeSizes = append(c.writeSizes, len(p))
	c.mu.Unlock()
	return n, err
}

func TestSyslogSink_TCPMultiChunkOver256KiB(t *testing.T) {
	readAllTCPFrames := func(t *testing.T, ln net.Listener) (<-chan [][]byte, <-chan int, <-chan error) {
		t.Helper()
		framesCh := make(chan [][]byte, 1)
		bytesCh := make(chan int, 1)
		errCh := make(chan error, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				errCh <- err
				return
			}
			defer conn.Close()
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			reader := bufio.NewReaderSize(conn, 64*1024)
			var frames [][]byte
			totalBytes := 0
			for {
				line, err := reader.ReadBytes('\n')
				if len(line) > 0 {
					totalBytes += len(line)
					frames = append(frames, line)
				}
				if err != nil {
					if err != io.EOF {
						errCh <- err
						return
					}
					break
				}
			}
			framesCh <- frames
			bytesCh <- totalBytes
			errCh <- nil
		}()
		return framesCh, bytesCh, errCh
	}

	verifyJSONFrames := func(t *testing.T, frames [][]byte, wantRays []string, wantPayloads []string) {
		t.Helper()
		if len(frames) != len(wantRays) {
			t.Fatalf("received %d syslog frames, want %d", len(frames), len(wantRays))
		}
		for i, frame := range frames {
			s := string(frame)
			if !strings.HasPrefix(s, "<") || !strings.HasSuffix(s, "\n") {
				t.Fatalf("frame[%d] malformed RFC5424 framing (len=%d)", i, len(frame))
			}
			if strings.Contains(s, "...[truncated]") {
				t.Fatalf("frame[%d] unexpectedly truncated over TCP", i)
			}
			idx := strings.Index(s, " - - - ")
			if idx < 0 {
				t.Fatalf("frame[%d] missing RFC5424 structured-data delimiter: %q", i, s[:min(len(s), 120)])
			}
			jsonPart := strings.TrimSuffix(s[idx+len(" - - - "):], "\n")
			var ev model.LogEvent
			if err := json.Unmarshal([]byte(jsonPart), &ev); err != nil {
				t.Fatalf("frame[%d] invalid JSON payload: %v", i, err)
			}
			if ev.RayID != wantRays[i] {
				t.Errorf("frame[%d] RayID = %q, want %q", i, ev.RayID, wantRays[i])
			}
			gotUA, _ := ev.Attributes["http.user_agent"].(string)
			if gotUA != wantPayloads[i] {
				t.Errorf("frame[%d] http.user_agent len = %d, want %d", i, len(gotUA), len(wantPayloads[i]))
			}
		}
	}

	t.Run("chunks multiple frames below 256 KiB cap over real TCP", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		defer ln.Close()

		framesCh, bytesCh, errCh := readAllTCPFrames(t, ln)

		sink, err := NewSyslogSink(config.SyslogSinkConfig{
			Enabled: true,
			Network: "tcp",
			Address: ln.Addr().String(),
			Format:  "json",
			Tag:     "cloudflare-telemetry",
		})
		if err != nil {
			t.Fatalf("NewSyslogSink: %v", err)
		}

		rawConn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("net.DialTimeout: %v", err)
		}
		recConn := &recordingTCPConn{Conn: rawConn}
		sink.mu.Lock()
		sink.conn = recConn
		sink.mu.Unlock()

		const numEvents = 20
		payload := strings.Repeat("A", 36*1024)
		events := make([]model.LogEvent, numEvents)
		wantRays := make([]string, numEvents)
		wantPayloads := make([]string, numEvents)
		for i := range events {
			ev := sampleSIEMEvent()
			ev.RayID = fmt.Sprintf("tcp-ray-%02d", i)
			ev.Attributes["http.user_agent"] = payload
			events[i] = ev
			wantRays[i] = ev.RayID
			wantPayloads[i] = payload
		}

		if err := sink.WriteLogs(context.Background(), events); err != nil {
			t.Fatalf("WriteLogs: %v", err)
		}
		if err := sink.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		select {
		case srvErr := <-errCh:
			if srvErr != nil {
				t.Fatalf("TCP server read error: %v", srvErr)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for TCP server EOF")
		}

		recConn.mu.Lock()
		writeSizes := append([]int(nil), recConn.writeSizes...)
		recConn.mu.Unlock()
		if len(writeSizes) < 3 {
			t.Fatalf("expected >= 3 TCP chunks for ~720 KiB payload, got %d (%v)", len(writeSizes), writeSizes)
		}
		for i, sz := range writeSizes {
			if sz > maxTCPSyslogChunkBytes {
				t.Errorf("chunk[%d] size = %d exceeds maxTCPSyslogChunkBytes (%d)", i, sz, maxTCPSyslogChunkBytes)
			}
		}

		totalBytes := <-bytesCh
		if totalBytes <= 2*maxTCPSyslogChunkBytes {
			t.Fatalf("totalBytes = %d, expected > %d", totalBytes, 2*maxTCPSyslogChunkBytes)
		}
		verifyJSONFrames(t, <-framesCh, wantRays, wantPayloads)
	})

	t.Run("black-box dial preserves oversized >256 KiB single event without truncation", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		defer ln.Close()

		framesCh, bytesCh, errCh := readAllTCPFrames(t, ln)

		sink, err := NewSyslogSink(config.SyslogSinkConfig{
			Enabled: true,
			Network: "tcp",
			Address: ln.Addr().String(),
			Format:  "json",
			Tag:     "cloudflare-telemetry",
		})
		if err != nil {
			t.Fatalf("NewSyslogSink: %v", err)
		}

		sizes := []int{140 * 1024, 300 * 1024, 140 * 1024}
		events := make([]model.LogEvent, len(sizes))
		wantRays := make([]string, len(sizes))
		wantPayloads := make([]string, len(sizes))
		for i, sz := range sizes {
			ev := sampleSIEMEvent()
			ev.RayID = fmt.Sprintf("solo-ray-%02d", i)
			p := strings.Repeat("Z", sz)
			ev.Attributes["http.user_agent"] = p
			events[i] = ev
			wantRays[i] = ev.RayID
			wantPayloads[i] = p
		}

		if err := sink.WriteLogs(context.Background(), events); err != nil {
			t.Fatalf("WriteLogs: %v", err)
		}
		if err := sink.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		select {
		case srvErr := <-errCh:
			if srvErr != nil {
				t.Fatalf("TCP server read error: %v", srvErr)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for TCP server EOF")
		}

		totalBytes := <-bytesCh
		if totalBytes <= 2*maxTCPSyslogChunkBytes {
			t.Fatalf("totalBytes = %d, expected > %d", totalBytes, 2*maxTCPSyslogChunkBytes)
		}
		verifyJSONFrames(t, <-framesCh, wantRays, wantPayloads)
	})
}
