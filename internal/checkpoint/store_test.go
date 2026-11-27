package checkpoint

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
)

func TestNewStore(t *testing.T) {
	s, err := NewStore(config.CheckpointConfig{Type: "memory"}, nil)
	if err != nil {
		t.Fatalf("memory store: %v", err)
	}
	if _, ok := s.(*MemoryStore); !ok {
		t.Fatalf("expected *MemoryStore, got %T", s)
	}

	filePath := filepath.Join(t.TempDir(), "cp.json")
	s, err = NewStore(config.CheckpointConfig{Type: "file", FilePath: filePath}, nil)
	if err != nil {
		t.Fatalf("file store: %v", err)
	}
	if _, ok := s.(*FileStore); !ok {
		t.Fatalf("expected *FileStore, got %T", s)
	}

	s, err = NewStore(config.CheckpointConfig{Type: "loki", LokiURL: "http://loki:3100", LokiJob: "cloudflare"}, nil)
	if err != nil {
		t.Fatalf("loki store: %v", err)
	}
	if _, ok := s.(*LokiStore); !ok {
		t.Fatalf("expected *LokiStore, got %T", s)
	}

	if _, err := NewStore(config.CheckpointConfig{Type: "invalid"}, nil); err == nil {
		t.Fatal("expected error for invalid checkpoint type")
	}
}

func TestMemoryStore(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()

	if _, ok := s.Get(ctx, "firewall:zone1"); ok {
		t.Fatal("expected miss on empty store")
	}

	want := time.Date(2026, 4, 1, 12, 30, 0, 0, time.UTC)
	if err := s.Set(ctx, "firewall:zone1", want); err != nil {
		t.Fatalf("Set: %v", err)
	}

	got, ok := s.Get(ctx, "firewall:zone1")
	if !ok || !got.Equal(want) {
		t.Fatalf("Get = (%v, %v), want (%v, true)", got, ok, want)
	}

	// Verify concurrent reads/writes are race-free.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			key := "k" + strconv.Itoa(n%4)
			_ = s.Set(ctx, key, want.Add(time.Duration(n)*time.Second))
			_, _ = s.Get(ctx, key)
		}(i)
	}
	wg.Wait()
}

func TestFileStore(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "checkpoints.json")

	s, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	if _, ok := s.Get(ctx, "audit:acc1"); ok {
		t.Fatal("expected miss on fresh file store")
	}

	ts1 := time.Date(2026, 4, 1, 10, 0, 0, 123456000, time.UTC)
	ts2 := time.Date(2026, 4, 1, 10, 5, 0, 0, time.UTC)
	if err := s.Set(ctx, "audit:acc1", ts1); err != nil {
		t.Fatalf("Set ts1: %v", err)
	}
	if err := s.Set(ctx, "firewall:zone1", ts2); err != nil {
		t.Fatalf("Set ts2: %v", err)
	}

	// Reload from disk and verify persistence.
	reloaded, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("reload NewFileStore: %v", err)
	}
	got1, ok := reloaded.Get(ctx, "audit:acc1")
	if !ok || !got1.Equal(ts1) {
		t.Fatalf("reloaded audit:acc1 = (%v, %v), want (%v, true)", got1, ok, ts1)
	}
	got2, ok := reloaded.Get(ctx, "firewall:zone1")
	if !ok || !got2.Equal(ts2) {
		t.Fatalf("reloaded firewall:zone1 = (%v, %v), want (%v, true)", got2, ok, ts2)
	}

	// Ensure no leftover temp files remain.
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "checkpoints.json" {
		t.Fatalf("unexpected files in checkpoint dir: %v", entries)
	}
}

func TestLokiStore(t *testing.T) {
	ctx := context.Background()
	latest := time.Date(2026, 4, 1, 15, 22, 33, 444000000, time.UTC)
	var hits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/loki/api/v1/query_range" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		q := r.URL.Query()
		if q.Get("limit") != "1" || q.Get("direction") != "backward" {
			t.Errorf("unexpected limit/direction: %v", q)
		}
		if q.Get("start") == "" || q.Get("end") == "" {
			t.Errorf("expected start and end query params, got %v", q)
		}

		var result []map[string]any
		switch q.Get("query") {
		case `{job="cloudflare",dataset="firewall"}`:
			result = []map[string]any{
				{
					"stream": map[string]string{"job": "cloudflare", "dataset": "firewall"},
					"values": [][]string{
						{strconv.FormatInt(latest.UnixNano(), 10), `{"ray_id":"abc"}`},
					},
				},
			}
		case `{job="cloudflare",dataset="access"}`:
			result = nil
		default:
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data": map[string]any{
				"resultType": "streams",
				"result":     result,
			},
		})
	}))
	defer srv.Close()

	store, err := NewLokiStore(srv.URL, "cloudflare", nil)
	if err != nil {
		t.Fatalf("NewLokiStore: %v", err)
	}

	// First Get hits Loki and returns latest timestamp.
	got, ok := store.Get(ctx, "firewall:zone-1")
	if !ok || !got.Equal(latest) {
		t.Fatalf("first Get = (%v, %v), want (%v, true)", got, ok, latest)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 Loki query, got %d", hits.Load())
	}

	// Second Get is served from memory cache.
	got2, ok := store.Get(ctx, "firewall:zone-1")
	if !ok || !got2.Equal(latest) {
		t.Fatalf("cached Get = (%v, %v), want (%v, true)", got2, ok, latest)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected cached Get not to query Loki, got %d hits", hits.Load())
	}

	// Empty dataset runs progressive lookbacks (24h -> 7d -> 30d = 3 queries), then caches probed state.
	if _, ok := store.Get(ctx, "access:acc-1"); ok {
		t.Fatal("expected false for empty Loki dataset")
	}
	if _, ok := store.Get(ctx, "access:acc-1"); ok {
		t.Fatal("expected cached false for empty Loki dataset")
	}
	wantHits := int32(1 + len(lokiProgressiveLookbacks))
	if hits.Load() != wantHits {
		t.Fatalf("expected %d total Loki queries, got %d", wantHits, hits.Load())
	}

	// Set updates memory cache and prevents Loki lookup for a new key.
	newer := latest.Add(5 * time.Minute)
	if err := store.Set(ctx, "audit:acc-1", newer); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got3, ok := store.Get(ctx, "audit:acc-1")
	if !ok || !got3.Equal(newer) {
		t.Fatalf("Get after Set = (%v, %v), want (%v, true)", got3, ok, newer)
	}
	if hits.Load() != wantHits {
		t.Fatalf("expected Set to bypass Loki query, got %d hits (want %d)", hits.Load(), wantHits)
	}
}
