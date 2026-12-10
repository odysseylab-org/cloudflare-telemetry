package checkpoint

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/httpclient"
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

	s, err = NewStore(config.CheckpointConfig{
		Type:            "loki",
		LokiURL:         "http://loki:3100",
		LokiJob:         "cloudflare",
		LokiTenantID:    "tenant-1",
		LokiHeaders:     map[string]string{"Authorization": "Bearer secret-tok-1234"},
		LokiMaxLookback: 72 * time.Hour,
	}, nil)
	if err != nil {
		t.Fatalf("loki store: %v", err)
	}
	ls, ok := s.(*LokiStore)
	if !ok {
		t.Fatalf("expected *LokiStore, got %T", s)
	}
	if ls.tenantID != "tenant-1" || ls.maxLookback != 72*time.Hour {
		t.Fatalf("NewStore did not wire tenant/maxLookback: %+v", ls)
	}

	if _, err := NewStore(config.CheckpointConfig{Type: "invalid"}, nil); err == nil {
		t.Fatal("expected error for invalid checkpoint type")
	}
}

func TestMemoryStore(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()

	if _, ok, err := s.Get(ctx, "firewall:zone1"); err != nil || ok {
		t.Fatalf("expected miss on empty store, got ok=%v err=%v", ok, err)
	}

	want := time.Date(2026, 4, 1, 12, 30, 0, 0, time.UTC)
	if err := s.Set(ctx, "firewall:zone1", want); err != nil {
		t.Fatalf("Set: %v", err)
	}

	got, ok, err := s.Get(ctx, "firewall:zone1")
	if err != nil || !ok || !got.Equal(want) {
		t.Fatalf("Get = (%v, %v, %v), want (%v, true, nil)", got, ok, err, want)
	}

	// Verify concurrent reads/writes are race-free.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			key := "k" + strconv.Itoa(n%4)
			_ = s.Set(ctx, key, want.Add(time.Duration(n)*time.Second))
			_, _, _ = s.Get(ctx, key)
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
	if _, ok, err := s.Get(ctx, "audit:acc1"); err != nil || ok {
		t.Fatalf("expected miss on fresh file store, got ok=%v err=%v", ok, err)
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
	got1, ok, err := reloaded.Get(ctx, "audit:acc1")
	if err != nil || !ok || !got1.Equal(ts1) {
		t.Fatalf("reloaded audit:acc1 = (%v, %v, %v), want (%v, true, nil)", got1, ok, err, ts1)
	}
	got2, ok, err := reloaded.Get(ctx, "firewall:zone1")
	if err != nil || !ok || !got2.Equal(ts2) {
		t.Fatalf("reloaded firewall:zone1 = (%v, %v, %v), want (%v, true, nil)", got2, ok, err, ts2)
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

func TestFileStoreConcurrentReadWrite(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "concurrent-checkpoints.json")

	s, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}

	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if err := s.Set(ctx, "seed", base); err != nil {
		t.Fatalf("seed Set: %v", err)
	}

	const writers = 4
	const readers = 8
	const iters = 15

	var wg sync.WaitGroup
	errCh := make(chan error, writers*iters+readers*iters*2)

	for w := 0; w < writers; w++ {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				key := "w" + strconv.Itoa(w) + ":k" + strconv.Itoa(i%3)
				ts := base.Add(time.Duration(w*100+i) * time.Second)
				if err := s.SetBatch(ctx, map[string]time.Time{key: ts}); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}

	for r := 0; r < readers; r++ {
		r := r
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters*2; i++ {
				got, ok, err := s.Get(ctx, "seed")
				if err != nil {
					errCh <- err
					return
				}
				if !ok || !got.Equal(base) {
					errCh <- errors.New("seed checkpoint missing or modified")
					return
				}
				_, _, _ = s.Get(ctx, "w"+strconv.Itoa(r%writers)+":k"+strconv.Itoa(i%3))
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent FileStore error: %v", err)
	}

	reloaded, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("reload NewFileStore: %v", err)
	}
	for w := 0; w < writers; w++ {
		for k := 0; k < 3; k++ {
			key := "w" + strconv.Itoa(w) + ":k" + strconv.Itoa(k)
			got, ok, err := reloaded.Get(ctx, key)
			if err != nil || !ok || got.IsZero() {
				t.Fatalf("reloaded %s = (%v, %v, %v), want present non-zero timestamp", key, got, ok, err)
			}
		}
	}
}

type failingSeqStore struct{}

func (failingSeqStore) Get(context.Context, string) (time.Time, bool, error) {
	return time.Time{}, false, nil
}
func (failingSeqStore) Set(_ context.Context, key string, _ time.Time) error {
	return errors.New("fail:" + key)
}

func TestSetManyJoinsSequentialErrors(t *testing.T) {
	err := SetMany(context.Background(), failingSeqStore{}, map[string]time.Time{
		"a": time.Now(),
		"b": time.Now(),
	})
	if err == nil || !strings.Contains(err.Error(), "fail:a") || !strings.Contains(err.Error(), "fail:b") {
		t.Fatalf("expected joined errors for both keys, got %v", err)
	}
}

func TestLokiStoreZoneMappingHeadersAndObserver(t *testing.T) {
	ctx := context.Background()
	latest := time.Date(2026, 4, 1, 15, 22, 33, 444000000, time.UTC)
	var hits atomic.Int32
	var gotAuth, gotTenant string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/loki/api/v1/query_range" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		gotAuth = r.Header.Get("Authorization")
		gotTenant = r.Header.Get("X-Scope-OrgID")
		q := r.URL.Query()
		if q.Get("limit") != "1" || q.Get("direction") != "backward" {
			t.Errorf("unexpected limit/direction: %v", q)
		}
		if q.Get("start") == "" || q.Get("end") == "" {
			t.Errorf("expected start and end query params, got %v", q)
		}

		var result []map[string]any
		switch q.Get("query") {
		case `{job="cloudflare",dataset="firewall",zone="example.com"}`:
			result = []map[string]any{
				{
					"stream": map[string]string{"job": "cloudflare", "dataset": "firewall", "zone": "example.com"},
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
	store.SetZoneNames(map[string]string{"zone-hex-1": "example.com"})
	store.SetHeaders(map[string]string{
		"Authorization": "Bearer loki-secret-token-1234",
		"x-scope-orgid": "should-be-overridden",
	})
	store.SetTenantID("tenant-override")

	var opCalls atomic.Int32
	store.SetOpObserver(func(op string, opErr error) {
		if op == "get" && opErr == nil {
			opCalls.Add(1)
		}
	})

	// First Get hits Loki with zone="example.com" mapped from zone-hex-1.
	got, ok, err := store.Get(ctx, "firewall:zone-hex-1")
	if err != nil || !ok || !got.Equal(latest) {
		t.Fatalf("first Get = (%v, %v, %v), want (%v, true, nil)", got, ok, err, latest)
	}
	if gotAuth != "Bearer loki-secret-token-1234" || gotTenant != "tenant-override" {
		t.Errorf("headers mismatch: auth=%q tenant=%q", gotAuth, gotTenant)
	}
	if hits.Load() != 1 || opCalls.Load() != 1 {
		t.Fatalf("expected 1 Loki query and 1 opObserver call, got hits=%d ops=%d", hits.Load(), opCalls.Load())
	}

	// Second Get is served from memory cache.
	got2, ok, err := store.Get(ctx, "firewall:zone-hex-1")
	if err != nil || !ok || !got2.Equal(latest) {
		t.Fatalf("cached Get = (%v, %v, %v), want (%v, true, nil)", got2, ok, err, latest)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected cached Get not to query Loki, got %d hits", hits.Load())
	}

	// Empty account-scoped dataset omits zone= and runs progressive lookbacks (24h -> 7d -> 30d).
	if _, ok, err := store.Get(ctx, "access:acc-1"); err != nil || ok {
		t.Fatalf("expected (false, nil) for empty Loki dataset, got ok=%v err=%v", ok, err)
	}
	if _, ok, err := store.Get(ctx, "access:acc-1"); err != nil || ok {
		t.Fatalf("expected cached (false, nil) for empty Loki dataset, got ok=%v err=%v", ok, err)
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
	got3, ok, err := store.Get(ctx, "audit:acc-1")
	if err != nil || !ok || !got3.Equal(newer) {
		t.Fatalf("Get after Set = (%v, %v, %v), want (%v, true, nil)", got3, ok, err, newer)
	}
	if hits.Load() != wantHits {
		t.Fatalf("expected Set to bypass Loki query, got %d hits (want %d)", hits.Load(), wantHits)
	}
}

func TestLokiStoreErrorDoesNotCacheProbedAndRedactsSecrets(t *testing.T) {
	ctx := context.Background()
	const secret = "loki-auth-secret-token-9999"
	var calls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("backend failure with " + secret))
	}))
	defer srv.Close()

	store, err := NewLokiStore(srv.URL, "cloudflare", nil)
	if err != nil {
		t.Fatal(err)
	}
	store.retryCfg.BaseDelay = 5 * time.Millisecond
	store.SetRedactor(httpclient.NewRedactor(secret))
	store.SetHeaders(map[string]string{"Authorization": "Bearer " + secret})

	var errOps atomic.Int32
	store.SetOpObserver(func(op string, opErr error) {
		if op == "get" && opErr != nil {
			errOps.Add(1)
		}
	})

	_, ok, err := store.Get(ctx, "firewall:z1")
	if err == nil || ok {
		t.Fatalf("expected error on 500, got ok=%v err=%v", ok, err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("LokiStore error leaked secret: %s", err.Error())
	}
	if errOps.Load() != 1 {
		t.Errorf("expected 1 error opObserver call, got %d", errOps.Load())
	}

	// Second call must retry Loki because failed lookup must NOT cache probed[key]=true.
	callsBefore := calls.Load()
	_, _, err = store.Get(ctx, "firewall:z1")
	if err == nil {
		t.Fatal("expected error on second attempt")
	}
	if calls.Load() <= callsBefore {
		t.Fatalf("failed lookup was incorrectly cached as probed")
	}
}

func TestLokiStoreRangeLimitAndMaxLookback(t *testing.T) {
	ctx := context.Background()

	t.Run("widening step 400 stops cleanly", func(t *testing.T) {
		var queries atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := queries.Add(1)
			if n == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status": "success",
					"data":   map[string]any{"resultType": "streams", "result": nil},
				})
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("the query time range exceeds the limit (max_query_length=72h)"))
		}))
		defer srv.Close()

		store, err := NewLokiStore(srv.URL, "cloudflare", nil)
		if err != nil {
			t.Fatal(err)
		}
		_, ok, err := store.Get(ctx, "firewall:z1")
		if err != nil || ok {
			t.Fatalf("expected (false, nil) on widening range-limit 400, got ok=%v err=%v", ok, err)
		}
		if queries.Load() != 2 {
			t.Errorf("expected 2 queries (24h empty + 7d range-limit stop), got %d", queries.Load())
		}
	})

	t.Run("step 0 24h range-limit retries once at 1h", func(t *testing.T) {
		ts := time.Date(2026, 12, 10, 11, 45, 0, 0, time.UTC)
		var queries atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := queries.Add(1)
			if n == 1 {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte("query range exceeds max_query_length"))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "success",
				"data": map[string]any{
					"resultType": "streams",
					"result": []map[string]any{{
						"stream": map[string]string{"job": "cloudflare"},
						"values": [][]string{{strconv.FormatInt(ts.UnixNano(), 10), `{}`}},
					}},
				},
			})
		}))
		defer srv.Close()

		store, err := NewLokiStore(srv.URL, "cloudflare", nil)
		if err != nil {
			t.Fatal(err)
		}
		got, ok, err := store.Get(ctx, "firewall:z1")
		if err != nil || !ok || !got.Equal(ts) {
			t.Fatalf("expected 1h fallback success, got (%v, %v, %v)", got, ok, err)
		}
		if queries.Load() != 2 {
			t.Errorf("expected 2 queries (24h 400 -> 1h fallback), got %d", queries.Load())
		}
	})

	t.Run("maxLookback caps and deduplicates progressive windows", func(t *testing.T) {
		var queries atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			queries.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "success",
				"data":   map[string]any{"resultType": "streams", "result": nil},
			})
		}))
		defer srv.Close()

		store, err := NewLokiStore(srv.URL, "cloudflare", nil)
		if err != nil {
			t.Fatal(err)
		}
		store.SetMaxLookback(12 * time.Hour)
		if _, ok, err := store.Get(ctx, "firewall:z1"); err != nil || ok {
			t.Fatalf("got ok=%v err=%v", ok, err)
		}
		if queries.Load() != 1 {
			t.Errorf("expected 1 deduplicated query for maxLookback=12h, got %d", queries.Load())
		}
	})
}
