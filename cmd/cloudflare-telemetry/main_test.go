package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/health"
)

func TestLoggerOutputWriterSelection(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name              string
		output            string
		stdoutSinkEnabled bool
		want              *os.File
	}{
		{"auto without stdout sink", "", false, os.Stdout},
		{"auto with stdout sink", "", true, os.Stderr},
		{"explicit stderr", "stderr", false, os.Stderr},
		{"explicit stdout overrides auto", "stdout", true, os.Stdout},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := loggerOutputWriter(config.LoggingConfig{Output: tc.output}, tc.stdoutSinkEnabled)
			if got != tc.want {
				t.Errorf("loggerOutputWriter(%q, %v) = %v, want %v", tc.output, tc.stdoutSinkEnabled, got, tc.want)
			}
		})
	}

	// Ensure setupLogger constructs non-nil loggers for both json and text formats.
	if l := setupLogger(config.LoggingConfig{Level: "debug", Format: "text", Output: "stderr"}, false); l == nil {
		t.Fatal("setupLogger returned nil")
	}
	if l := setupLogger(config.LoggingConfig{Level: "info", Format: "json"}, true); l == nil {
		t.Fatal("setupLogger returned nil")
	}
}

func TestResolveHealthcheckTargets(t *testing.T) {
	dir := t.TempDir()

	// 1. Explicit override URL bypasses config file.
	got, err := resolveHealthcheckTargets(filepath.Join(dir, "missing.yaml"), "http://127.0.0.1:9999/healthz")
	if err != nil || !reflect.DeepEqual(got, []string{"http://127.0.0.1:9999/healthz"}) {
		t.Fatalf("override URL = (%v, %v)", got, err)
	}

	// 2. Prometheus enabled with default :9108 (skips secret file expansion!).
	promCfg := filepath.Join(dir, "prom.yaml")
	if err := os.WriteFile(promCfg, []byte(`
cloudflare:
  api_token: "${file:/does/not/exist/secret}"
sinks:
  prometheus:
    enabled: true
`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = resolveHealthcheckTargets(promCfg, "")
	want := []string{"http://127.0.0.1:9108/healthz", "http://[::1]:9108/healthz"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("prom config targets = (%v, %v), want %v", got, err, want)
	}

	// 3. Standalone health.listen_addr when Prometheus disabled.
	healthCfg := filepath.Join(dir, "health.yaml")
	if err := os.WriteFile(healthCfg, []byte(`
health:
  listen_addr: "0.0.0.0:9191"
sinks:
  prometheus:
    enabled: false
`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = resolveHealthcheckTargets(healthCfg, "")
	if err != nil || !reflect.DeepEqual(got, []string{"http://127.0.0.1:9191/healthz"}) {
		t.Fatalf("health config targets = (%v, %v)", got, err)
	}

	// 4. Neither Prometheus nor health.listen_addr -> clear error.
	noneCfg := filepath.Join(dir, "none.yaml")
	if err := os.WriteFile(noneCfg, []byte(`
sinks:
  stdout:
    enabled: true
`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = resolveHealthcheckTargets(noneCfg, "")
	if err == nil || !strings.Contains(err.Error(), "no health listener enabled in config") {
		t.Fatalf("expected disabled health listener error, got %v", err)
	}
}

func TestExecuteHealthcheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	if err := executeHealthcheck(context.Background(), "", srv.URL+"/healthz", 2*time.Second); err != nil {
		t.Fatalf("executeHealthcheck failed: %v", err)
	}
}

func TestRunWithHealthServerFastFailOnBindError(t *testing.T) {
	// Occupy a loopback TCP port so health.Server.Start fails immediately on bind.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	healthSrv := health.NewServer(ln.Addr().String(), health.NewTracker())
	healthSrvErrCh := make(chan error, 1)
	go func() {
		healthSrvErrCh <- healthSrv.Start(ctx)
	}()

	runCanceled := make(chan struct{})
	runFn := func(runCtx context.Context) error {
		<-runCtx.Done()
		close(runCanceled)
		return nil
	}

	done := make(chan error, 1)
	go func() {
		done <- runWithHealthServer(ctx, logger, runFn, healthSrvErrCh)
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected fast-fail error on bind collision, got nil")
		}
		if !strings.Contains(err.Error(), "health server listen") {
			t.Errorf("unexpected error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("runWithHealthServer did not fast-fail on health server bind error")
	}

	select {
	case <-runCanceled:
	default:
		t.Fatal("expected runCtx to be canceled when health server failed")
	}

	if !strings.Contains(logBuf.String(), "level=ERROR") || !strings.Contains(logBuf.String(), "health HTTP server exited with error") {
		t.Errorf("expected ERROR log for health server exit, got: %s", logBuf.String())
	}
}

func TestRunWithHealthServerCleanShutdownAndRunnerError(t *testing.T) {
	t.Run("clean shutdown", func(t *testing.T) {
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))
		ctx, cancel := context.WithCancel(context.Background())

		healthSrv := health.NewServer("127.0.0.1:0", health.NewTracker())
		healthSrvErrCh := make(chan error, 1)
		go func() {
			healthSrvErrCh <- healthSrv.Start(ctx)
		}()

		runFn := func(runCtx context.Context) error {
			<-runCtx.Done()
			return nil
		}

		done := make(chan error, 1)
		go func() {
			done <- runWithHealthServer(ctx, logger, runFn, healthSrvErrCh)
		}()

		time.Sleep(30 * time.Millisecond)
		cancel()

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("expected nil on clean shutdown, got %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for clean shutdown")
		}
	})

	t.Run("runner error returns immediately without hanging on healthSrvErrCh", func(t *testing.T) {
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		healthSrv := health.NewServer("127.0.0.1:0", health.NewTracker())
		healthSrvErrCh := make(chan error, 1)
		go func() {
			healthSrvErrCh <- healthSrv.Start(ctx)
		}()
		defer func() {
			shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer shutCancel()
			_ = healthSrv.Shutdown(shutCtx)
		}()

		wantErr := errors.New("zone discovery failed")
		runFn := func(context.Context) error {
			return wantErr
		}

		done := make(chan error, 1)
		go func() {
			done <- runWithHealthServer(ctx, logger, runFn, healthSrvErrCh)
		}()

		select {
		case err := <-done:
			if !errors.Is(err, wantErr) {
				t.Fatalf("got err %v, want %v", err, wantErr)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("runWithHealthServer blocked waiting for health server on runner failure")
		}
	})
}
