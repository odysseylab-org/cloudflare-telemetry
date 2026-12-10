package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/checkpoint"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/cloudflare"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/health"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/httpclient"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/runner"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/sinks"
)

var version = "dev"

type loggedError struct {
	err error
}

func (e *loggedError) Error() string {
	return e.err.Error()
}

func (e *loggedError) Unwrap() error {
	return e.err
}

func main() {
	if err := run(); err != nil {
		var le *loggedError
		if !errors.As(err, &le) {
			fmt.Fprintf(os.Stderr, "%v\n", err)
		}
		os.Exit(1)
	}
}

func run() error {
	configPath := flag.String("config", "/etc/cloudflare-telemetry/config.yaml", "Path to YAML configuration file")
	showVersion := flag.Bool("version", false, "Print version and exit")
	validateOnly := flag.Bool("validate", false, "Validate configuration file and exit")
	runHealthcheck := flag.Bool("healthcheck", false, "Probe local /healthz endpoint over loopback and exit")
	healthcheckURL := flag.String("healthcheck-url", "", "Override target URL for -healthcheck (default derived from config)")
	flag.Parse()

	if *showVersion {
		fmt.Printf("cloudflare-telemetry %s\n", version)
		return nil
	}

	if *runHealthcheck {
		if err := executeHealthcheck(context.Background(), *configPath, *healthcheckURL, 3*time.Second); err != nil {
			return fmt.Errorf("healthcheck failed: %w", err)
		}
		return nil
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return fmt.Errorf("config error: %w", err)
	}

	if *validateOnly {
		fmt.Printf("config %s is valid\n", *configPath)
		return nil
	}

	logger := setupLogger(cfg.Logging, cfg.Sinks.Stdout.Enabled)
	slog.SetDefault(logger)

	logger.Info("starting cloudflare-telemetry", "version", version, "config", *configPath)

	redactor := httpclient.NewRedactor(cfg.Secrets...)

	store, err := checkpoint.NewStore(cfg.Checkpoint, logger)
	if err != nil {
		logger.Error("failed to initialize checkpoint store", "error", err)
		return &loggedError{err: err}
	}
	if rs, ok := store.(interface{ SetRedactor(*httpclient.Redactor) }); ok {
		rs.SetRedactor(redactor)
	}

	fanout := sinks.NewFanout(nil, nil)
	var metricsRec runner.MetricsRecorder
	var promSink *sinks.PrometheusSink

	if cfg.Sinks.OTLP.Enabled {
		otlpSink := sinks.NewOTLPSink(cfg.Sinks.OTLP, nil)
		otlpSink.SetRedactor(redactor)
		req := cfg.Sinks.OTLP.IsRequired()
		if cfg.Sinks.OTLP.LogsEndpoint != "" {
			fanout.AddLogSink(otlpSink, req)
		}
		if cfg.Sinks.OTLP.MetricsEndpoint != "" {
			fanout.AddMetricSink(otlpSink, req)
		}
	}
	if cfg.Sinks.Loki.Enabled {
		lokiSink := sinks.NewLokiSink(cfg.Sinks.Loki, nil)
		lokiSink.SetRedactor(redactor)
		fanout.AddLogSink(lokiSink, cfg.Sinks.Loki.IsRequired())
	}
	if cfg.Sinks.Stdout.Enabled {
		fanout.AddLogSink(sinks.NewStdoutSink(nil), true)
	}
	if cfg.Sinks.Syslog.Enabled {
		syslogSink, err := sinks.NewSyslogSink(cfg.Sinks.Syslog)
		if err != nil {
			logger.Error("failed to initialize syslog sink", "error", err)
			return &loggedError{err: err}
		}
		syslogSink.SetVersion(version)
		fanout.AddLogSink(syslogSink, cfg.Sinks.Syslog.IsRequired())
		defer func() {
			if err := syslogSink.Close(); err != nil {
				logger.Warn("syslog sink close error", "error", err)
			}
		}()
	}
	if cfg.Sinks.SplunkHEC.Enabled {
		splunkSink := sinks.NewSplunkHECSink(cfg.Sinks.SplunkHEC)
		splunkSink.SetRedactor(redactor)
		fanout.AddLogSink(splunkSink, cfg.Sinks.SplunkHEC.IsRequired())
	}
	if cfg.Sinks.Webhook.Enabled {
		webhookSink := sinks.NewWebhookSink(cfg.Sinks.Webhook)
		webhookSink.SetRedactor(redactor)
		fanout.AddLogSink(webhookSink, cfg.Sinks.Webhook.IsRequired())
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if cfg.Sinks.Prometheus.Enabled {
		promSink = sinks.NewPrometheusSink(cfg.Sinks.Prometheus)
		promSink.SetBuildInfo(version)
		fanout.AddMetricSink(promSink, true)
		// Assign only when enabled so disabled Prometheus passes a true nil interface to runner.New.
		metricsRec = promSink
	}

	healthTracker := health.NewTracker()
	var healthSrv *health.Server
	var healthSrvErrCh chan error
	if listenAddr, enabled := cfg.EffectiveHealthListenAddr(); enabled {
		healthSrv = health.NewServer(listenAddr, healthTracker)
		if promSink != nil {
			healthSrv.MountMetrics(cfg.Sinks.Prometheus.Path, promSink.MetricsHandler())
		}
		healthSrvErrCh = make(chan error, 1)
		go func() {
			healthSrvErrCh <- healthSrv.Start(ctx)
		}()
		logger.Info("health HTTP server starting",
			"addr", listenAddr,
			"metrics_enabled", promSink != nil,
			"metrics_path", cfg.Sinks.Prometheus.Path,
		)
		defer func() {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := healthSrv.Shutdown(shutdownCtx); err != nil {
				logger.Warn("health HTTP server shutdown error", "error", err)
			}
		}()
	}

	cfClient := cloudflare.NewClient(cfg.Cloudflare.BaseURL, cfg.Cloudflare.APIToken, cfg.Cloudflare.Timeout)
	cfClient.SetVersion(version)
	cfClient.SetRedactor(redactor)

	r := runner.New(cfg, cfClient, store, fanout, metricsRec, logger)
	r.SetHealthReporter(healthTracker)

	if err := runWithHealthServer(ctx, logger, r.Run, healthSrvErrCh); err != nil {
		return err
	}
	logger.Info("cloudflare-telemetry stopped cleanly")
	return nil
}

func runWithHealthServer(
	ctx context.Context,
	logger *slog.Logger,
	runFn func(context.Context) error,
	healthSrvErrCh <-chan error,
) error {
	if healthSrvErrCh == nil {
		if err := runFn(ctx); err != nil {
			logger.Error("runner exited with error", "error", err)
			return &loggedError{err: err}
		}
		return nil
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- runFn(runCtx)
	}()

	select {
	case srvErr := <-healthSrvErrCh:
		if srvErr != nil && !errors.Is(srvErr, http.ErrServerClosed) && ctx.Err() == nil {
			logger.Error("health HTTP server exited with error", "error", srvErr)
			cancelRun()
			<-runErrCh
			return &loggedError{err: srvErr}
		}
		if runErr := <-runErrCh; runErr != nil {
			logger.Error("runner exited with error", "error", runErr)
			return &loggedError{err: runErr}
		}
		if srvErr != nil && !errors.Is(srvErr, http.ErrServerClosed) {
			logger.Error("health HTTP server exited with error", "error", srvErr)
			return &loggedError{err: srvErr}
		}
		return nil

	case runErr := <-runErrCh:
		if runErr != nil {
			logger.Error("runner exited with error", "error", runErr)
			return &loggedError{err: runErr}
		}
		if srvErr := <-healthSrvErrCh; srvErr != nil && !errors.Is(srvErr, http.ErrServerClosed) {
			logger.Error("health HTTP server exited with error", "error", srvErr)
			return &loggedError{err: srvErr}
		}
		return nil
	}
}

func resolveHealthcheckTargets(configPath, overrideURL string) ([]string, error) {
	if u := strings.TrimSpace(overrideURL); u != "" {
		return []string{u}, nil
	}
	addr, err := config.LoadHealthListenAddr(configPath)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(addr) == "" {
		return nil, errors.New("no health listener enabled in config")
	}
	return health.ResolveLocalHealthURLs(addr)
}

func executeHealthcheck(ctx context.Context, configPath, overrideURL string, timeout time.Duration) error {
	targets, err := resolveHealthcheckTargets(configPath, overrideURL)
	if err != nil {
		return err
	}
	return health.RunHealthcheck(ctx, targets, timeout)
}

func loggerOutputWriter(cfg config.LoggingConfig, stdoutSinkEnabled bool) io.Writer {
	switch strings.ToLower(strings.TrimSpace(cfg.Output)) {
	case "stderr":
		return os.Stderr
	case "stdout":
		return os.Stdout
	default:
		if stdoutSinkEnabled {
			return os.Stderr
		}
		return os.Stdout
	}
}

func setupLogger(cfg config.LoggingConfig, stdoutSinkEnabled bool) *slog.Logger {
	var level slog.Level
	switch strings.ToLower(strings.TrimSpace(cfg.Level)) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}
	w := loggerOutputWriter(cfg, stdoutSinkEnabled)
	opts := &slog.HandlerOptions{Level: level}
	if strings.EqualFold(strings.TrimSpace(cfg.Format), "text") {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}
