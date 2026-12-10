package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/checkpoint"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/cloudflare"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/runner"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/sinks"
)

var version = "dev"

func main() {
	configPath := flag.String("config", "/etc/cloudflare-telemetry/config.yaml", "Path to YAML configuration file")
	showVersion := flag.Bool("version", false, "Print version and exit")
	validateOnly := flag.Bool("validate", false, "Validate configuration file and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("cloudflare-telemetry %s\n", version)
		os.Exit(0)
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
	}

	if *validateOnly {
		fmt.Printf("config %s is valid\n", *configPath)
		os.Exit(0)
	}

	logger := setupLogger(cfg.Logging)
	slog.SetDefault(logger)

	logger.Info("starting cloudflare-telemetry", "version", version, "config", *configPath)

	store, err := checkpoint.NewStore(cfg.Checkpoint, logger)
	if err != nil {
		logger.Error("failed to initialize checkpoint store", "error", err)
		os.Exit(1)
	}

	fanout := sinks.NewFanout(nil, nil)
	var promSink *sinks.PrometheusSink

	if cfg.Sinks.OTLP.Enabled {
		otlpSink := sinks.NewOTLPSink(cfg.Sinks.OTLP, nil)
		if cfg.Sinks.OTLP.LogsEndpoint != "" {
			fanout.AddLogSink(otlpSink)
		}
		if cfg.Sinks.OTLP.MetricsEndpoint != "" {
			fanout.AddMetricSink(otlpSink)
		}
	}
	if cfg.Sinks.Loki.Enabled {
		fanout.AddLogSink(sinks.NewLokiSink(cfg.Sinks.Loki, nil))
	}
	if cfg.Sinks.Stdout.Enabled {
		fanout.AddLogSink(sinks.NewStdoutSink(nil))
	}
	if cfg.Sinks.Syslog.Enabled {
		syslogSink, err := sinks.NewSyslogSink(cfg.Sinks.Syslog)
		if err != nil {
			logger.Error("failed to initialize syslog sink", "error", err)
			os.Exit(1)
		}
		fanout.AddLogSink(syslogSink)
		defer func() {
			if err := syslogSink.Close(); err != nil {
				logger.Warn("syslog sink close error", "error", err)
			}
		}()
	}
	if cfg.Sinks.SplunkHEC.Enabled {
		fanout.AddLogSink(sinks.NewSplunkHECSink(cfg.Sinks.SplunkHEC))
	}
	if cfg.Sinks.Webhook.Enabled {
		fanout.AddLogSink(sinks.NewWebhookSink(cfg.Sinks.Webhook))
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if cfg.Sinks.Prometheus.Enabled {
		promSink = sinks.NewPrometheusSink(cfg.Sinks.Prometheus)
		promSink.SetBuildInfo(version)
		fanout.AddMetricSink(promSink)
		if err := promSink.Start(ctx); err != nil {
			logger.Error("failed to start prometheus server", "error", err)
			os.Exit(1)
		}
		logger.Info("prometheus metrics server listening", "addr", promSink.Addr(), "path", cfg.Sinks.Prometheus.Path)
		defer func() {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := promSink.Shutdown(shutdownCtx); err != nil {
				logger.Warn("prometheus server shutdown error", "error", err)
			}
		}()
	}

	cfClient := cloudflare.NewClient(cfg.Cloudflare.BaseURL, cfg.Cloudflare.APIToken, cfg.Cloudflare.Timeout)
	r := runner.New(cfg, cfClient, store, fanout, promSink, logger)

	if err := r.Run(ctx); err != nil {
		logger.Error("runner exited with error", "error", err)
		os.Exit(1)
	}
	logger.Info("cloudflare-telemetry stopped cleanly")
}

func setupLogger(cfg config.LoggingConfig) *slog.Logger {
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
	opts := &slog.HandlerOptions{Level: level}
	if strings.EqualFold(strings.TrimSpace(cfg.Format), "text") {
		return slog.New(slog.NewTextHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, opts))
}
