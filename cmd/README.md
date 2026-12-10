# cmd

## Overview

Application command entrypoints for `cloudflare-telemetry`. This directory groups executable `package main` binaries that parse CLI flags, load configuration, wire internal subsystems, and manage process lifecycle and signal handling.

## Subdirectories & Boundaries

- **cloudflare-telemetry**: [`./cloudflare-telemetry/README.md`](./cloudflare-telemetry/README.md) - CLI binary entrypoint (`package main`) that parses `-config`, `-version`, `-validate`, `-healthcheck`, and `-healthcheck-url` flags, loads and validates YAML configuration, configures `slog` logging, wires the shared HTTP redactor, checkpoint storage, enabled log/metric sinks, `health.Server`, the Cloudflare API client, and `runner.Runner`, and coordinates `SIGINT`/`SIGTERM` shutdown.
