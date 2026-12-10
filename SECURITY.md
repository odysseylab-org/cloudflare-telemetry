# Security Policy

## Supported Versions

Security fixes are provided for the latest minor release line and `main`:

| Version | Supported |
| --- | --- |
| `0.3.x` / `main` | Yes |
| `< 0.3.0` | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, report vulnerabilities privately via GitHub Security Advisories:

- https://github.com/odysseylab-org/cloudflare-telemetry/security/advisories/new

Please include:
- A clear description of the issue and affected component(s)
- Steps to reproduce or a minimal proof of concept
- Potential impact and any suggested remediation

We aim to acknowledge reports within **72 hours** and coordinate a fix and disclosure timeline with you before any public advisory is published.

## Least-Privilege Cloudflare API Tokens

`cloudflare-telemetry` is strictly read-only. When creating a Cloudflare API token:

- Use a **Custom API Token** (never the Global API Key).
- Grant **Read** access only to the specific permissions required for your enabled sources (see the permission matrix in [README.md](README.md#minimal-cloudflare-api-token-permissions)). No **Edit** or **Write** permissions are ever needed.
- Restrict **Account Resources** and **Zone Resources** to only the accounts and zones you intend to monitor.
- Supply `CLOUDFLARE_API_TOKEN` via environment variables or a secret manager (e.g., Docker/Kubernetes secrets); never commit tokens to `config.yaml` or version control.
- Rotate tokens periodically and set an expiration policy where supported.

## Container & Runtime Hardening

Published container images (`ghcr.io/odysseylab-org/cloudflare-telemetry`) are built with the following defaults:

- **Minimal base**: `gcr.io/distroless/static-debian12:nonroot` (no shell, no package manager, static Go binary).
- **Non-root execution**: runs as `nonroot:nonroot`.
- **Supply-chain attestations**: release images include SLSA provenance (`provenance: true`) and SBOM (`sbom: true`) attestations.

Recommended deployment controls (shown in [examples/docker-compose.example.yml](examples/docker-compose.example.yml)):

- Mount the root filesystem read-only (`read_only: true`), with a dedicated volume only if using `checkpoint.type: file`.
- Drop all Linux capabilities (`cap_drop: [ALL]`) and set `no-new-privileges:true`.
- Keep the HTTP listener (`:9108` for Prometheus `/metrics`, `/healthz`, and `/readyz`, or standalone `health.listen_addr`) bound to an internal/private network rather than exposed directly to the public internet.
