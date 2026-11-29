# AuditGlance Web Logs Connector

Open-source, read-only Go connector for **AuditGlance Web Logs**. It runs on your Linux server or alongside your containers, opens outbound-only mutual TLS connections to AuditGlance, and scans approved local web server logs on demand so your original log files never leave your infrastructure.

## Features

- **Zero inbound ports**: Outbound HTTPS enrollment and mutual TLS (`mTLS`) polling only.
- **Strict Linux sandboxing**: Runs as a dedicated unprivileged system user (`auditglance-weblogs`) with `ProtectSystem=strict`, read-only bind mounts to approved log directories, `CapabilityBoundingSet=`, 25% CPU quota, and 128 MiB memory ceiling.
- **Auto-discovery for bare-metal & Docker**: Automatically discovers **Caddy**, **Nginx**, and **Apache** across:
  - Native `systemd` services writing local log files.
  - Running **Docker Compose** and **standalone Docker** containers—including bind mounts, local volumes, and official container images logging to `stdout`/`stderr` via Docker's `json-file` log driver.
- **Guided setup & ACL remediation**: Interactive installer with `[Y/n]` defaults, built-in SHA-256 verification, and optional read-only `setfacl` setup when the service user lacks permissions on approved log files.
- **Privacy-aware log parsing**: Preserves real URLs (including UUIDs and slugs), error messages, and user agents for troubleshooting while stripping query strings, fragments, JWTs, API keys, and credential path segments locally.

---

## Quick Install (Linux with `systemd`)

1. Open **Sources → Connect source** in your AuditGlance workspace and name your server.
2. Copy the one-command server install snippet shown in the portal (it auto-detects `amd64`/`arm64`, downloads the matching GitHub Release binary, verifies its SHA-256 digest, and launches `sudo ./auditglance-connector install ...`).
3. Review discovered web servers and log streams, confirm read-only ACL setup if prompted, and paste the one-time enrollment token when prompted (echo is disabled).

### Host management commands

```sh
# Check log file readability, rotations, and mTLS transport
sudo auditglance-connector doctor

# Re-run interactive discovery or apply a reviewed v2 config file
sudo auditglance-connector configure
sudo auditglance-connector configure --file /path/to/approved-config.json

# Upgrade the installed binary in place (keeps config & mTLS identity)
sudo ./auditglance-connector-linux-amd64 upgrade

# Stop and cleanly remove the connector (never touches your web server logs)
sudo auditglance-connector uninstall
```

---

## Docker / Compose (Docker Hub)

Multi-arch images (`linux/amd64`, `linux/arm64`) are published to Docker Hub via [`.github/workflows/release-connector.yml`](.github/workflows/release-connector.yml).

```yaml
services:
  auditglance-connector:
    image: <dockerhub-namespace>/auditglance-connector:latest
    restart: unless-stopped
    read_only: true
    volumes:
      - ./auditglance-connector.json:/etc/auditglance-web-logs/connector.json:ro
      - auditglance-state:/var/lib/auditglance-web-logs
      # Mount your web server log directory or /var/lib/docker/containers:ro
      - /var/log/nginx:/var/log/nginx:ro

volumes:
  auditglance-state:
```

Enroll once with a private `0600` token file, then start the service:

```sh
docker compose run --rm -v "$(pwd)/token.txt:/run/enroll.token:ro" auditglance-connector \
  -config /etc/auditglance-web-logs/connector.json \
  -enroll-token-file /run/enroll.token -enroll-only
rm -f token.txt
docker compose up -d auditglance-connector
```

---

## Supported Log Formats

| Format | Input |
| --- | --- |
| `caddy-access` | Caddy JSON access log (supports shared multi-site host attribution) |
| `caddy-error` | Caddy JSON error log |
| `nginx-access` | Nginx `combined` access log |
| `nginx-vhost-access` | `$server_name` + space + Nginx `combined` access log |
| `nginx-error` | Nginx standard error log (requires IANA `parseTimezone`) |
| `apache-access` | Apache `combined` access log |
| `apache-vhost-access` | `%v` (or `%v:%p`) + space + Apache `combined` access log |
| `apache-error` | Apache HTTP Server 2.4 standard error log (requires IANA `parseTimezone`) |
| `auth-jsonl` | Application sign-in JSONL (`at`/`timestamp`, `ip`, `outcome`: `success`/`failure`/`throttled`) |

For Docker containers using the `json-file` logging driver, set `"envelope": "docker-json"` and `"dockerStream": "stdout"` (access) or `"stderr"` (error) on a v2 stream pointing to `/var/lib/docker/containers/<id>/<id>-json.log`.

---

## Building & Testing From Source

Requires Go 1.24 or newer.

```sh
# Run all unit tests
go test -v ./...

# Build static Linux binary
CGO_ENABLED=0 go build -trimpath -o auditglance-connector .

# Build multi-arch release binaries + manifest.json
bash ./release.sh 0.3.0 ./dist
```

## Publishing Releases (GitHub Releases + Docker Hub)

Tag a release (e.g., `git tag v0.3.0 && git push origin v0.3.0`). The included GitHub Actions workflow runs `go test -race ./...`, uploads `auditglance-connector-linux-amd64`, `auditglance-connector-linux-arm64`, `manifest.json`, and `SHA256SUMS` to GitHub Releases, and pushes multi-arch images to Docker Hub when `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` repository secrets are configured (optional repository variable `DOCKERHUB_NAMESPACE` overrides the target Docker Hub namespace).
