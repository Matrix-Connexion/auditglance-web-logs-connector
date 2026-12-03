# AuditGlance Web Logs Connector

Open-source, read-only Go connector for **AuditGlance Web Logs**. It runs on your Linux server or alongside your containers, opens outbound-only mutual TLS connections to AuditGlance, and scans approved local web server logs on demand so your original log files never leave your infrastructure.

## Features

- **Zero inbound ports**: Outbound HTTPS enrollment and mutual TLS (`mTLS`) polling only.
- **Strict Linux sandboxing**: Runs as a dedicated unprivileged system user (`auditglance-weblogs`) with `ProtectSystem=strict`, read-only bind mounts to approved log directories, `CapabilityBoundingSet=`, 25% CPU quota, and 128 MiB memory ceiling.
- **Auto-discovery for bare-metal & Docker**: Automatically discovers **Caddy**, **Nginx**, and **Apache** across:
  - Native `systemd` services writing local log files.
  - Running **Docker Compose** and **standalone Docker** containers—including bind mounts, local volumes, and official container images logging to `stdout`/`stderr` via Docker's `json-file` log driver.
- **Guided setup & ACL remediation**: Interactive installer with `[Y/n]` defaults, built-in SHA-256 verification, and optional read-only `setfacl` setup when the service user lacks permissions on approved log files.
- **Privacy-aware log parsing**: Returns approved paths, error messages and user agents for troubleshooting. The connector removes query strings, fragments and recognizable credentials locally. Sites can separately approve individual query parameters for manual case evidence.

---

## Quick Install (Linux with `systemd`)

1. Open **Sources → Connect source** in your AuditGlance workspace and name your server.
2. Copy the one-command server install snippet shown in the portal (it auto-detects `amd64`/`arm64`, downloads the matching GitHub Release binary, verifies its SHA-256 digest, and launches `sudo ./auditglance-connector install ...`).
3. Choose a discovered web server, Docker Compose service, or standalone container by name. Type the numbers of the logs to approve for each site. Choose **Installation logs** to approve the full scope of that log. Press Enter to skip the server or leave its selection empty.
4. Confirm read-only ACL setup if prompted and paste the one-time enrollment token. The terminal hides the token as you type.
5. Return to the browser. Once the source shows readable streams, open **Search logs** to check a recent request.

For a standard Nginx container using Docker's `json-file` driver, discovery can find the default access and error output even when the Nginx configuration has no log directives. If discovery misses a container log, choose **Add a local log file manually**, enter the Docker log path, and select its output channel. Add stdout and stderr separately when you need both.

If Docker recreates a web server container, run `sudo auditglance-connector configure`. When discovery finds a single replacement for a missing installation-wide log, it offers to update the existing stream and keeps its saved scope.

During `configure`, your existing approvals stay in place when you skip a service or its discovered logs. Use **Existing log streams** to disable a saved stream or pause an approved site on a shared log.

### Make a site available in Logs

**Investigate an incident**, **Explain a traffic change**, and **Traffic history** require a connected source with an enabled site access stream. **Search logs** also accepts installation-wide streams.

1. On the web server, use a dedicated access log for the site or a supported shared access format that records the site hostname. For a new dedicated log, send a request to the site to verify that the server writes to it.
2. Run `sudo auditglance-connector configure`. Approve the discovered site access stream, or use **Add a local log file manually** for a file containing only that site's records. For a shared log, approve only the exact site hostnames that the log identifies. Each physical file or Docker output channel can have one stream configuration.
3. Run `sudo auditglance-connector doctor` to check file access. After the connector publishes the configuration, open Logs and choose the source and site.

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
| `service-jsonl` | Approved installation lifecycle JSONL with `timestamp`, `unit` and `event` |

For Docker containers using the `json-file` logging driver, set `"envelope": "docker-json"` and `"dockerStream": "stdout"` (access) or `"stderr"` (error) on a v2 stream pointing to `/var/lib/docker/containers/<id>/<id>-json.log`.

## Approve endpoint details for case evidence

Manual searches and comparisons can supply an observed endpoint for a case alongside its route template. Concrete path IDs require the workspace’s ID option and an approved path on the host. Query values require the workspace’s query option and an explicit list of parameter names on that site. The default list is empty.

For example, add `"visibleQueryKeys": ["page", "status", "orderId"]` to the relevant `site` entry of your reviewed v2 configuration. Apply the file with `sudo auditglance-connector configure --file /path/to/approved-config.json`. Key names are case-sensitive. A site can approve up to 16 names. An observed endpoint can include up to four approved values of up to 64 characters each. Identifier parameters such as `orderId` also require the workspace’s ID option.

For an approved request to `/orders/42?page=2&status=open`, the route totals stay grouped under `/orders/:id`. With both options enabled, a case can show the observed path `/orders/42` and the approved values `page=2` and `status=open`. Sensitive path prefixes, credential-like fields and URL fragments are excluded. Removing a key or changing a path prefix changes the source configuration revision.

## Opt in to daily traffic totals

Daily totals require approval on the host and in the AuditGlance workspace. In the Linux setup wizard or `sudo auditglance-connector configure`, answer yes when prompted to approve daily traffic counts for a site with an enabled access stream. New approvals default to off. For a reviewed v2 config, set `"dailyTraffic": true` on the relevant `site` in `scopes` and apply it with `sudo auditglance-connector configure --file /path/to/approved-config.json`.

After the connector publishes the configuration, a workspace owner opens **Logs → Traffic history**, selects the source and site, loads a date range, and selects **Enable daily collection**. To stop collection, choose **Disable daily collection** in the workspace, withdraw approval in the host wizard, or remove `dailyTraffic` from the reviewed host config and reapply it.

Collection starts at the current end of the approved access logs after both approvals are in place. It runs in short checks between on-demand searches. The connector sends request totals, HTTP status counts, crawler category counts, and coverage for each workspace calendar day. Raw log entries stay on the host. The first day can be partial, and the current day remains partial. Records written late can update a day while it is still in the local checkpoint.

The connector stores offsets and up to seven workspace calendar days of aggregate counts in its private state directory. If the checkpoint is lost, collection resumes at the current end of the logs under a new collection ID. Numbered rename rotations can continue from an identifiable, readable, uncompressed predecessor. Date-named rotations can contribute observed counts with partial coverage. A missing predecessor, immediate compression, copytruncate, or an unreadable file can leave a partial day. Retain approved rotated files long enough for the connector to finish reading them.

---

## Opt in to systemd service lifecycle events

On a Linux systemd host with the connector already installed, a separate systemd timer can publish lifecycle events for explicitly approved `.service` units. Use one output directory and timer per approved installation. The exported rows contain an RFC3339 UTC timestamp, the exact unit name and one of `started`, `stopped`, `reloaded` or `failed`. The exporter reads structured system-manager entries from PID 1. It skips application output and journal message text. The connector keeps its dedicated unprivileged account and reads only the resulting JSONL file through its approved read-only mount. [systemd journal fields](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html)

Replace the example installation UUID and `nginx.service` below with the same approved installation UUID and its exact systemd unit. Use `systemctl show nginx.service --property=Id --value` to check the canonical unit name. For an installation with multiple approved services, repeat `--unit` once per service.

```sh
sudo install -d -o root -g root -m 0755 /var/lib/auditglance-service-events
sudo install -d -o root -g auditglance-weblogs -m 0750 /var/lib/auditglance-service-events/11111111-1111-4111-8111-111111111111
```

Save this service as `/etc/systemd/system/auditglance-journal-nginx.service` as root.

```ini
[Unit]
Description=Export approved AuditGlance service lifecycle events

[Service]
Type=oneshot
User=root
Group=auditglance-weblogs
ExecStart=/usr/local/bin/auditglance-connector export-service-journal --output-dir /var/lib/auditglance-service-events/11111111-1111-4111-8111-111111111111 --unit nginx.service
TimeoutStartSec=30s
UMask=0077
NoNewPrivileges=yes
PrivateNetwork=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
InaccessiblePaths=-/var/lib/auditglance-web-logs -/etc/auditglance-web-logs
ReadWritePaths=/var/lib/auditglance-service-events/11111111-1111-4111-8111-111111111111
CapabilityBoundingSet=
```

Save this timer as `/etc/systemd/system/auditglance-journal-nginx.timer` as root.

```ini
[Unit]
Description=Refresh the approved AuditGlance service lifecycle snapshot

[Timer]
OnActiveSec=1s
OnUnitActiveSec=1min
AccuracySec=5s

[Install]
WantedBy=timers.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl start auditglance-journal-nginx.service
sudo systemctl enable --now auditglance-journal-nginx.timer
sudo -u auditglance-weblogs head -n 5 /var/lib/auditglance-service-events/11111111-1111-4111-8111-111111111111/events.jsonl
```

A blank file means the exporter found no matching retained lifecycle events. Each successful run replaces the file atomically with up to 10,000 matching journal entries from the previous seven days. The host journal may retain less history. If export fails, the previous snapshot stays readable. Check `systemctl status auditglance-journal-nginx.service` and `systemctl list-timers auditglance-journal-nginx.timer` for exporter status.

Add this stream to the locally reviewed v2 config, using the UUID of the corresponding existing installation scope in `scopeIds`. The scope must use `"kind": "installation"` and reference the installation UUID used above.

```json
{
  "id": "22222222-2222-4222-8222-222222222222",
  "label": "Nginx service lifecycle",
  "path": "/var/lib/auditglance-service-events/11111111-1111-4111-8111-111111111111/events.jsonl",
  "format": "service-jsonl",
  "mode": "installation",
  "scopeIds": ["33333333-3333-4333-8333-333333333333"],
  "enabled": true
}
```

Apply the reviewed config with `sudo auditglance-connector configure --file /path/to/approved-config.json`, then run `sudo auditglance-connector doctor` to verify file access. In Explorer, search the installation scope for Service logs across a period with a known lifecycle event. To disable the export, remove the stream from the reviewed config, reapply it and run `sudo systemctl disable --now auditglance-journal-nginx.timer`.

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
