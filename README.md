# Nuclei GUI

A self-hosted web frontend for running [subfinder](https://github.com/projectdiscovery/subfinder), [httpx](https://github.com/projectdiscovery/httpx), and [nuclei](https://github.com/projectdiscovery/nuclei) recon and vulnerability scans — with results stored in a database and exportable to CSV.

---

## Features

- **Subfinder scan** — passive subdomain enumeration with automatic httpx enrichment (status code, page title, tech stack)
- **Nuclei scan** — run nuclei templates against one or more targets with configurable severity filtering
- **Full scan** — full pipeline: subfinder → httpx → nuclei on every live subdomain discovered
- **Scan All Targets** — run a full pipeline scan across every saved target domain in one click, processed sequentially
- **Findings tab** — browse all nuclei findings filterable by severity (critical / high / medium / low / info)
- **Subdomains tab** — searchable list of all discovered subdomains with status code, title, and tech stack
- **CSV export** — export findings or subdomains to CSV from the UI
- **Persistent storage** — all scan results stored in a PocketBase SQLite database that survives restarts
- **Dedup** — repeated scans update existing records instead of accumulating duplicates
- **Runs as a system service** — systemd unit with auto-restart on failure

---

## Requirements

| Dependency | Version | Purpose |
|---|---|---|
| Go | 1.24+ | Build the backend |
| nuclei | v3.8+ | Vulnerability scanning |
| subfinder | v2.14+ | Subdomain enumeration |
| httpx | v1.9+ | HTTP probing and tech detection |

The deploy script installs all of these automatically.

---

## Quick Start

### 1. Clone / copy the project

```bash
git clone <your-repo-url> /opt/nuclei-gui
cd /opt/nuclei-gui
```

### 2. Deploy

```bash
bash deploy.sh
```

The script will:
- Install `golang-go`, `git`, and `ca-certificates` via apt if missing
- Install `nuclei`, `subfinder`, and `httpx` to `/usr/local/bin` if missing
- Download nuclei templates
- Build the `nuclei-gui` binary from source
- Install and start a systemd service that survives reboots

### 3. Open the UI

```
http://<server-ip>:8090
```

---

## Project Structure

```
nuclei-gui/
├── backend/
│   ├── main.go              # HTTP API handlers, PocketBase setup
│   ├── scanner/
│   │   ├── nuclei.go        # nuclei wrapper
│   │   ├── subfinder.go     # subfinder wrapper
│   │   └── httpx.go         # httpx wrapper (returns structured HttpxResult)
│   ├── pb_public/
│   │   └── index.html       # Single-file React UI (no build step)
│   ├── pb_data/             # PocketBase SQLite database (auto-created)
│   └── go.mod
├── nuclei-gui.service       # systemd unit file
├── deploy.sh                # One-command install/redeploy script
└── README.md
```

---

## API Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/ping` | Health check |
| `POST` | `/api/scan/subfinder` | Run subfinder + httpx enrichment on a domain |
| `POST` | `/api/scan/nuclei` | Run nuclei on one or more targets |
| `POST` | `/api/scan/full` | Full pipeline: subfinder → httpx → nuclei |
| `POST` | `/api/scan/all-targets` | Full pipeline on every saved target |
| `GET` | `/api/collections/*` | PocketBase REST API (scans, findings, subdomains, targets) |

### Example: subfinder scan

```bash
curl -s -X POST http://localhost:8090/api/scan/subfinder \
  -H 'Content-Type: application/json' \
  -d '{"domain": "example.com"}'
```

### Example: nuclei scan

```bash
curl -s -X POST http://localhost:8090/api/scan/nuclei \
  -H 'Content-Type: application/json' \
  -d '{"targets": ["https://example.com"], "severity": ["critical","high","medium","low","info"]}'
```

### Example: full scan

```bash
curl -s -X POST http://localhost:8090/api/scan/full \
  -H 'Content-Type: application/json' \
  -d '{"domain": "example.com", "severity": ["critical","high","medium","low","info"]}'
```

---

## Scan Types

### Subfinder
Runs passive subdomain enumeration then probes each discovered subdomain with httpx to collect status codes, page titles, and tech stack. Results appear in the **Subdomains** tab.

### Nuclei
Runs nuclei templates directly against the targets you provide. Supports severity filtering (`critical`, `high`, `medium`, `low`, `info`). Results appear in the **Findings** tab.

### Full Scan
Chains all three tools together:
1. **subfinder** discovers subdomains
2. **httpx** filters to live hosts and collects metadata
3. **nuclei** scans every live host

If subfinder finds no subdomains, the root domain is probed directly. The scan is capped at 60 minutes for the nuclei step to prevent runaway jobs.

### Scan All Targets
Runs a full pipeline scan across every domain saved in the **Targets** tab, one domain at a time. Progress is visible in the **Scans** tab as each domain completes.

---

## Service Management

```bash
# View live logs
journalctl -u nuclei-gui -f

# Check status
systemctl status nuclei-gui

# Restart
systemctl restart nuclei-gui

# Stop
systemctl stop nuclei-gui

# Redeploy after code changes
bash /opt/nuclei-gui/deploy.sh
```

---

## Data Storage

All data is stored in a PocketBase SQLite database at `backend/pb_data/data.db`.

> **The database is not included in the repo.** PocketBase creates `backend/pb_data/` and all collections automatically on first run. The deploy script handles this — no manual setup required.

| Collection | Contents |
|---|---|
| `targets` | Saved target domains |
| `scans` | Scan history with status and result counts |
| `subdomains` | Discovered subdomains with httpx metadata |
| `findings` | Nuclei findings with severity, template, and matched URL |

The PocketBase admin UI is available at `http://<server-ip>:8090/_/`.

Subdomains are **upserted** — running the same scan twice updates existing rows rather than creating duplicates.

### Backup

To back up all scan data:

```bash
cp backend/pb_data/data.db backup-$(date +%Y%m%d).db
```

---

## Notes

- **No authentication** is configured by default. Restrict access with a firewall rule or reverse proxy (nginx/caddy with basic auth) before exposing to the internet.
- Nuclei runs with `-duc` (disable update check) for faster startup.
- All three tools must be reachable at `/usr/local/bin/`. The deploy script handles this.
- Tool stderr (errors, warnings) is captured and forwarded to the systemd journal so failures are diagnosable with `journalctl -u nuclei-gui -f`.
