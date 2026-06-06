# Nuclei GUI

A self-hosted web frontend for running [subfinder](https://github.com/projectdiscovery/subfinder), [httpx](https://github.com/projectdiscovery/httpx), and [nuclei](https://github.com/projectdiscovery/nuclei) recon and vulnerability scans — with results stored per-client in isolated SQLite databases and exportable to CSV.

---

## Features

- **Per-client isolation** — each client gets its own SQLite database; scan data never mixes between engagements
- **Settings tab** — create and delete clients from the UI; no config files or CLI needed
- **Subfinder scan** — passive subdomain enumeration with automatic httpx enrichment (status code, page title, tech stack)
- **Nuclei scan** — run nuclei templates against one or more targets with configurable severity filtering
- **Full scan** — full pipeline: subfinder → httpx → nuclei on every live subdomain discovered
- **Scan All Targets** — run a full pipeline scan across every saved target for a client in one click, processed sequentially
- **Findings tab** — browse all nuclei findings filterable by severity (critical / high / medium / low / info)
- **Subdomains tab** — searchable list of all discovered subdomains with status code, title, and tech stack
- **CSV export** — export findings or subdomains to CSV from the UI
- **Dedup** — repeated scans update existing subdomain records instead of accumulating duplicates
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

### 4. First-time setup

On first visit the app shows a **"First-time setup"** screen. Enter a name, email, and password to create the admin account. After that you'll be taken to the login screen — sign in with those credentials.

### 5. Create your first client

Click **⚙ Settings** in the nav bar, type a client name, and click **+ Add Client**. The app will auto-select the new client and take you to the Dashboard.

---

## Project Structure

```
nuclei-gui/
├── backend/
│   ├── main.go              # HTTP API handlers, PocketBase setup, route registration
│   ├── clientdb/
│   │   └── db.go            # Per-client SQLite open/init/CRUD (targets, scans, findings, subdomains)
│   ├── scanner/
│   │   ├── nuclei.go        # nuclei wrapper
│   │   ├── subfinder.go     # subfinder wrapper
│   │   └── httpx.go         # httpx wrapper
│   ├── pb_public/
│   │   └── index.html       # Single-file React UI (no build step)
│   ├── pb_data/
│   │   ├── data.db          # PocketBase DB — stores client registry only
│   │   └── clients/         # Per-client SQLite files (<client-id>.db)
│   └── go.mod
├── nuclei-gui.service       # systemd unit file
├── deploy.sh                # One-command install/redeploy script
└── README.md
```

---

## API Endpoints

All endpoints except `/api/setup` and `/api/bootstrap` require `Authorization: Bearer <token>`. Admin-only endpoints return `403` for analyst-role users.

### Auth & setup (public)

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/setup` | Returns `{"needs_setup": bool}` — true when no users exist |
| `POST` | `/api/bootstrap` | Create first admin `{"email","password","name"}` — works once only |

### Client management (admin: create/delete; analysts: read own)

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/clients` | List clients (analysts see only their assigned ones) |
| `POST` | `/api/clients` | Create a client `{"name": "Acme Corp"}` — admin only |
| `DELETE` | `/api/clients/:id` | Delete client and its database file — admin only |

### User management (admin only)

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/users` | List all users |
| `POST` | `/api/users` | Create user `{"email","password","name","role","allowed_clients"}` |
| `PATCH` | `/api/users/:id` | Update role or allowed_clients |
| `DELETE` | `/api/users/:id` | Delete user |

### Per-client data

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/clients/:id/targets` | List saved targets |
| `POST` | `/api/clients/:id/targets` | Add a target `{"domain": "example.com"}` |
| `DELETE` | `/api/clients/:id/targets/:targetId` | Remove a target |
| `GET` | `/api/clients/:id/scans` | List scan history |
| `GET` | `/api/clients/:id/findings` | List nuclei findings (filter by `?scan_id=`) |
| `GET` | `/api/clients/:id/subdomains` | List subdomains (filter by `?domain=`) |

### Per-client scans

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/clients/:id/scan/subfinder` | Run subfinder + httpx on a domain |
| `POST` | `/api/clients/:id/scan/nuclei` | Run nuclei on one or more targets |
| `POST` | `/api/clients/:id/scan/full` | Full pipeline: subfinder → httpx → nuclei |
| `POST` | `/api/clients/:id/scan/all-targets` | Full pipeline on every saved target |

### Example: full scan for a client

```bash
# Get client ID
CLIENT_ID=$(curl -s http://localhost:8090/api/clients | jq -r '.[0].id')

# Run full scan
curl -s -X POST http://localhost:8090/api/clients/$CLIENT_ID/scan/full \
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

If subfinder finds no subdomains, the root domain is probed directly. The nuclei step is capped at 60 minutes to prevent runaway jobs.

### Scan All Targets
Runs a full pipeline scan across every domain saved in the **Targets** tab for the selected client, one domain at a time. Progress is visible in the **Scans** tab as each domain completes.

---

## Data Storage

PocketBase's `pb_data/data.db` holds only the client registry (name → ID). Each client's scan data lives in its own file:

```
pb_data/clients/<client-id>.db
```

| Table | Contents |
|---|---|
| `targets` | Saved target domains |
| `scans` | Scan history with status and result counts |
| `subdomains` | Discovered subdomains with httpx metadata |
| `findings` | Nuclei findings with severity, template, and matched URL |

Databases are created automatically when a client is added. Deleting a client from Settings removes its database file immediately.

### Backup

To back up a specific client:

```bash
cp backend/pb_data/clients/<client-id>.db backup-client-$(date +%Y%m%d).db
```

To back up everything:

```bash
tar czf nuclei-backup-$(date +%Y%m%d).tar.gz backend/pb_data/
```

---

## Service Management

```bash
# View live logs
journalctl -u nuclei-gui -f

# Check status
systemctl status nuclei-gui

# Restart
sudo systemctl restart nuclei-gui

# Redeploy after code changes
bash /opt/nuclei-gui/deploy.sh
```

---

## Authentication & RBAC

The app uses PocketBase's built-in auth. All routes require a valid session token.

### Roles

| Role | Capabilities |
|---|---|
| **Admin** | Full access — manage clients, manage users, run scans, view all data |
| **Analyst** | Access only to clients explicitly assigned to them; no Settings tab |

### First-time setup

On first visit the app detects no users exist and shows a bootstrap screen to create the initial admin account. This only appears once.

### Managing users (admin only)

Go to **⚙ Settings → Users**. From there you can:
- Create users (name, email, password, role)
- Change a user's role via the inline dropdown
- Assign client access to analysts — click the "N clients ▾" button to toggle which clients they can see
- Delete users (you cannot delete your own account)

### Token behaviour

- Tokens are stored in `localStorage` and sent as `Authorization: Bearer <token>` on every request
- A 401 response anywhere automatically clears the token and returns to the login screen
- Tokens follow PocketBase's default expiry (7 days)

---

## Notes

- Nuclei runs with `-duc` (disable update check) for faster startup.
- All three tools must be reachable at `/usr/local/bin/`. The deploy script handles this.
- Tool stderr is captured and forwarded to the systemd journal — diagnose failures with `journalctl -u nuclei-gui -f`.
- The app runs as a **systemd service** — it is production, not a dev server. There is no separate dev mode.
