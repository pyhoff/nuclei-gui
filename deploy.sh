#!/usr/bin/env bash
set -euo pipefail

# ── colours ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()  { echo -e "${GREEN}==>${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
die()   { echo -e "${RED}[✘]${NC} $*" >&2; exit 1; }

# ── paths ────────────────────────────────────────────────────────────────────
REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
BACKEND_DIR="$REPO_DIR/backend"
SERVICE_NAME="nuclei-gui"
SERVICE_FILE="$REPO_DIR/$SERVICE_NAME.service"
INSTALL_BIN="/usr/local/bin"
APP_USER="${SUDO_USER:-$(whoami)}"

# ── must run as root (or via sudo) ───────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
  exec sudo bash "$0" "$@"
fi

# ── 1. System packages ───────────────────────────────────────────────────────
info "Checking system packages..."
PKGS=()
dpkg -s golang-go &>/dev/null || PKGS+=(golang-go)
dpkg -s git       &>/dev/null || PKGS+=(git)
dpkg -s ca-certificates &>/dev/null || PKGS+=(ca-certificates)

if [[ ${#PKGS[@]} -gt 0 ]]; then
  info "Installing: ${PKGS[*]}"
  apt-get update -qq
  apt-get install -y -qq "${PKGS[@]}"
else
  info "System packages already installed."
fi

GO_BIN="$(command -v go 2>/dev/null || echo '')"
[[ -z "$GO_BIN" ]] && die "Go not found after install — check your apt sources."
info "Go: $(go version)"

# ── 2. ProjectDiscovery tools ─────────────────────────────────────────────────
install_pd_tool() {
  local name="$1"   # e.g. nuclei
  local pkg="$2"    # e.g. github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

  if command -v "$name" &>/dev/null; then
    info "$name already installed: $(command -v "$name")"
    return
  fi

  info "Installing $name..."
  # Run go install as the app user so module cache stays in their home dir
  GOBIN="$INSTALL_BIN" sudo -u "$APP_USER" go install -v "$pkg" 2>&1 | tail -3
  command -v "$name" &>/dev/null || die "$name install failed."
  info "$name installed at $(command -v "$name")"
}

install_pd_tool nuclei    "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
install_pd_tool subfinder "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
install_pd_tool httpx     "github.com/projectdiscovery/httpx/cmd/httpx@latest"

# ── 3. Pull nuclei templates ──────────────────────────────────────────────────
info "Updating nuclei templates..."
sudo -u "$APP_USER" nuclei -update-templates 2>&1 | grep -E 'INF|WRN|ERR' | tail -5 || true

# ── 4. Build nuclei-gui binary ────────────────────────────────────────────────
info "Building nuclei-gui..."
cd "$BACKEND_DIR"
sudo -u "$APP_USER" go build -o nuclei-gui .
chown "$APP_USER":"$APP_USER" nuclei-gui
info "Binary: $BACKEND_DIR/nuclei-gui"

# ── 5. Install & enable systemd service ───────────────────────────────────────
info "Installing systemd service..."
systemctl stop "$SERVICE_NAME" 2>/dev/null || true

cp "$SERVICE_FILE" "/etc/systemd/system/$SERVICE_NAME.service"
systemctl daemon-reload
systemctl enable "$SERVICE_NAME"
systemctl start  "$SERVICE_NAME"

# ── 6. Health check ───────────────────────────────────────────────────────────
sleep 2
STATUS=$(systemctl is-active "$SERVICE_NAME" 2>/dev/null || echo "unknown")

echo ""
if [[ "$STATUS" == "active" ]]; then
  IP=$(hostname -I | awk '{print $1}')
  echo -e "${GREEN}✔  nuclei-gui is running${NC}"
  echo "   UI:       http://$IP:8090"
  echo "   Logs:     journalctl -u $SERVICE_NAME -f"
  echo "   Restart:  systemctl restart $SERVICE_NAME"
  echo "   Redeploy: bash $REPO_DIR/deploy.sh"
else
  echo -e "${RED}✘  Service did not start (status: $STATUS)${NC}"
  journalctl -u "$SERVICE_NAME" -n 20 --no-pager
  exit 1
fi
