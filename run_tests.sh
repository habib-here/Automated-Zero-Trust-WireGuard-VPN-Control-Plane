#!/usr/bin/env bash
# =============================================================================
# run_tests.sh — Test runner for Zero-Trust WireGuard VPN Control Plane
# Usage: ./run_tests.sh [unit|api|e2e|all]
# Requires: docker compose up -d (for api/e2e), wg command (for keygen)
# =============================================================================

set -euo pipefail

BASE_URL="${BASE_URL:-http://localhost:8000}"
MODE="${1:-all}"
VENV_DIR=".venv"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'

info()  { echo -e "${GREEN}[INFO]${NC} $1"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
error() { echo -e "${RED}[ERROR]${NC} $1"; }

# ── venv bootstrap ────────────────────────────────────────────────────────────
# Creates .venv if missing, activates it, then installs test deps inside it.
# This avoids touching Kali's system Python (netexec, theharvester, etc.).
setup_venv() {
    if [ ! -d "$VENV_DIR" ]; then
        info "Creating virtual environment at ./$VENV_DIR ..."
        python3 -m venv "$VENV_DIR"
    fi

    # Activate — works for both bash and zsh
    # shellcheck disable=SC1091
    source "$VENV_DIR/bin/activate"
    info "venv active: $(which python3)"

    info "Installing test dependencies into venv..."
    pip install -r requirements-test.txt -q
}

# ── Preflight checks ──────────────────────────────────────────────────────────
check_server() {
    info "Checking server at $BASE_URL ..."
    if curl -sf "$BASE_URL/health" > /dev/null 2>&1; then
        info "Server is up ✓"
    else
        error "Server not responding at $BASE_URL"
        error "Run: sudo docker compose up -d --build"
        exit 1
    fi
}

check_wg() {
    if ! command -v wg &> /dev/null; then
        warn "'wg' command not found — peer creation tests will be skipped"
        warn "Fix: sudo apt install -y wireguard-tools"
    fi
}

install_playwright_browsers() {
    info "Checking Playwright browsers..."
    # Only download if chromium isn't already cached
    if ! python3 -m playwright install --dry-run chromium &>/dev/null 2>&1; then
        info "Installing Chromium browser (one-time, ~120 MB)..."
        playwright install chromium --with-deps -q
    else
        info "Chromium already installed ✓"
    fi
}

# ── Test runners ──────────────────────────────────────────────────────────────
run_unit() {
    info "Running unit tests (crypto + validators) — no server needed..."
    pytest tests/test_auth.py tests/test_validators.py \
        --tb=short -v \
        --override-ini="addopts=-v --tb=short"
}

run_api() {
    check_server
    check_wg
    info "Running API integration tests..."
    BASE_URL="$BASE_URL" pytest \
        tests/test_api_auth.py \
        tests/test_api_peers.py \
        tests/test_api_audit.py \
        tests/test_api_wireguard.py \
        tests/test_api_security.py \
        --tb=short -v
}

run_e2e() {
    check_server
    check_wg
    install_playwright_browsers
    info "Running Playwright E2E tests (headless)..."
    BASE_URL="$BASE_URL" pytest tests/e2e/ \
        --tb=short -v \
        --browser chromium
    # Tip: add --headed to watch the browser live
}

run_all() {
    echo ""
    echo "══════════════════════════════════════════════════════════"
    echo "  Zero-Trust WireGuard VPN Control Plane — Test Suite"
    echo "══════════════════════════════════════════════════════════"
    echo ""

    local passed=0 failed=0

    info "=== [1/3] Unit Tests ==="
    if run_unit; then ((passed++)); else ((failed++)); fi

    info "=== [2/3] API Integration Tests ==="
    if run_api; then ((passed++)); else ((failed++)); fi

    info "=== [3/3] E2E Browser Tests ==="
    if run_e2e; then ((passed++)); else ((failed++)); fi

    echo ""
    echo "══════════════════════════════════════════════════════════"
    echo -e "  Suites passed: ${GREEN}${passed}${NC}   failed: ${RED}${failed}${NC}"
    echo "══════════════════════════════════════════════════════════"
    [ "$failed" -eq 0 ]   # exit 0 only if all suites passed
}

# ── Entry point ───────────────────────────────────────────────────────────────
# Must be run from the project root
cd "$(dirname "$0")"

setup_venv

case "$MODE" in
    unit)  run_unit  ;;
    api)   run_api   ;;
    e2e)   run_e2e   ;;
    all)   run_all   ;;
    *)
        echo "Usage: $0 [unit|api|e2e|all]"
        echo ""
        echo "  unit  — crypto + validator unit tests  (no server needed)"
        echo "  api   — API integration tests          (needs: docker compose up -d)"
        echo "  e2e   — Playwright browser tests       (needs: docker compose up -d)"
        echo "  all   — run all three suites"
        exit 1
        ;;
esac
