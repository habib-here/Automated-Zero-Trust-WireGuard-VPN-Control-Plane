#!/usr/bin/env bash
# =============================================================================
# run_tests.sh — Test runner for Zero-Trust WireGuard VPN Control Plane
# Usage: ./run_tests.sh [unit|api|e2e|all]
# Requires: docker compose up -d (for api/e2e), wg command (for keygen)
# =============================================================================

set -euo pipefail

BASE_URL="${BASE_URL:-http://localhost:8000}"
MODE="${1:-all}"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'

info()    { echo -e "${GREEN}[INFO]${NC} $1"; }
warn()    { echo -e "${YELLOW}[WARN]${NC} $1"; }
error()   { echo -e "${RED}[ERROR]${NC} $1"; }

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
        warn "'wg' command not found — WireGuard key generation will be skipped"
        warn "Install: sudo apt install -y wireguard-tools"
    fi
}

install_deps() {
    info "Installing test dependencies..."
    pip install -r requirements-test.txt --break-system-packages -q
}

# ── Test runners ──────────────────────────────────────────────────────────────
run_unit() {
    info "Running unit tests (crypto + validators)..."
    pytest tests/test_auth.py tests/test_validators.py \
        -m unit \
        --tb=short -v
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
        -m api \
        --tb=short -v
}

run_e2e() {
    check_server
    check_wg
    info "Installing Playwright browsers (first run only)..."
    playwright install chromium --with-deps -q 2>/dev/null || true
    info "Running Playwright E2E tests..."
    BASE_URL="$BASE_URL" pytest tests/e2e/ \
        -m e2e \
        --tb=short -v \
        --headed    # remove this flag for CI (headless)
}

run_all() {
    echo ""
    echo "══════════════════════════════════════════════════"
    echo "  Zero-Trust WireGuard VPN — Full Test Suite"
    echo "══════════════════════════════════════════════════"
    echo ""
    run_unit  || true
    run_api   || true
    run_e2e   || true
    echo ""
    info "All test suites complete."
}

# ── Entry point ───────────────────────────────────────────────────────────────
install_deps

case "$MODE" in
    unit)  run_unit  ;;
    api)   run_api   ;;
    e2e)   run_e2e   ;;
    all)   run_all   ;;
    *)
        echo "Usage: $0 [unit|api|e2e|all]"
        echo ""
        echo "  unit  — crypto + validator unit tests (no server needed)"
        echo "  api   — API integration tests     (requires: docker compose up -d)"
        echo "  e2e   — Playwright browser tests  (requires: docker compose up -d)"
        echo "  all   — everything above"
        exit 1
        ;;
esac
