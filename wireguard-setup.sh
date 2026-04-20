#!/usr/bin/env bash
# =============================================================================
# wireguard-setup.sh — Server key generation + interface config for WSL2
#
# Run this ONCE in WSL before starting the container with docker-compose.yml
# (NOT docker-compose.wsl.yml — that one is simulation mode only).
#
# Usage:
#   chmod +x wireguard-setup.sh && sudo ./wireguard-setup.sh
#   docker compose -f docker-compose.yml up --build
# =============================================================================

set -euo pipefail

# ── Colour helpers ────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[OK]${NC}  $*"; }
info() { echo -e "${CYAN}[>>]${NC}  $*"; }
warn() { echo -e "${YELLOW}[!!]${NC}  $*"; }
die()  { echo -e "${RED}[ERR]${NC} $*"; exit 1; }

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Zero-Trust WireGuard — Server Setup (WSL2)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

# ── 1. Must run as root ───────────────────────────────────────────
[[ $EUID -eq 0 ]] || die "Re-run with sudo: sudo ./wireguard-setup.sh"

# ── 2. Install wireguard-tools ────────────────────────────────────
info "Installing wireguard-tools..."
apt-get install -y -q wireguard-tools iptables 2>&1 | tail -1
ok "wireguard-tools ready"

# ── 3. Check WireGuard kernel module ─────────────────────────────
info "Checking WireGuard kernel support..."
if modprobe wireguard 2>/dev/null; then
    ok "WireGuard kernel module loaded"
elif [[ -f /sys/module/wireguard/version ]]; then
    ok "WireGuard built-in to kernel ($(cat /sys/module/wireguard/version))"
else
    warn "WireGuard kernel module not found."
    warn "Your WSL2 kernel may not support it."
    warn "The control plane will still work in REAL mode if the Docker"
    warn "container has NET_ADMIN — it uses its own kernel namespace."
    warn "If wg commands fail inside the container, fall back to:"
    warn "  docker compose -f docker-compose.wsl.yml up"
fi

# ── 4. Detect outbound network interface ─────────────────────────
# Used for NAT masquerading (lets VPN clients reach the internet)
ETH=$(ip route get 8.8.8.8 2>/dev/null | awk '{for(i=1;i<=NF;i++) if ($i=="dev") print $(i+1)}' | head -1)
ETH="${ETH:-eth0}"
info "Outbound interface detected: ${ETH}"

# ── 5. Generate server keys (skip if already exist) ───────────────
mkdir -p /etc/wireguard
chmod 700 /etc/wireguard

if [[ -f /etc/wireguard/privatekey ]]; then
    warn "Keys already exist — skipping generation (delete /etc/wireguard/privatekey to regenerate)"
    WG_PRIV=$(cat /etc/wireguard/privatekey)
else
    info "Generating server keypair..."
    WG_PRIV=$(wg genkey)
    echo "$WG_PRIV" | tee /etc/wireguard/privatekey > /dev/null
    echo "$WG_PRIV" | wg pubkey | tee /etc/wireguard/publickey > /dev/null
    ok "Keypair generated"
fi

WG_PUB=$(cat /etc/wireguard/publickey)

# ── 6. Write wg0.conf ─────────────────────────────────────────────
info "Writing /etc/wireguard/wg0.conf..."
cat > /etc/wireguard/wg0.conf << EOF
[Interface]
PrivateKey = ${WG_PRIV}
Address = 10.10.0.1/24
ListenPort = 51820
SaveConfig = false

# NAT masquerade: lets VPN clients (10.10.0.x) reach the internet
# through the WSL2 network interface (${ETH}).
# PostUp runs when wg0 comes UP; PreDown tears it down cleanly.
PostUp   = iptables -A FORWARD -i wg0 -j ACCEPT; \
           iptables -A FORWARD -o wg0 -j ACCEPT; \
           iptables -t nat -A POSTROUTING -o ${ETH} -j MASQUERADE
PreDown  = iptables -D FORWARD -i wg0 -j ACCEPT; \
           iptables -D FORWARD -o wg0 -j ACCEPT; \
           iptables -t nat -D POSTROUTING -o ${ETH} -j MASQUERADE
EOF

# ── 7. Lock down permissions ──────────────────────────────────────
chmod 600 /etc/wireguard/wg0.conf
chmod 600 /etc/wireguard/privatekey
chmod 644 /etc/wireguard/publickey
ok "Permissions secured (private key: 600)"

# ── 8. Enable IPv4 forwarding on the WSL host ─────────────────────
info "Enabling IPv4 forwarding..."
sysctl -w net.ipv4.ip_forward=1 > /dev/null
# Persist it for this WSL session
echo "net.ipv4.ip_forward = 1" > /etc/sysctl.d/99-wireguard.conf
ok "IPv4 forwarding enabled"

# ── 9. Print summary ──────────────────────────────────────────────
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo -e "  ${GREEN}Setup complete!${NC}"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
echo -e "  Server Public Key:"
echo -e "  ${CYAN}${WG_PUB}${NC}"
echo ""
echo "  Copy this key into your client's [Peer] block:"
echo "    [Peer]"
echo "    PublicKey = ${WG_PUB}"
echo "    AllowedIPs = 0.0.0.0/0"
echo "    Endpoint = <THIS_MACHINE_IP>:51820"
echo "    PersistentKeepalive = 25"
echo ""
echo "  Next steps:"
echo "  1. Start the stack (real WireGuard mode):"
echo -e "     ${YELLOW}docker compose -f docker-compose.yml up --build${NC}"
echo ""
echo "  2. The container mounts /etc/wireguard from this WSL instance."
echo "     The server public key will show up in the dashboard."
echo ""
echo "  [NOT] using simulation mode (docker-compose.wsl.yml) — that"
echo "  ignores this config entirely."
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
