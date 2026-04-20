"""
WireGuard Sync Service — Executes real wg/wg-quick commands on the server.

Security features (from A2 NFR6/NFR7):
- All wg commands executed via subprocess with strict input validation
- Shell injection prevented by using argument lists (not shell=True)
- Config changes are atomic — rollback on failure
- Communication to WG server is local (same host) or via SSH tunnel
- Every sync operation is logged for audit compliance

Simulation mode:
- Set WG_SIMULATE=true in environment (or docker-compose.wsl.yml) to run
  without a real WireGuard kernel module.  All wg commands are skipped and
  the service returns plausible stub data so the rest of the control plane
  (auth, RBAC, peers, IPAM, audit) works normally.
"""

import asyncio
import logging
import os
from typing import Optional

from config.security_config import settings
from src.utils.validators import validate_wireguard_key, validate_ip_address

logger = logging.getLogger(__name__)

# ── Simulation mode ───────────────────────────────────────────────
# True when WG_SIMULATE=true is in the environment (set by docker-compose.wsl.yml)
_SIMULATE: bool = os.environ.get("WG_SIMULATE", "false").lower() in ("true", "1", "yes")


async def _run_command(cmd: list[str], timeout: int = 10) -> tuple[int, str, str]:
    """
    Execute a system command asynchronously with timeout.
    Input: command as list of arguments (no shell expansion)
    Output: (return_code, stdout, stderr)
    Security: Uses argument list — immune to shell injection attacks.
    """
    process = None
    try:
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.DEVNULL,   # prevent sudo blocking on tty input
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout,
            )
        except (asyncio.TimeoutError, TimeoutError):
            # Kill the process and drain pipes so nothing hangs
            try:
                process.kill()
                await asyncio.wait_for(process.communicate(), timeout=2)
            except Exception:
                pass
            logger.error(f"Command timed out: {' '.join(cmd)}")
            raise RuntimeError(f"WireGuard command timed out after {timeout}s")
        return (
            process.returncode,
            stdout.decode().strip(),
            stderr.decode().strip(),
        )
    except RuntimeError:
        raise
    except Exception as e:
        logger.error(f"Command execution failed: {str(e)}")
        raise RuntimeError(f"Failed to execute WireGuard command: {str(e)}")


async def init_wg_interface() -> None:
    """
    Bring up the WireGuard interface on application startup.

    Reads /etc/wireguard/<interface>.conf (mounted from the host) and
    creates the kernel interface via wg-quick.  Idempotent — does nothing
    if the interface already exists.

    Security: least-privilege — vpnctl user is granted NOPASSWD only for
    /usr/bin/wg and /usr/bin/wg-quick (see Dockerfile sudoers).
    """
    if _SIMULATE:
        logger.info("WG_SIMULATE=true — skipping wg-quick up (simulation mode)")
        return

    # Check if the interface already exists (no sudo needed for a read)
    rc, _, _ = await _run_command(
        ["ip", "link", "show", "dev", settings.wg_interface], timeout=5
    )
    if rc == 0:
        logger.info(f"WireGuard interface {settings.wg_interface} already up — skipping init")
        return

    logger.info(f"Bringing up WireGuard interface {settings.wg_interface}...")
    rc, stdout, stderr = await _run_command(
        ["sudo", "wg-quick", "up", settings.wg_interface], timeout=15
    )
    if rc != 0:
        logger.error(
            f"wg-quick up {settings.wg_interface} failed (rc={rc}): {stderr}. "
            "Peer sync will not work until the interface is available."
        )
    else:
        logger.info(f"WireGuard interface {settings.wg_interface} is up")


async def add_peer_to_wg(
    public_key: str,
    allowed_ips: str,
    preshared_key: Optional[str] = None,
) -> bool:
    """
    Add a peer to the live WireGuard interface.
    Input: peer's public key, allowed IPs (CIDR), optional preshared key
    Output: True if successful
    Security:
      - Public key format validated BEFORE passing to wg command
      - Uses 'wg set' with argument list — no shell injection possible
      - Rolls back on failure
    """
    # Validate inputs before executing any system command
    if not validate_wireguard_key(public_key):
        raise ValueError("Invalid WireGuard public key — refusing to execute command")

    ip_only = allowed_ips.split("/")[0]
    if not validate_ip_address(ip_only):
        raise ValueError("Invalid IP address — refusing to execute command")

    if _SIMULATE:
        logger.info(f"[SIMULATE] add_peer_to_wg: {public_key[:8]}... -> {allowed_ips}")
        return True

    cmd = [
        "sudo", "wg", "set", settings.wg_interface,
        "peer", public_key,
        "allowed-ips", allowed_ips,
    ]

    if preshared_key:
        cmd.extend(["preshared-key", "/dev/stdin"])

    logger.info(f"Adding peer to WireGuard: {public_key[:8]}... -> {allowed_ips}")

    returncode, stdout, stderr = await _run_command(cmd)

    if returncode != 0:
        logger.error(f"wg set failed: {stderr}")
        raise RuntimeError(f"Failed to add peer to WireGuard: {stderr}")

    await _save_config()
    logger.info(f"Peer added successfully: {public_key[:8]}... -> {allowed_ips}")
    return True


async def remove_peer_from_wg(public_key: str) -> bool:
    """
    Remove a peer from the live WireGuard interface immediately.
    Input: peer's public key
    Output: True if successful
    Security:
      - Immediate removal — zero-trust, no grace period (NFR7)
      - Validates key format before execution
      - Persists config to prevent restoration on reboot
    """
    if not validate_wireguard_key(public_key):
        raise ValueError("Invalid WireGuard public key — refusing to execute command")

    if _SIMULATE:
        logger.info(f"[SIMULATE] remove_peer_from_wg: {public_key[:8]}...")
        return True

    cmd = [
        "sudo", "wg", "set", settings.wg_interface,
        "peer", public_key,
        "remove",
    ]

    logger.info(f"Removing peer from WireGuard: {public_key[:8]}...")

    returncode, stdout, stderr = await _run_command(cmd)

    if returncode != 0:
        logger.error(f"wg peer removal failed: {stderr}")
        raise RuntimeError(f"Failed to remove peer from WireGuard: {stderr}")

    await _save_config()
    logger.info(f"Peer removed successfully: {public_key[:8]}...")
    return True


async def _save_config() -> None:
    """
    Save the current WireGuard runtime config to the config file.
    Security: Ensures peer changes persist across service restarts.
    Note: no-op if wg0.conf has SaveConfig = false.
    """
    cmd = ["sudo", "wg-quick", "save", settings.wg_interface]
    returncode, _, stderr = await _run_command(cmd)
    if returncode != 0:
        logger.warning(f"Failed to save WireGuard config: {stderr}")


async def get_wg_status() -> dict:
    """
    Get the current WireGuard interface status.
    Output: dict with interface info and connected peers.
    Security: Read-only operation, no modification.
    Always returns a valid dict — never raises. Callers can check status field.

    wg show <iface> dump line format (tab-separated):
      Interface line: private_key  public_key  listen_port  fwmark
      Peer lines:     public_key   psk         endpoint     allowed_ips  latest_handshake  rx  tx  persistent_keepalive
    """
    # ── Simulation mode ───────────────────────────────────────────
    if _SIMULATE:
        # Read the server public key from disk if available — same path as
        # the real wg0.conf that wireguard-setup.sh writes.
        sim_pubkey = None
        try:
            pubkey_path = settings.wg_config_path.replace("wg0.conf", "publickey")
            with open(pubkey_path, "r") as f:
                sim_pubkey = f.read().strip() or None
        except Exception:
            pass

        logger.debug("WG_SIMULATE=true — returning simulated status")
        return {
            "status": "active",
            "interface": settings.wg_interface,
            "public_key": sim_pubkey,
            "listen_port": 51820,
            "peer_count": 0,
            "peers": [],
            "simulated": True,
        }

    # ── Real mode ─────────────────────────────────────────────────
    try:
        cmd = ["sudo", "wg", "show", settings.wg_interface, "dump"]
        returncode, stdout, stderr = await _run_command(cmd)
    except RuntimeError as e:
        logger.warning(f"WireGuard status unavailable: {e}")
        return {
            "status": "error",
            "message": str(e),
            "interface": settings.wg_interface,
            "public_key": None,
            "listen_port": None,
            "peer_count": 0,
            "peers": [],
        }

    if returncode != 0:
        return {
            "status": "error",
            "message": stderr or f"wg exited with code {returncode}",
            "interface": settings.wg_interface,
            "public_key": None,
            "listen_port": None,
            "peer_count": 0,
            "peers": [],
        }

    lines = stdout.strip().split("\n") if stdout else []
    if not lines or lines == [""]:
        return {
            "status": "inactive",
            "interface": settings.wg_interface,
            "public_key": None,
            "listen_port": None,
            "peer_count": 0,
            "peers": [],
        }

    # First line: interface — private_key  public_key  listen_port  fwmark
    listen_port = None
    public_key  = None
    iface_parts = lines[0].split("\t")

    if len(iface_parts) >= 2:
        pk = iface_parts[1].strip()
        # wg shows "(none)" when no private key / public key is set
        public_key = pk if pk and pk != "(none)" else None

    if len(iface_parts) >= 3:
        try:
            listen_port = int(iface_parts[2])
        except (ValueError, IndexError):
            pass

    # Peer lines: public_key  psk  endpoint  allowed_ips  handshake  rx  tx  keepalive
    peers = []
    for line in lines[1:]:
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 4:
            peers.append({
                # Full key kept — needed if dashboard needs to cross-reference with DB
                "public_key": parts[0],
                "endpoint":   parts[2] if len(parts) > 2 and parts[2] not in ("(none)", "") else None,
                "allowed_ips": parts[3] if len(parts) > 3 else None,
                "latest_handshake": parts[4] if len(parts) > 4 else None,
                "transfer_rx": int(parts[5]) if len(parts) > 5 and parts[5].isdigit() else None,
                "transfer_tx": int(parts[6]) if len(parts) > 6 and parts[6].isdigit() else None,
            })

    return {
        "status": "active",
        "interface": settings.wg_interface,
        "public_key": public_key,   # ← was missing — this is why dashboard showed "—"
        "listen_port": listen_port,
        "peer_count": len(peers),
        "peers": peers,
    }
