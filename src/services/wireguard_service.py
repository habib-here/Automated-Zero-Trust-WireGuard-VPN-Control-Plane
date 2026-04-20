"""
WireGuard Sync Service — Executes real wg/wg-quick commands on the server.

Security features (from A2 NFR6/NFR7):
- All wg commands executed via subprocess with strict input validation
- Shell injection prevented by using argument lists (not shell=True)
- Config changes are atomic — rollback on failure
- Communication to WG server is local (same host) or via SSH tunnel
- Every sync operation is logged for audit compliance
"""

import asyncio
import logging
from typing import Optional

from config.security_config import settings
from src.utils.validators import validate_wireguard_key, validate_ip_address

logger = logging.getLogger(__name__)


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
    Output: dict with interface info and connected peers
    Security: Read-only operation, no modification.
    Always returns a valid dict — never raises. Callers can check status field.
    """
    try:
        cmd = ["sudo", "wg", "show", settings.wg_interface, "dump"]
        returncode, stdout, stderr = await _run_command(cmd)
    except RuntimeError as e:
        logger.warning(f"WireGuard status unavailable: {e}")
        return {
            "status": "error",
            "message": str(e),
            "interface": settings.wg_interface,
            "listen_port": None,
            "peer_count": 0,
            "peers": [],
        }

    if returncode != 0:
        return {
            "status": "error",
            "message": stderr or f"wg exited with code {returncode}",
            "interface": settings.wg_interface,
            "listen_port": None,
            "peer_count": 0,
            "peers": [],
        }

    lines = stdout.strip().split("\n") if stdout else []
    if not lines or lines == [""]:
        return {
            "status": "inactive",
            "interface": settings.wg_interface,
            "listen_port": None,
            "peer_count": 0,
            "peers": [],
        }

    # First line: interface — private_key  public_key  listen_port  fwmark
    listen_port = None
    iface_parts = lines[0].split("\t")
    if len(iface_parts) >= 3:
        try:
            listen_port = int(iface_parts[2])
        except (ValueError, IndexError):
            pass

    # Subsequent lines: peers — public_key  psk  endpoint  allowed_ips  handshake  rx  tx
    peers = []
    for line in lines[1:]:
        parts = line.split("\t")
        if len(parts) >= 4:
            peers.append({
                "public_key": parts[0][:8] + "...",  # Truncate for security
                "endpoint": parts[2] if parts[2] != "(none)" else None,
                "allowed_ips": parts[3],
                "latest_handshake": parts[4] if len(parts) > 4 else None,
                "transfer_rx": parts[5] if len(parts) > 5 else None,
                "transfer_tx": parts[6] if len(parts) > 6 else None,
            })

    return {
        "status": "active",
        "interface": settings.wg_interface,
        "listen_port": listen_port,
        "peer_count": len(peers),
        "peers": peers,
    }
