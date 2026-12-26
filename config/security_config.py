"""
Security Configuration — Central security settings for the VPN Control Plane.

Loads all sensitive values from environment variables (never hardcoded).
Enforces strict defaults for token lifetimes, rate limits, and crypto algorithms.
"""

from pydantic_settings import BaseSettings
from pydantic import Field
from typing import List


class SecuritySettings(BaseSettings):
    """
    All security-related configuration pulled from .env file.
    Security check: No defaults for secrets — forces explicit configuration.
    """

    # --- Application ---
    app_name: str = "wireguard-vpn-control-plane"
    app_env: str = "development"
    app_debug: bool = False
    app_host: str = "0.0.0.0"
    app_port: int = 8000

    # --- Database ---
    database_url: str = Field(..., description="PostgreSQL async connection string")
    db_pool_size: int = 10
    db_max_overflow: int = 20

    # --- Redis ---
    redis_url: str = "redis://localhost:6379/0"

    # --- JWT ---
    jwt_secret_key: str = Field(..., description="JWT signing secret — use openssl rand -hex 64")
    jwt_algorithm: str = "HS256"
    jwt_access_token_expire_minutes: int = 15
    jwt_refresh_token_expire_minutes: int = 1440

    # --- MFA ---
    mfa_issuer_name: str = "WireGuard-VPN-ControlPlane"

    # --- Encryption ---
    encryption_key: str = Field(..., description="Fernet key for data-at-rest encryption")

    # --- WireGuard ---
    wg_interface: str = "wg0"
    wg_config_path: str = "/etc/wireguard/wg0.conf"
    wg_server_endpoint: str = "vpn.example.com:51820"
    wg_subnet: str = "10.10.0.0/24"
    wg_dns: str = "1.1.1.1,1.0.0.1"

    # --- NFR6: SSH Tunnel for remote WireGuard server (split-host deployment) ---
    # When WG_SSH_HOST is set, all wg commands are executed over SSH instead of
    # local subprocess. Leave blank for co-located (same-host) deployments.
    wg_ssh_host: str = ""                          # e.g. "192.168.1.10"
    wg_ssh_port: int = 22
    wg_ssh_user: str = "vpnctl"
    wg_ssh_key_path: str = "/run/secrets/wg_ssh_key"  # mounted via Docker secret

    # --- NFR9: Key rotation grace window ---
    # How long the old key stays active in WireGuard after rotation is initiated.
    # Client has this window to reconnect with the new key before old key is evicted.
    key_rotation_grace_minutes: int = 30

    # --- Audit Log ---
    audit_log_hmac_key: str = Field(..., description="HMAC key for tamper-evident log signing")
    # Earlier keys, oldest first, separated by commas. Needed after changing the
    # key, to check the entries that were signed with the old ones.
    audit_log_hmac_old_keys: str = ""
    # Signed checkpoints are kept here, outside the database
    audit_checkpoint_file: str = "data/audit-checkpoints.jsonl"
    # Optional: also send checkpoints to another system (Slack, Discord, ntfy ...)
    audit_checkpoint_webhook_url: str = ""
    audit_checkpoint_publish_minutes: int = 60

    @property
    def audit_hmac_keys(self) -> List[str]:
        """All audit keys, oldest first. The last one signs new entries."""
        old = [k.strip() for k in self.audit_log_hmac_old_keys.split(",") if k.strip()]
        return [*old, self.audit_log_hmac_key]

    # --- Rate Limiting ---
    rate_limit_login: str = "5/minute;30/hour"
    rate_limit_mfa: str = "10/minute"
    rate_limit_register: str = "10/minute"
    rate_limit_api: str = "60/minute"

    # --- Default Admin ---
    # Must be set via ADMIN_PASSWORD env var or .env file. No hardcoded fallback.
    admin_password: str = Field(..., description="Default admin password — set via ADMIN_PASSWORD env var")

    # --- CORS ---
    cors_origins: str = "http://localhost:3000,http://localhost:8000"

    @property
    def cors_origins_list(self) -> List[str]:
        return [origin.strip() for origin in self.cors_origins.split(",")]

    # --- Logging ---
    log_level: str = "INFO"
    log_file: str = "logs/app.log"

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        case_sensitive = False
        # Allow env vars to override .env file values (Docker env_file compat)
        extra = "ignore"


# Singleton instance — import this across the app
# Reads from environment variables first, then falls back to .env file
settings = SecuritySettings()
