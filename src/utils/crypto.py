"""
Cryptography Utilities — Password hashing, encryption, HMAC signing.

Security features:
- bcrypt for password hashing (adaptive cost factor)
- Fernet symmetric encryption for data at rest (MFA secrets, PSKs)
- HMAC-SHA256 for audit log tamper detection
- No custom crypto — uses well-audited libraries only
"""

import hmac
import hashlib
from typing import Optional
from passlib.context import CryptContext
from cryptography.fernet import Fernet
from config.security_config import settings


# --- Password Hashing (bcrypt) ---
# Using bcrypt with automatic salt generation
# Cost factor auto-adjusts; passlib handles versioning
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# bcrypt only reads the first 72 bytes of a password. bcrypt 5 raises an error
# on longer input where older versions cut it, so cut it here to keep existing
# long passwords working.
BCRYPT_MAX_BYTES = 72


def _bcrypt_input(plain_password: str) -> bytes:
    """Encode a password and keep the part that bcrypt uses."""
    return plain_password.encode("utf-8")[:BCRYPT_MAX_BYTES]


def hash_password(plain_password: str) -> str:
    """
    Hash a plaintext password using bcrypt.
    Input: plaintext password
    Output: bcrypt hash string (includes salt)
    Security: bcrypt is intentionally slow to resist brute-force attacks.
    """
    return pwd_context.hash(_bcrypt_input(plain_password))


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verify a plaintext password against a bcrypt hash.
    Input: plaintext password, stored hash
    Output: True if match, False otherwise
    Security: Constant-time comparison prevents timing attacks.
    """
    return pwd_context.verify(_bcrypt_input(plain_password), hashed_password)


# --- Fernet Encryption (Data at Rest) ---
# Lazy init — key is validated once at first use, not at import time
_fernet = None


def _get_fernet():
    """Get or initialize the Fernet cipher. Lazy to avoid import-time crashes."""
    global _fernet
    if _fernet is None:
        key = settings.encryption_key
        if isinstance(key, str):
            key = key.encode()
        _fernet = Fernet(key)
    return _fernet


def encrypt_data(plaintext: str) -> str:
    """
    Encrypt sensitive data using Fernet (AES-128-CBC + HMAC-SHA256).
    Input: plaintext string
    Output: base64-encoded ciphertext
    Security: Used for MFA secrets and preshared keys stored in DB.
    """
    return _get_fernet().encrypt(plaintext.encode()).decode()


def decrypt_data(ciphertext: str) -> str:
    """
    Decrypt Fernet-encrypted data.
    Input: base64-encoded ciphertext
    Output: plaintext string
    Security: Raises InvalidToken if data was tampered with.
    """
    return _get_fernet().decrypt(ciphertext.encode()).decode()


# --- HMAC Signing (Audit Logs) ---
def compute_hmac(data: str, key: Optional[str] = None) -> str:
    """
    Compute HMAC-SHA256 signature for audit log entries.
    Input: serialized log entry string, key (default: the current one)
    Output: hex-encoded HMAC digest
    Security: Detects any modification to log entries after creation.
    """
    return hmac.new(
        (key or settings.audit_log_hmac_key).encode(),
        data.encode(),
        hashlib.sha256,
    ).hexdigest()


def verify_hmac(data: str, expected_hash: str, key: Optional[str] = None) -> bool:
    """
    Verify HMAC-SHA256 signature of an audit log entry.
    Input: serialized log entry, expected hash, key (default: the current one)
    Output: True if valid, False if tampered
    Security: Uses hmac.compare_digest for constant-time comparison.
    """
    computed = compute_hmac(data, key)
    return hmac.compare_digest(computed, expected_hash)
