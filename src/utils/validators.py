"""
Input Validation Utilities — Server-side validation for all user inputs.

Security features:
- WireGuard public key format validation (base64, 44 chars)
- IP address and CIDR validation
- Username/password strength checks
- Prevents injection attacks by rejecting malformed data
- All validation is server-side (never trust client-side only)
"""

import re
import base64
import ipaddress
from typing import Optional


# WireGuard public key: 32 bytes base64-encoded = 44 characters ending with '='
WG_KEY_PATTERN = re.compile(r'^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$')

# Username: alphanumeric + underscore, 3-64 chars
USERNAME_PATTERN = re.compile(r'^[a-zA-Z0-9_]{3,64}$')

# Peer name: alphanumeric + spaces, hyphens, underscores, 1-128 chars
PEER_NAME_PATTERN = re.compile(r'^[a-zA-Z0-9 _\-]{1,128}$')


def validate_wireguard_key(key: str) -> bool:
    """
    Validate that a string is a properly formatted WireGuard public key.
    Input: candidate public key string
    Output: True if valid WireGuard key format
    Security: Prevents injection of malformed keys into wg commands.
    """
    if not key or len(key) != 44:
        return False
    if not WG_KEY_PATTERN.match(key):
        return False
    try:
        decoded = base64.b64decode(key)
        return len(decoded) == 32
    except Exception:
        return False


def validate_ip_address(ip: str) -> bool:
    """
    Validate an IPv4 address string.
    Input: IP address string (e.g., "10.10.0.5")
    Output: True if valid IPv4 address
    """
    try:
        ipaddress.IPv4Address(ip)
        return True
    except (ipaddress.AddressValueError, ValueError):
        return False


def validate_cidr(cidr: str) -> bool:
    """
    Validate a CIDR notation string.
    Input: CIDR string (e.g., "10.10.0.0/24")
    Output: True if valid CIDR
    """
    try:
        ipaddress.IPv4Network(cidr, strict=False)
        return True
    except (ipaddress.AddressValueError, ValueError):
        return False


def validate_username(username: str) -> bool:
    """
    Validate username format — alphanumeric and underscores only.
    Input: username string
    Output: True if valid
    Security: Prevents SQL injection and XSS via username field.
    """
    return bool(USERNAME_PATTERN.match(username))


def validate_password_strength(password: str) -> Optional[str]:
    """
    Check password meets minimum strength requirements.
    Input: candidate password
    Output: None if strong enough, error message string if weak
    Security: Enforces minimum complexity to resist brute-force attacks.
    """
    if len(password) < 12:
        return "Password must be at least 12 characters long"
    if not re.search(r'[A-Z]', password):
        return "Password must contain at least one uppercase letter"
    if not re.search(r'[a-z]', password):
        return "Password must contain at least one lowercase letter"
    if not re.search(r'[0-9]', password):
        return "Password must contain at least one digit"
    if not re.search(r'[!@#$%^&*()_+\-=\[\]{};:\'",.<>?/\\|`~]', password):
        return "Password must contain at least one special character"
    return None


def validate_peer_name(name: str) -> bool:
    """
    Validate peer display name format.
    Input: peer name string
    Output: True if valid
    Security: Prevents XSS and command injection via peer names.
    """
    return bool(PEER_NAME_PATTERN.match(name))


def sanitize_string(value: str, max_length: int = 255) -> str:
    """
    Basic string sanitization — strip whitespace and truncate.
    Input: raw string, max allowed length
    Output: sanitized string
    Security: Prevents buffer overflow and excessive data storage.
    """
    if not value:
        return ""
    return value.strip()[:max_length]
