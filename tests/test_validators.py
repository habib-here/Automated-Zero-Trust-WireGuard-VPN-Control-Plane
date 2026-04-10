"""
Unit Tests for Input Validation Utilities.

Tests WireGuard key validation, IP address validation, username format checks,
and password strength requirements. These tests verify the security boundary
that protects the system from malformed or malicious input.
"""

import pytest
from src.utils.validators import (
    validate_wireguard_key,
    validate_ip_address,
    validate_cidr,
    validate_username,
    validate_password_strength,
    validate_peer_name,
    sanitize_string,
)


class TestWireGuardKeyValidation:
    """Tests for WireGuard public key format validation."""

    def test_valid_key(self):
        """A properly formatted WireGuard key should pass validation."""
        # This is a valid base64 key (32 bytes = 44 chars with padding)
        valid_key = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY="
        assert validate_wireguard_key(valid_key) is True

    def test_empty_key_rejected(self):
        """Empty string must be rejected."""
        assert validate_wireguard_key("") is False

    def test_short_key_rejected(self):
        """Keys shorter than 44 characters must be rejected."""
        assert validate_wireguard_key("abc123") is False

    def test_key_with_special_chars_rejected(self):
        """Keys with invalid characters must be rejected."""
        assert validate_wireguard_key("!@#$%^&*()_+{}|:<>?" + "a" * 25) is False

    def test_none_key_rejected(self):
        """None input must be rejected safely."""
        assert validate_wireguard_key(None) is False


class TestIPAddressValidation:
    """Tests for IPv4 address validation."""

    def test_valid_ip(self):
        assert validate_ip_address("10.10.0.5") is True

    def test_valid_ip_edge(self):
        assert validate_ip_address("0.0.0.0") is True
        assert validate_ip_address("255.255.255.255") is True

    def test_invalid_ip_out_of_range(self):
        assert validate_ip_address("256.1.1.1") is False

    def test_invalid_ip_format(self):
        assert validate_ip_address("not_an_ip") is False

    def test_empty_ip(self):
        assert validate_ip_address("") is False


class TestCIDRValidation:
    """Tests for CIDR notation validation."""

    def test_valid_cidr(self):
        assert validate_cidr("10.10.0.0/24") is True
        assert validate_cidr("192.168.1.0/32") is True

    def test_invalid_cidr(self):
        assert validate_cidr("10.10.0.0/33") is False
        assert validate_cidr("invalid") is False


class TestUsernameValidation:
    """Tests for username format validation — prevents injection attacks."""

    def test_valid_username(self):
        assert validate_username("admin") is True
        assert validate_username("john_doe") is True
        assert validate_username("user123") is True

    def test_too_short(self):
        assert validate_username("ab") is False

    def test_special_chars_rejected(self):
        """Prevents SQL injection via username field."""
        assert validate_username("admin'; DROP TABLE users;--") is False
        assert validate_username("<script>alert(1)</script>") is False

    def test_spaces_rejected(self):
        assert validate_username("admin user") is False


class TestPasswordStrength:
    """Tests for password complexity requirements."""

    def test_strong_password(self):
        assert validate_password_strength("MyS3cur3P@ss!") is None

    def test_too_short(self):
        result = validate_password_strength("Short1!")
        assert result is not None
        assert "12 characters" in result

    def test_no_uppercase(self):
        result = validate_password_strength("alllowercase1!")
        assert result is not None

    def test_no_digit(self):
        result = validate_password_strength("NoDigitsHere!!")
        assert result is not None

    def test_no_special_char(self):
        result = validate_password_strength("NoSpecialChar1A")
        assert result is not None


class TestPeerNameValidation:
    """Tests for peer display name validation."""

    def test_valid_names(self):
        assert validate_peer_name("laptop-john") is True
        assert validate_peer_name("Server Room 1") is True
        assert validate_peer_name("test_peer") is True

    def test_xss_in_name_rejected(self):
        """Prevents XSS via peer name."""
        assert validate_peer_name("<script>alert(1)</script>") is False

    def test_empty_name_rejected(self):
        assert validate_peer_name("") is False


class TestSanitizeString:
    """Tests for string sanitization."""

    def test_strips_whitespace(self):
        assert sanitize_string("  hello  ") == "hello"

    def test_truncates_long_string(self):
        long_str = "a" * 1000
        result = sanitize_string(long_str, max_length=50)
        assert len(result) == 50

    def test_handles_empty(self):
        assert sanitize_string("") == ""
        assert sanitize_string(None) == ""
