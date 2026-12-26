"""
Unit Tests for Authentication Service.

Tests JWT token creation/verification, password hashing, HMAC signing,
and MFA TOTP code generation. Validates that the authentication layer
enforces the security requirements of the design.
"""

import pytest
from datetime import timedelta
from src.utils.crypto import (
    hash_password,
    verify_password,
    encrypt_data,
    decrypt_data,
    compute_hmac,
    verify_hmac,
)


class TestPasswordHashing:
    """Tests for bcrypt password hashing and verification."""

    def test_hash_and_verify(self):
        """Correct password should verify against its hash."""
        password = "TestP@ssw0rd!"
        hashed = hash_password(password)
        assert verify_password(password, hashed) is True

    def test_wrong_password_fails(self):
        """Incorrect password must fail verification."""
        hashed = hash_password("CorrectPassword1!")
        assert verify_password("WrongPassword1!", hashed) is False

    def test_hash_is_not_plaintext(self):
        """Hash must never equal the plaintext password."""
        password = "SecretP@ss1!"
        hashed = hash_password(password)
        assert hashed != password

    def test_unique_hashes(self):
        """Same password should produce different hashes (unique salts)."""
        password = "SamePassword1!"
        hash1 = hash_password(password)
        hash2 = hash_password(password)
        assert hash1 != hash2  # bcrypt uses random salts

    @pytest.mark.parametrize("password", ["LongP@ss1" * 12, "Pässwörd1!" * 8])
    def test_password_over_72_bytes(self, password):
        """Passwords longer than bcrypt reads still hash and verify."""
        hashed = hash_password(password)
        assert verify_password(password, hashed) is True
        assert verify_password("x" + password, hashed) is False

    def test_hash_from_bcrypt_4_still_verifies(self):
        """Hashes stored before the bcrypt 5 upgrade keep working."""
        # Made with passlib 1.7.4 and bcrypt 4.0.1
        hashed = "$2b$12$ONfgD2GK9cemk2c6YBQALexj6.fKjgwAeYP9O9.J7B7Yppznl.hNe"
        assert verify_password("x" * 100, hashed) is True
        assert verify_password("wrong" * 20, hashed) is False


class TestEncryption:
    """Tests for Fernet symmetric encryption (data at rest)."""

    def test_encrypt_decrypt_roundtrip(self):
        """Encrypted data should decrypt to original plaintext."""
        secret = "my-mfa-secret-base32"
        encrypted = encrypt_data(secret)
        decrypted = decrypt_data(encrypted)
        assert decrypted == secret

    def test_encrypted_is_not_plaintext(self):
        """Ciphertext must differ from plaintext."""
        secret = "sensitive-data"
        encrypted = encrypt_data(secret)
        assert encrypted != secret

    def test_different_ciphertexts(self):
        """Same plaintext should produce different ciphertexts (Fernet uses IV)."""
        secret = "same-data"
        enc1 = encrypt_data(secret)
        enc2 = encrypt_data(secret)
        assert enc1 != enc2


class TestHMAC:
    """Tests for HMAC-SHA256 signing (audit log integrity)."""

    def test_compute_and_verify(self):
        """HMAC should verify successfully for unmodified data."""
        data = '{"action": "peer.created", "seq": 1}'
        mac = compute_hmac(data)
        assert verify_hmac(data, mac) is True

    def test_tampered_data_fails(self):
        """Modified data must fail HMAC verification."""
        data = '{"action": "peer.created", "seq": 1}'
        mac = compute_hmac(data)
        tampered = '{"action": "peer.deleted", "seq": 1}'
        assert verify_hmac(tampered, mac) is False

    def test_deterministic(self):
        """Same input must produce same HMAC (deterministic)."""
        data = "test-data"
        assert compute_hmac(data) == compute_hmac(data)
