"""Shared fixtures for the test suite."""

import hashlib
import hmac
import struct
from pathlib import Path

import pytest
from backup_builder import build_entries, java_serialize_map

PROJECT_DIR = Path(__file__).resolve().parent.parent


def pytest_configure(config):
    """Keep temporary test files in the build dir instead of /tmp; pytest
    clears the dir at the start of each run."""
    if not config.option.basetemp:
        build_dir = PROJECT_DIR / "build"
        build_dir.mkdir(exist_ok=True)
        config.option.basetemp = str(build_dir / "pytest-tmp")


PASSWORD = "correct horse battery staple"

# RFC 6238 Appendix B test secrets (ASCII), per hash algorithm
RFC6238_SECRETS = {
    "SHA1": b"12345678901234567890",
    "SHA256": b"12345678901234567890123456789012",
    "SHA512": b"1234567890123456789012345678901234567890123456789012345678901234",
}

# RFC 4226 Appendix D test secret
RFC4226_SECRET = b"12345678901234567890"

UUID_TOTP_SHA1 = "0b7e7dee-87e6-4d43-a6a8-0d6a8f8c7c11"
UUID_TOTP_SHA256 = "1c8f8eff-98f7-4e54-b7b9-1e7b9a9d8d22"
UUID_HOTP = "2d9a9f00-a908-4f65-c8ca-2f8cab0e9e33"
UUID_STEAM = "3eab0a11-ba19-4a76-d9db-3a9dbc1fa044"
UUID_TOTP_SHA512_ALT = "4fbc1b22-cb2a-4b87-eaec-4baecd2ab155"
UUID_UNICODE = "5acd2c33-dc3b-4c98-fbfd-5cbfde3bc266"

# Label with characters needing special treatment: HTML escaped by Gson,
# non-BMP (surrogate pair in Java's modified UTF-8) and NUL
UNICODE_ISSUER = "Ünïcode & <Co>"
UNICODE_LABEL = "user=1 \U0001f600\x00x"
ODD_LENGTH_SECRET = b"odd-length-secret-23byt"

# Token data as FreeOTP serializes it with Gson (null fields are omitted)
TOKENS = [
    (
        UUID_TOTP_SHA1,
        RFC6238_SECRETS["SHA1"],
        {
            "issuerExt": "Example",
            "label": "eve@redhat.com",
            "type": "TOTP",
            "lastUsed": 1700000000000,
        },
    ),
    (
        UUID_TOTP_SHA256,
        RFC6238_SECRETS["SHA256"],
        {
            "algo": "SHA256",
            "issuerInt": "Provider1",
            "label": "Eve Smith",
            "digits": 8,
            "period": 60,
            "type": "TOTP",
            "color": "a1b2c3",
            "image": "https://example.com/icon.png",
            "lock": True,
        },
    ),
    (
        UUID_HOTP,
        RFC4226_SECRET,
        {
            "algo": "SHA1",
            "issuerExt": "Big Corporation",
            "issuerInt": "Big Corporation",
            "label": "eve@bigco.com",
            "digits": 6,
            "type": "HOTP",
            "counter": 5,
        },
    ),
    (
        UUID_STEAM,
        b"steam-secret-0123456789",
        {
            "issuerExt": "Steam",
            "label": "gamer",
            "type": "TOTP",
        },
    ),
    (
        UUID_TOTP_SHA512_ALT,
        RFC6238_SECRETS["SHA512"],
        {
            "algo": "SHA512",
            "issuerExt": "OldIssuer",
            "issuerAlt": "NewIssuer",
            "label": "old-label",
            "labelAlt": "new-label",
            "digits": 8,
            "type": "TOTP",
        },
    ),
    (
        UUID_UNICODE,
        ODD_LENGTH_SECRET,
        {
            # Java accepts lower case algorithm names
            "algo": "sha256",
            "issuerExt": UNICODE_ISSUER,
            "label": UNICODE_LABEL,
            "type": "TOTP",
        },
    ),
]


def hotp(secret: bytes, counter: int, digits: int, algorithm: str) -> str:
    """Reference RFC 4226 HOTP implementation used to verify extracted
    token parameters against the RFC test vectors."""
    digest = hmac.new(
        secret, struct.pack(">Q", counter), getattr(hashlib, algorithm.lower())
    ).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code % 10**digits).zfill(digits)


@pytest.fixture(scope="session")
def backup_entries() -> dict[str, str]:
    """Shared preferences entries of a test backup."""
    return build_entries(PASSWORD, TOKENS)


@pytest.fixture(scope="session")
def backup_bytes(backup_entries) -> bytes:
    """A test backup in the external backup file format (Java serialized
    HashMap)."""
    return java_serialize_map(backup_entries)


@pytest.fixture
def backup_file(tmp_path, backup_bytes):
    """Path of a test backup file in the external backup file format."""
    path = tmp_path / "freeotp-backup.xml"
    path.write_bytes(backup_bytes)
    return path
