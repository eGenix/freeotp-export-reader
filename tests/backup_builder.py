"""Helpers to build FreeOTP backup files for tests.

The builder mirrors what the FreeOTP Android app does when creating a backup:

- a master key (random AES key) is encrypted with an AES key derived from the
  backup password via PBKDF2 (``MasterKey`` class)
- each token secret is encrypted with the master key using AES/GCM, using the
  key algorithm name (e.g. ``HmacSHA1``) as additional authenticated data
  (``EncryptedKey`` class)
- all entries are stored in a ``Map<String, String>`` which gets written using
  Java's ``ObjectOutputStream`` (``TokenPersistence.copyBackupToExternal()``)

The Java serialization writer below only supports what is needed for such a
backup: a ``java.util.HashMap`` with ``String`` keys and values.

"""

import hashlib
import json
import os
import struct
from xml.sax.saxutils import escape, quoteattr

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Java serialization constants
STREAM_MAGIC = 0xACED
STREAM_VERSION = 5
TC_NULL = 0x70
TC_CLASSDESC = 0x72
TC_OBJECT = 0x73
TC_STRING = 0x74
TC_BLOCKDATA = 0x77
TC_ENDBLOCKDATA = 0x78
TC_LONGSTRING = 0x7C
SC_WRITE_METHOD = 0x01
SC_SERIALIZABLE = 0x02
HASHMAP_SERIAL_VERSION_UID = 362498820763181265
BOOLEAN_SERIAL_VERSION_UID = -3665804199014368530

PBKDF2_ALGORITHMS = {
    "PBKDF2withHmacSHA512": "sha512",
    "PBKDF2withHmacSHA1": "sha1",
}


# Gson escapes these characters by default (HTML safe output)
GSON_HTML_ESCAPES = {
    "<": "\\u003c",
    ">": "\\u003e",
    "&": "\\u0026",
    "=": "\\u003d",
    "'": "\\u0027",
}


def gson_json(value: object) -> str:
    """Serialize value to JSON the way Gson does by default: non-ASCII
    characters are written as is, HTML characters are escaped."""
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    for char, escaped in GSON_HTML_ESCAPES.items():
        text = text.replace(char, escaped)
    return text


def java_bytes(data: bytes) -> list[int]:
    """Convert bytes to a list of signed Java bytes, as Gson would serialize
    a byte[] array."""
    return [b - 256 if b > 127 else b for b in data]


def der_gcm_parameters(iv: bytes, tag_length: int = 16) -> bytes:
    """Return the ASN.1 DER encoding of GCM parameters as produced by
    Java's AlgorithmParameters.getEncoded() for GCM:

        GCMParameters ::= SEQUENCE {
            aes-iv      OCTET STRING,
            aes-tLen    INTEGER DEFAULT 12 }

    """
    octet_string = bytes([0x04, len(iv)]) + iv
    integer = bytes([0x02, 0x01, tag_length])
    body = octet_string + integer
    return bytes([0x30, len(body)]) + body


def encrypted_key(key: bytes, plaintext: bytes, token: str) -> dict:
    """Encrypt plaintext with key and return the Gson representation of a
    FreeOTP EncryptedKey object.

    token is the algorithm name of the plaintext key (e.g. "AES" or
    "HmacSHA1"); it is used as AAD.

    """
    iv = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(iv, plaintext, token.encode("utf-8"))
    return {
        "mCipher": "AES/GCM/NoPadding",
        "mCipherText": java_bytes(ciphertext),
        "mParameters": java_bytes(der_gcm_parameters(iv)),
        "mToken": token,
    }


def master_key(
    password: str,
    master: bytes,
    algorithm: str = "PBKDF2withHmacSHA512",
    iterations: int = 100000,
) -> dict:
    """Return the Gson representation of a FreeOTP MasterKey object which
    protects the master key with password."""
    salt = os.urandom(32)
    password_key = hashlib.pbkdf2_hmac(
        PBKDF2_ALGORITHMS[algorithm],
        password.encode("utf-8"),
        salt,
        iterations,
        dklen=len(salt),
    )
    return {
        "mAlgorithm": algorithm,
        "mEncryptedKey": encrypted_key(password_key, master, "AES"),
        "mIterations": iterations,
        "mSalt": java_bytes(salt),
    }


def build_entries(
    password: str,
    tokens: list[tuple[str, bytes, dict]],
    algorithm: str = "PBKDF2withHmacSHA512",
    iterations: int = 100000,
) -> dict[str, str]:
    """Build the backup shared preferences entries.

    tokens is a list of (uuid, secret, token_data) tuples. token_data is the
    Gson representation of the FreeOTP Token object.

    """
    master = os.urandom(32)
    entries = {
        "masterKey": gson_json(master_key(password, master, algorithm, iterations))
    }
    for uuid, secret, token_data in tokens:
        algo = token_data.get("algo") or "SHA1"
        key_json = gson_json(encrypted_key(master, secret, "Hmac" + algo))
        entries[uuid] = json.dumps({"key": key_json})
        entries[uuid + "-token"] = gson_json(token_data)
    return entries


def modified_utf8(value: str) -> bytes:
    """Encode value using Java's modified UTF-8 (as used by
    DataOutput.writeUTF()): NUL is written as two bytes and characters
    outside the BMP are written as encoded surrogate pairs."""
    utf16 = value.encode("utf-16-be", "surrogatepass")
    out = bytearray()
    for i in range(0, len(utf16), 2):
        unit = int.from_bytes(utf16[i : i + 2], "big")
        if unit == 0:
            out += b"\xc0\x80"
        else:
            out += chr(unit).encode("utf-8", "surrogatepass")
    return bytes(out)


def _java_string(value: str) -> bytes:
    """Serialize a Java String object."""
    data = modified_utf8(value)
    if len(data) <= 0xFFFF:
        return struct.pack(">BH", TC_STRING, len(data)) + data
    return struct.pack(">BQ", TC_LONGSTRING, len(data)) + data


def _java_boolean(value: bool) -> bytes:
    """Serialize a java.lang.Boolean object."""
    name = b"java.lang.Boolean"
    out = bytearray([TC_OBJECT, TC_CLASSDESC])
    out += struct.pack(">H", len(name)) + name
    out += struct.pack(">q", BOOLEAN_SERIAL_VERSION_UID)
    out += bytes([SC_SERIALIZABLE])
    out += struct.pack(">H", 1)
    out += b"Z" + struct.pack(">H", 5) + b"value"
    out += bytes([TC_ENDBLOCKDATA, TC_NULL])
    out += bytes([1 if value else 0])
    return bytes(out)


def java_serialize_map(
    entries: dict[str, str | bool], size: int | None = None
) -> bytes:
    """Serialize entries as a java.util.HashMap using the Java object
    serialization stream protocol.

    Values may be strings or booleans. size overrides the entry count
    written to the stream (for testing broken streams).

    """
    name = b"java.util.HashMap"
    out = bytearray(struct.pack(">HH", STREAM_MAGIC, STREAM_VERSION))
    out += bytes([TC_OBJECT, TC_CLASSDESC])
    out += struct.pack(">H", len(name)) + name
    out += struct.pack(">q", HASHMAP_SERIAL_VERSION_UID)
    out += bytes([SC_SERIALIZABLE | SC_WRITE_METHOD])
    out += struct.pack(">H", 2)
    out += b"F" + struct.pack(">H", 10) + b"loadFactor"
    out += b"I" + struct.pack(">H", 9) + b"threshold"
    out += bytes([TC_ENDBLOCKDATA, TC_NULL])
    # Field values: loadFactor, threshold
    capacity = 16
    while capacity * 0.75 < len(entries):
        capacity *= 2
    out += struct.pack(">fi", 0.75, int(capacity * 0.75))
    # HashMap.writeObject() data: bucket count and size
    if size is None:
        size = len(entries)
    out += bytes([TC_BLOCKDATA, 8]) + struct.pack(">ii", capacity, size)
    for key, value in entries.items():
        out += _java_string(key)
        if isinstance(value, bool):
            out += _java_boolean(value)
        else:
            out += _java_string(value)
    out += bytes([TC_ENDBLOCKDATA])
    return bytes(out)


def shared_prefs_xml(entries: dict[str, str]) -> bytes:
    """Serialize entries as Android shared preferences XML file."""
    lines = ["<?xml version='1.0' encoding='utf-8' standalone='yes' ?>", "<map>"]
    for key, value in entries.items():
        if isinstance(value, bool):
            value = "true" if value else "false"
            lines.append(
                f"    <boolean name={quoteattr(key)} value={quoteattr(value)} />"
            )
        else:
            lines.append(f"    <string name={quoteattr(key)}>{escape(value)}</string>")
    lines.append("</map>")
    return ("\n".join(lines) + "\n").encode("utf-8")
