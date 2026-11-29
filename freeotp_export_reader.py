#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.14"
# dependencies = [
#     "cryptography>=46",
#     "javaobj-py3>=0.4.4",
#     "typer>=0.20",
# ]
# ///
"""Extract OTP token details from FreeOTP (Android) backups.

Decrypts a FreeOTP backup file using the backup password and outputs the
details of all tokens as JSON, ready for import into KeePass' OTP feature.

This is a self-contained script. Run it with:

    uv run freeotp_export_reader.py BACKUP_FILE

or directly as ./freeotp_export_reader.py BACKUP_FILE (uv installs Python
and the dependencies listed above automatically).

Backup format
-------------

FreeOTP 2.x backups are a ``Map<String, String>`` of shared preference
entries. The external backup ("Backup" menu entry) writes this map using
Java's ``ObjectOutputStream``; the Android auto backup stores it as shared
preferences XML file. Both formats are supported.

The map contains these entries:

``masterKey``
    JSON (Gson) of a ``MasterKey`` object: a random AES master key, encrypted
    with AES/GCM using a key derived from the backup password via PBKDF2.

``<uuid>``
    JSON object ``{"key": "<EncryptedKey JSON>"}``: the token secret,
    encrypted with the master key using AES/GCM. The key algorithm name
    (e.g. ``HmacSHA1``) is used as additional authenticated data (AAD).

``<uuid>-token``
    JSON (Gson) of the ``Token`` object holding the token parameters.

Copyright (c) 2026, eGenix.com Software, Skills and Services GmbH, Langenfeld,
Germany. Licensed under the Apache License, Version 2.0.

Authors: Marc-André Lemburg <mal@egenix.com>, eGenix.com Software, Skills
and Services GmbH

"""

__version__ = "0.4.0"

import base64
import hashlib
import json
import logging
import os
import struct
import sys
import tempfile
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated
from urllib.parse import quote, urlencode
from xml.parsers import expat

import javaobj.v2 as javaobj
import typer
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

log = logging.getLogger("freeotp_export_reader")

# Type alias for the decoded backup entries
type Entries = dict[str, object]

MASTER_KEY_ENTRY = "masterKey"
TOKEN_DATA_SUFFIX = "-token"

JAVA_STREAM_MAGIC = b"\xac\xed"
UTF8_BOM = b"\xef\xbb\xbf"

# PBKDF2 algorithms used by FreeOTP (Java names, compared case-insensitively)
PBKDF2_ALGORITHMS = {
    "pbkdf2withhmacsha512": "sha512",
    "pbkdf2withhmacsha1": "sha1",
}

# FreeOTP uses 100000 iterations; the upper limit protects against
# manipulated backups causing excessive run-times
MAX_PBKDF2_ITERATIONS = 10_000_000

SUPPORTED_CIPHER = "AES/GCM/NoPadding"
GCM_TAG_LENGTH = 16
MIN_GCM_IV_LENGTH = 8
AES_KEY_LENGTHS = (16, 24, 32)

TOKEN_TYPES = ("TOTP", "HOTP")
SAFE_ALGORITHMS = ("SHA1", "SHA224", "SHA256", "SHA384", "SHA512")
DEFAULT_ALGORITHM = "SHA1"
DEFAULT_PERIOD = 30
DEFAULT_COUNTER = 0

# Code encodings: FreeOTP selects these based on the issuer
DEFAULT_DIGITS = 6
MAX_DIGITS = 10
STEAM_ISSUER = "Steam"
STEAM_DIGITS = 5

# Algorithms supported by most otpauth URI clients (e.g. KeePassXC)
OTPAUTH_COMMON_ALGORITHMS = ("SHA1", "SHA256", "SHA512")

# Algorithm names used by KeePass for its built-in TOTP support
KEEPASS_TOTP_ALGORITHMS = {
    "SHA1": "HMAC-SHA-1",
    "SHA256": "HMAC-SHA-256",
    "SHA512": "HMAC-SHA-512",
}


### Exceptions


class ReaderError(Exception):
    """Base class for all errors raised by this module."""


class FormatError(ReaderError):
    """The backup data is not in the expected format."""


class DecryptionError(ReaderError):
    """Data in the backup could not be decrypted."""


class BadPasswordError(DecryptionError):
    """The backup password is not correct."""


### Loading the backup entries


def load_entries(data: bytes) -> Entries:
    """Load the shared preference entries from backup file data.

    Supports the Java serialized map written by FreeOTP's external backup
    and the Android shared preferences XML format.

    """
    if data.startswith(JAVA_STREAM_MAGIC):
        return _load_java_serialized(data)
    stripped = data.removeprefix(UTF8_BOM).lstrip()
    if stripped.startswith(b"<"):
        return _load_shared_prefs_xml(stripped)
    raise FormatError("Unknown backup file format")


def _load_java_serialized(data: bytes) -> Entries:
    """Load entries from a Java serialized Map<String, ?>."""
    try:
        content = javaobj.loads(data)
    except (
        EOFError,
        ValueError,
        KeyError,
        IndexError,
        TypeError,
        AttributeError,
        RecursionError,
        struct.error,
    ) as error:
        # These are the errors javaobj raises on malformed streams
        raise FormatError(f"Invalid Java serialization stream: {error}") from error
    if not isinstance(content, dict):
        raise FormatError(
            f"Expected a serialized map in the backup, found {type(content).__name__}"
        )
    _check_java_map_size(content)
    entries: Entries = {}
    for key, value in content.items():
        if not isinstance(key, javaobj.beans.JavaString):
            raise FormatError(f"Unexpected non-string key in backup: {key!r}")
        if isinstance(value, javaobj.beans.JavaString):
            entries[key.value] = value.value
        else:
            entries[key.value] = _java_value(value)
    log.debug("Loaded %d entries from Java serialized map", len(entries))
    return entries


def _check_java_map_size(content: dict) -> None:
    """Make sure all entries of a Java serialized HashMap were read, by
    comparing the entry count with the size written by HashMap.writeObject().
    """
    for classdesc, annotations in content.annotations.items():
        if classdesc.name != "java.util.HashMap":
            continue
        blockdata = getattr(annotations[0], "data", None) if annotations else None
        if not isinstance(blockdata, bytes) or len(blockdata) != 8:
            raise FormatError("Invalid HashMap data in Java serialization stream")
        _, size = struct.unpack(">ii", blockdata)
        if size != len(content):
            raise FormatError(
                f"The backup map declares {size} entries, but {len(content)} "
                "entries were read"
            )
        return
    raise FormatError("Expected a java.util.HashMap in the backup")


def _java_value(value: object) -> object:
    """Convert a deserialized Java boxed primitive (Boolean, Integer, Long,
    Float) to the Python value; other objects are returned as they are."""
    field_data = getattr(value, "field_data", None)
    if isinstance(field_data, dict):
        for fields in field_data.values():
            for field, field_value in fields.items():
                if getattr(field, "name", None) == "value":
                    return field_value
    return value


def value_type(value: object) -> str:
    """Return a short type name for an entry value, for reporting."""
    classdesc = getattr(value, "classdesc", None)
    if classdesc is not None:
        return classdesc.name
    return type(value).__name__


def _load_shared_prefs_xml(data: bytes) -> Entries:
    """Load entries from an Android shared preferences XML file."""
    root = _parse_xml_without_dtd(data)
    if root.tag != "map":
        raise FormatError(f"Expected <map> as XML root element, found <{root.tag}>")
    entries: Entries = {}
    for element in root:
        name = element.attrib.get("name")
        if name is None:
            raise FormatError(f"XML element <{element.tag}> without name attribute")
        entries[name] = _xml_value(element)
    log.debug("Loaded %d entries from shared preferences XML", len(entries))
    return entries


class _DTDFound(Exception):
    """Raised by the XML parser when a DTD is found."""


def _parse_xml_without_dtd(data: bytes) -> ET.Element:
    """Parse XML data, rejecting documents with DTD or entity declarations.

    Shared preference files never use DTDs; rejecting them avoids entity
    expansion attacks.

    """

    def reject(*args):
        """Expat handler rejecting DTD declarations."""
        raise _DTDFound

    builder = ET.TreeBuilder()
    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = reject
    parser.EntityDeclHandler = reject
    parser.StartElementHandler = builder.start
    parser.EndElementHandler = builder.end
    parser.CharacterDataHandler = builder.data
    try:
        parser.Parse(data, True)
    except _DTDFound:
        raise FormatError(
            "XML backups with DTD declarations are not supported"
        ) from None
    except expat.ExpatError as error:
        raise FormatError(f"Invalid XML backup: {error}") from error
    return builder.close()


def _xml_value(element: ET.Element) -> object:
    """Return the value of a shared preferences XML element."""
    tag = element.tag
    if tag == "string":
        if len(element):
            raise FormatError("Unexpected child elements in XML <string> element")
        return element.text or ""
    if tag == "set":
        return [child.text or "" for child in element]
    if tag in ("int", "long", "float", "boolean"):
        value = element.attrib.get("value")
        if value is None:
            raise FormatError(f"XML element <{tag}> without value attribute")
        try:
            if tag == "boolean":
                return value == "true"
            if tag == "float":
                return float(value)
            return int(value)
        except ValueError as error:
            raise FormatError(f"Invalid <{tag}> value {value!r}") from error
    raise FormatError(f"Unsupported XML element <{tag}> in backup")


### Decoding helpers


def _parse_json(text: object, what: str) -> dict:
    """Parse JSON text which must contain an object; what describes the data
    for error messages."""
    if not isinstance(text, str):
        raise FormatError(f"Expected a string for {what}, found {type(text).__name__}")
    try:
        value = json.loads(text, parse_constant=_reject_json_constant)
    except (ValueError, RecursionError) as error:
        # ValueError includes JSONDecodeError and too long integers
        raise FormatError(f"Invalid JSON in {what}: {error}") from error
    if not isinstance(value, dict):
        raise FormatError(f"Expected a JSON object in {what}")
    return value


def _reject_json_constant(name: str):
    """Reject the non-standard JSON constants NaN and (-)Infinity."""
    raise ValueError(f"non-standard JSON constant {name}")


def _require(obj: dict, key: str, kind: type | tuple[type, ...], what: str):
    """Return obj[key], making sure it exists and is of the given kind."""
    try:
        value = obj[key]
    except KeyError:
        raise FormatError(f"Missing {key!r} in {what}") from None
    # bool is a subclass of int, but never a valid int value here
    if not isinstance(value, kind) or (isinstance(value, bool) and kind is int):
        raise FormatError(f"Invalid {key!r} value in {what}: {value!r}")
    return value


def _optional(obj: dict, key: str, kind: type | tuple[type, ...], what: str):
    """Return obj[key] if present and not null, None otherwise. Present values
    must be of the given kind."""
    if obj.get(key) is None:
        return None
    return _require(obj, key, kind, what)


def java_bytes(values: object, what: str) -> bytes:
    """Convert a Gson serialized Java byte[] (list of signed ints) to bytes."""
    if not isinstance(values, list):
        raise FormatError(f"Expected a byte array for {what}")
    for value in values:
        if type(value) is not int or not -128 <= value <= 127:
            raise FormatError(f"Invalid byte value {value!r} in {what}")
    return bytes(value & 0xFF for value in values)


def parse_gcm_parameters(der: bytes, what: str) -> bytes:
    """Parse DER encoded GCM parameters as written by Java and return the IV.

    GCMParameters ::= SEQUENCE {
        aes-iv      OCTET STRING,
        aes-tLen    INTEGER DEFAULT 12 }

    Only the 16 byte authentication tag used by FreeOTP is supported.

    """

    def fail(reason: str):
        """Raise a FormatError for the parameters."""
        raise FormatError(f"Invalid GCM parameters in {what}: {reason}")

    # All lengths are small, so only the DER short length form is supported
    if len(der) < 2 or der[0] != 0x30 or der[1] != len(der) - 2:
        fail("not a DER sequence")
    body = der[2:]
    if len(body) < 2 or body[0] != 0x04:
        fail("missing IV")
    iv_length = body[1]
    iv = body[2 : 2 + iv_length]
    if len(iv) != iv_length or not MIN_GCM_IV_LENGTH <= iv_length <= 0x7F:
        fail("invalid IV length")
    rest = body[2 + iv_length :]
    tag_length = 12
    if rest:
        if len(rest) != 3 or rest[0] != 0x02 or rest[1] != 0x01:
            fail("invalid tag length field")
        tag_length = rest[2]
    if tag_length != GCM_TAG_LENGTH:
        fail(f"unsupported tag length {tag_length}")
    return iv


def decrypt_encrypted_key(obj: object, key: bytes, what: str) -> tuple[bytes, str]:
    """Decrypt a Gson serialized FreeOTP EncryptedKey object using key.

    Returns a tuple (plaintext, key algorithm). Raises DecryptionError in
    case the data could not be decrypted with the given key.

    """
    if not isinstance(obj, dict):
        raise FormatError(f"Expected an encrypted key object in {what}")
    cipher = _require(obj, "mCipher", str, what)
    if cipher.upper() != SUPPORTED_CIPHER.upper():
        raise FormatError(f"Unsupported cipher {cipher!r} in {what}")
    token = _require(obj, "mToken", str, what)
    ciphertext = java_bytes(_require(obj, "mCipherText", list, what), what)
    parameters = java_bytes(_require(obj, "mParameters", list, what), what)
    iv = parse_gcm_parameters(parameters, what)
    if len(key) not in AES_KEY_LENGTHS:
        raise FormatError(f"Invalid AES key length {len(key)} for {what}")
    try:
        plaintext = AESGCM(key).decrypt(iv, ciphertext, token.encode("utf-8"))
    except InvalidTag:
        raise DecryptionError(f"Could not decrypt {what}") from None
    return plaintext, token


def decrypt_master_key(entry: object, password: str) -> bytes:
    """Decrypt the backup master key using password."""
    what = MASTER_KEY_ENTRY
    master = _parse_json(entry, what)
    algorithm = _require(master, "mAlgorithm", str, what)
    try:
        hash_name = PBKDF2_ALGORITHMS[algorithm.lower()]
    except KeyError:
        raise FormatError(
            f"Unsupported key derivation algorithm {algorithm!r} in {what}"
        ) from None
    iterations = _require(master, "mIterations", int, what)
    if not 1 <= iterations <= MAX_PBKDF2_ITERATIONS:
        raise FormatError(f"Unsupported PBKDF2 iteration count {iterations} in {what}")
    salt = java_bytes(_require(master, "mSalt", list, what), what)
    if len(salt) not in AES_KEY_LENGTHS:
        raise FormatError(f"Unsupported salt length {len(salt)} in {what}")
    encrypted = _require(master, "mEncryptedKey", dict, what)
    if _require(encrypted, "mToken", str, what).upper() != "AES":
        raise FormatError(f"Expected an AES master key in {what}")

    # FreeOTP derives a key of the same size as the salt; Java encodes the
    # password as UTF-8 for PBKDF2
    log.debug("Deriving password key using %s, %d iterations", algorithm, iterations)
    password_key = hashlib.pbkdf2_hmac(
        hash_name, password.encode("utf-8"), salt, iterations, dklen=len(salt)
    )
    try:
        master_key, _ = decrypt_encrypted_key(encrypted, password_key, what)
    except DecryptionError:
        raise BadPasswordError("Invalid backup password") from None
    if len(master_key) not in AES_KEY_LENGTHS:
        raise FormatError(f"Invalid master key length {len(master_key)}")
    return master_key


### Token extraction


def _base32(data: bytes, padding: bool = False) -> str:
    """Return data as base32 string.

    Padding is omitted by default, as recommended for otpauth URIs.

    """
    encoded = base64.b32encode(data).decode("ascii")
    return encoded if padding else encoded.rstrip("=")


def _check_range(value: int, minimum: int, maximum: int | None, name: str, what):
    """Make sure value is in the range minimum to maximum (inclusive; None
    means no upper limit)."""
    if value < minimum or (maximum is not None and value > maximum):
        raise FormatError(f"Invalid {name} value {value} in {what}")


def _token_record(uuid: str, secret: bytes, key_algorithm: str, data: dict) -> dict:
    """Build the output record for a token from its secret and token data.

    This follows the semantics of FreeOTP's Token class for tokens restored
    from a backup (Token.deserialize()).

    """
    what = f"token data of {uuid}"

    token_type = _require(data, "type", str, what).upper()
    if token_type not in TOKEN_TYPES:
        raise FormatError(f"Unsupported token type {token_type!r} in {what}")

    algorithm = (_optional(data, "algo", str, what) or DEFAULT_ALGORITHM).upper()
    if algorithm not in SAFE_ALGORITHMS:
        raise FormatError(f"Unsupported hash algorithm {algorithm!r} in {what}")
    if key_algorithm.upper() != "HMAC" + algorithm:
        raise FormatError(
            f"Hash algorithm {algorithm!r} in {what} does not match the stored "
            f"key algorithm {key_algorithm!r}"
        )

    # FreeOTP ignores issuerAlt/labelAlt for restored tokens; these are only
    # used when migrating FreeOTP 1.x storage and are kept in the metadata
    issuer_ext = _optional(data, "issuerExt", str, what)
    issuer = (
        issuer_ext
        if issuer_ext is not None
        else _optional(data, "issuerInt", str, what)
    )
    label = _optional(data, "label", str, what)
    if label is None:
        label = ""

    # FreeOTP selects the code encoding based on the issuer label prefix
    steam = issuer_ext == STEAM_ISSUER
    digits = _optional(data, "digits", int, what)
    if digits is None:
        digits = STEAM_DIGITS if steam else DEFAULT_DIGITS
    _check_range(digits, 1, MAX_DIGITS, "digits", what)
    period = _optional(data, "period", int, what)
    if period is None:
        period = DEFAULT_PERIOD
    _check_range(period, 1, None, "period", what)
    counter = None
    warnings = []
    if token_type == "HOTP":
        counter = _optional(data, "counter", int, what)
        if counter is None:
            counter = DEFAULT_COUNTER
        _check_range(counter, 0, None, "counter", what)
        warnings.append(
            "FreeOTP does not update the HOTP counter in backups; the counter "
            "may be outdated, so check it against the counter shown in the app "
            "or resynchronize with the service"
        )
    if algorithm not in OTPAUTH_COMMON_ALGORITHMS:
        warnings.append(f"Many OTP clients (e.g. KeePassXC) do not support {algorithm}")

    record = {
        "uuid": uuid,
        "name": f"{issuer}:{label}" if issuer else label,
        "issuer": issuer,
        "label": label,
        "type": token_type,
        "secret": _base32(secret),
        "secret_encoding": "base32",
        "secret_hex": secret.hex(),
        "secret_base64": base64.b64encode(secret).decode("ascii"),
        "algorithm": algorithm,
        "digits": digits,
        "period": period,
        "counter": counter,
        "encoder": "steam" if steam else None,
    }
    record["otpauth_uri"] = otpauth_uri(record)
    record["keepass"] = keepass_fields(record, secret)
    record["warnings"] = warnings
    record["metadata"] = _metadata(data)
    return record


def _metadata(data: dict) -> dict:
    """Return all token data entries as metadata, adding a readable version
    of the last used timestamp."""
    metadata = dict(data)
    last_used = data.get("lastUsed")
    if isinstance(last_used, int) and not isinstance(last_used, bool):
        try:
            timestamp = datetime.fromtimestamp(last_used / 1000, UTC)
        except OverflowError, ValueError, OSError:
            log.warning("Invalid lastUsed timestamp %r", last_used)
        else:
            metadata["lastUsed_iso"] = timestamp.isoformat()
    return metadata


def otpauth_uri(record: dict) -> str:
    """Return an otpauth:// URI for a token record (as used e.g. by
    KeePassXC)."""
    label = quote(record["label"], safe="")
    if record["issuer"]:
        label = quote(record["issuer"], safe="") + ":" + label
    params = {"secret": record["secret"]}
    if record["issuer"]:
        params["issuer"] = record["issuer"]
    params["algorithm"] = record["algorithm"]
    params["digits"] = record["digits"]
    params["period"] = record["period"]
    if record["encoder"]:
        params["encoder"] = record["encoder"]
    if record["type"] == "HOTP":
        params["counter"] = record["counter"]
    query = urlencode(params, quote_via=quote)
    return f"otpauth://{record['type'].lower()}/{label}?{query}"


def keepass_fields(record: dict, secret: bytes) -> dict:
    """Return the KeePass (2.47+) string fields for the built-in OTP support
    of a token record, together with warnings about unsupported settings.

    The fields are left empty in case KeePass cannot generate correct codes
    for the token, so that wrong settings don't get imported by accident.

    """
    # KeePass expects padded base32 secrets
    secret_base32 = _base32(secret, padding=True)
    unsupported = []
    if record["encoder"] == "steam":
        unsupported.append(
            "Steam tokens use a special code encoding, which KeePass does not "
            "support; use the otpauth_uri (encoder=steam) with e.g. KeePassXC"
        )
    if record["type"] == "TOTP":
        keepass_algorithm = KEEPASS_TOTP_ALGORITHMS.get(record["algorithm"])
        if keepass_algorithm is None:
            unsupported.append(
                f"KeePass does not support TOTP with {record['algorithm']}; "
                "use the otpauth_uri with a client supporting it"
            )
        fields = {
            "TimeOtp-Secret-Base32": secret_base32,
            "TimeOtp-Length": str(record["digits"]),
            "TimeOtp-Period": str(record["period"]),
            "TimeOtp-Algorithm": keepass_algorithm,
        }
    else:
        if record["algorithm"] != "SHA1" or record["digits"] != 6:
            unsupported.append(
                "KeePass only supports HOTP with SHA1 and 6 digits; "
                "use the otpauth_uri with a client supporting other settings"
            )
        fields = {
            "HmacOtp-Secret-Base32": secret_base32,
            "HmacOtp-Counter": str(record["counter"]),
        }
    if unsupported:
        return {"fields": {}, "warnings": unsupported}
    return {"fields": fields, "warnings": []}


# FreeOTP only writes the token data without the secret when a token gets
# edited (Adapter.setLabel()). When a token is added, FreeOTP writes both
# entries, but only if it can encrypt the secret with the master key stored
# in the Android Keystore; errors are only logged (Adapter.add()). FreeOTP
# 2.0.2 - 2.0.4 did not store the master key in the keystore when restoring
# a backup, and the keystore is not transferred to new devices.
MISSING_SECRET_EXPLANATION = (
    "FreeOTP never stored the encrypted secret of this token in its backup, "
    "only the token details (written when the token was edited). This "
    "happens when FreeOTP cannot access its backup master key in the Android "
    "Keystore when the token is added, e.g. after restoring a backup with "
    "FreeOTP 2.0.2 - 2.0.4 or after moving to a new device. The secret cannot "
    "be recovered from this backup"
)


def _undecryptable_record(
    uuid: str, reason: str, entries: Entries, token_entry: object
) -> dict:
    """Build the output record for a token which cannot be decrypted.

    The issuer and label are taken from the token data, if available, so
    that the token can be identified. related_entries lists other entries
    referring to the uuid, which helps to diagnose unexpected formats.

    """
    record = {
        "uuid": uuid,
        "name": None,
        "issuer": None,
        "label": None,
        "type": None,
        "reason": reason,
    }
    metadata = None
    if token_entry is not None:
        try:
            metadata = _parse_json(token_entry, f"token data of {uuid}")
        except FormatError as error:
            record["reason"] += f"; the token data is unreadable as well: {error}"
    if metadata is not None:
        issuer = metadata.get("issuerExt")
        if issuer is None:
            issuer = metadata.get("issuerInt")
        label = metadata.get("label")
        record["issuer"] = issuer if isinstance(issuer, str) else None
        record["label"] = label if isinstance(label, str) else None
        token_type = metadata.get("type")
        record["type"] = token_type if isinstance(token_type, str) else None
        if record["label"] is not None:
            record["name"] = (
                f"{record['issuer']}:{record['label']}"
                if record["issuer"]
                else record["label"]
            )
    folded = uuid.casefold()
    record["related_entries"] = sorted(
        name
        for name in entries
        if folded in name.casefold() and name not in (uuid, uuid + TOKEN_DATA_SUFFIX)
    )
    record["metadata"] = metadata
    return record


def _entry_summary(name: str, value: object) -> dict:
    """Describe an unrecognized entry without revealing its value: name, type
    and, for JSON objects, the field names."""
    summary = {"name": name, "type": value_type(value), "json_fields": None}
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except ValueError, RecursionError:
            pass
        else:
            if isinstance(parsed, dict):
                summary["json_fields"] = sorted(parsed)
    return summary


def _is_key_entry(value: object) -> bool:
    """Return True if value looks like an encrypted secret entry."""
    if not isinstance(value, str):
        return False
    try:
        parsed = json.loads(value)
    except ValueError, RecursionError:
        return False
    return isinstance(parsed, dict) and "key" in parsed


def _decrypt_secret(uuid: str, value: object, master_key: bytes) -> tuple[bytes, str]:
    """Decrypt the secret stored in the key entry value of token uuid.

    Returns a tuple (secret, key algorithm).

    """
    key_entry = _parse_json(value, f"key entry {uuid}")
    key_obj = _parse_json(
        _require(key_entry, "key", str, f"key entry {uuid}"), f"key of {uuid}"
    )
    return decrypt_encrypted_key(key_obj, master_key, f"secret of token {uuid}")


def decrypt_entries(entries: Entries, password: str) -> dict:
    """Decrypt all tokens in the backup entries using password.

    Returns a dict with these items:

    - token_count / tokens: the decrypted token records, sorted by name
    - undecryptable_token_count / undecryptable_tokens: tokens which cannot
      be decrypted, with issuer, label, uuid and the reason
    - unrecognized_entries: entries not belonging to any token (name, type
      and JSON field names only)

    A wrong password or a broken master key entry raises an exception.

    """
    try:
        master_entry = entries[MASTER_KEY_ENTRY]
    except KeyError:
        raise FormatError(
            f"No {MASTER_KEY_ENTRY!r} entry found; not a FreeOTP backup"
        ) from None
    master_key = decrypt_master_key(master_entry, password)

    # Classify the entries: FreeOTP stores the encrypted secret under the
    # token uuid and the token data under "<uuid>-token"
    token_data_uuids = {
        name.removesuffix(TOKEN_DATA_SUFFIX)
        for name in entries
        if name.endswith(TOKEN_DATA_SUFFIX)
    }
    key_uuids = set()
    unrecognized = []
    for name, value in entries.items():
        if name == MASTER_KEY_ENTRY or name.endswith(TOKEN_DATA_SUFFIX):
            continue
        if name in token_data_uuids or _is_key_entry(value):
            key_uuids.add(name)
        else:
            log.info("Unrecognized backup entry %r (%s)", name, value_type(value))
            unrecognized.append(_entry_summary(name, value))

    tokens = []
    undecryptable = []
    for uuid in sorted(key_uuids | token_data_uuids):
        token_entry = entries.get(uuid + TOKEN_DATA_SUFFIX)
        if uuid not in key_uuids:
            reason = (
                f"no encrypted secret entry {uuid!r} found in the backup: "
                + MISSING_SECRET_EXPLANATION
            )
        elif token_entry is None:
            reason = (
                f"no token data entry {uuid + TOKEN_DATA_SUFFIX!r} found in the "
                "backup, so the token cannot be identified"
            )
        else:
            log.info("Decrypting token %s", uuid)
            try:
                secret, key_algorithm = _decrypt_secret(uuid, entries[uuid], master_key)
            except DecryptionError:
                reason = (
                    "the secret could not be decrypted with the backup's master "
                    "key (it was probably encrypted with a different master key)"
                )
            except FormatError as error:
                reason = f"invalid encrypted secret entry: {error}"
            else:
                token_data = _parse_json(token_entry, f"token data of {uuid}")
                tokens.append(_token_record(uuid, secret, key_algorithm, token_data))
                continue
        record = _undecryptable_record(uuid, reason, entries, token_entry)
        log.warning(
            "Cannot decrypt token %s (%s): %s",
            record["name"] if record["name"] is not None else "<unknown name>",
            uuid,
            reason,
        )
        undecryptable.append(record)

    tokens.sort(key=lambda token: (token["name"].casefold(), token["uuid"]))
    undecryptable.sort(
        key=lambda token: ((token["name"] or "").casefold(), token["uuid"])
    )
    return {
        "token_count": len(tokens),
        "tokens": tokens,
        "undecryptable_token_count": len(undecryptable),
        "undecryptable_tokens": undecryptable,
        "unrecognized_entries": unrecognized,
    }


def check_report(result: dict) -> dict:
    """Return the report for the check mode: the result of decrypt_entries()
    without the decrypted tokens and secrets."""
    return {
        "token_count": result["token_count"] + result["undecryptable_token_count"],
        "decryptable_token_count": result["token_count"],
        "undecryptable_token_count": result["undecryptable_token_count"],
        "undecryptable_tokens": result["undecryptable_tokens"],
        "unrecognized_entries": result["unrecognized_entries"],
    }


def read_backup(data: bytes, password: str) -> dict:
    """Read a FreeOTP backup file's data and return the decrypted tokens.

    See decrypt_entries() for the return value.

    """
    return decrypt_entries(load_entries(data), password)


### Command line interface


PASSWORD_ENV_VAR = "FREEOTP_PASSWORD"
LOG_LEVEL_ENV_VAR = "FREEOTP_EXPORT_READER_LOG_LEVEL"
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
DEFAULT_LOG_LEVEL = "WARNING"

# Exit code of the check mode in case undecryptable tokens were found
EXIT_UNDECRYPTABLE = 3

app = typer.Typer(
    add_completion=False,
    # Never show local variables in tracebacks, since these may hold secrets
    pretty_exceptions_show_locals=False,
    help="Extract OTP token details from a FreeOTP backup file as JSON.",
)


class CliError(Exception):
    """Error to be reported to the user without a traceback."""


class _StderrHandler(logging.StreamHandler):
    """Logging handler writing to the current sys.stderr (which may get
    replaced, e.g. when running the CLI in tests)."""

    @property
    def stream(self):
        """Return the current sys.stderr."""
        return sys.stderr

    @stream.setter
    def stream(self, value):
        """Ignore stream settings; sys.stderr is always used."""


def setup_logging() -> None:
    """Configure logging to stderr, using the log level set in the
    environment."""
    level = os.environ.get(LOG_LEVEL_ENV_VAR, DEFAULT_LOG_LEVEL).upper()
    if level not in LOG_LEVELS:
        raise CliError(
            f"Invalid log level {level!r} in {LOG_LEVEL_ENV_VAR}; "
            f"use one of {', '.join(LOG_LEVELS)}"
        )
    logging.basicConfig(
        level=level,
        handlers=[_StderrHandler()],
        format="%(levelname)s: %(name)s: %(message)s",
        force=True,
    )


def get_password(password_file: str | None) -> str:
    """Return the backup password.

    The password is read from password_file ("-" for stdin) if given, from
    the environment, or else prompted for.

    """
    if password_file is not None:
        try:
            if password_file == "-":
                line = sys.stdin.readline()
            else:
                with open(password_file, encoding="utf-8") as f:
                    line = f.readline()
        except OSError as error:
            raise CliError(f"Cannot read password file: {error}") from error
        except UnicodeDecodeError:
            raise CliError("The password file is not UTF-8 encoded") from None
        # Remove a byte order mark, e.g. written by Windows editors
        password = line.removeprefix("\ufeff").rstrip("\r\n")
    elif PASSWORD_ENV_VAR in os.environ:
        password = os.environ[PASSWORD_ENV_VAR]
    else:
        password = typer.prompt("FreeOTP backup password", hide_input=True, err=True)
    if not password:
        raise CliError("The backup password must not be empty")
    return password


def write_stdout_utf8(text: str) -> None:
    """Write text to stdout as UTF-8, independent of the stdout encoding.

    JSON is always UTF-8 encoded, but stdout may use a different encoding,
    e.g. a Windows code page when the output is redirected, which cannot
    encode all characters of token names.

    """
    buffer = getattr(sys.stdout, "buffer", None)
    if buffer is None:
        # Text-only stream (e.g. replaced for testing): no encoding involved
        sys.stdout.write(text)
        return
    sys.stdout.flush()
    buffer.write(text.encode("utf-8"))
    buffer.flush()


def write_output(text: str, output: Path | None, force: bool) -> None:
    """Write text to output or stdout.

    Output files are created readable for the owner only, since they contain
    the token secrets. The data is written to a temporary file first, which
    then atomically replaces the output file, so that existing files are
    never left half written. Existing files are only replaced if force is
    set.

    """
    if output is None:
        write_stdout_utf8(text)
        return
    if not force and os.path.lexists(output):
        raise CliError(
            f"Output file {output} already exists; use --force to replace it"
        )
    directory = output.parent
    tmp_path = None
    try:
        # mkstemp() creates the file with mode 0600
        fd, tmp_path = tempfile.mkstemp(
            dir=directory, prefix=f".{output.name}.", suffix=".tmp"
        )
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        if force:
            os.replace(tmp_path, output)
        else:
            # link() fails if the output file was created in the meantime
            os.link(tmp_path, output)
            os.unlink(tmp_path)
        tmp_path = None
    except FileExistsError:
        raise CliError(
            f"Output file {output} already exists; use --force to replace it"
        ) from None
    except OSError as error:
        raise CliError(f"Cannot write output file: {error}") from error
    finally:
        if tmp_path is not None and os.path.exists(tmp_path):
            os.unlink(tmp_path)


def version_callback(value: bool) -> None:
    """Print the version and exit."""
    if value:
        typer.echo(f"freeotp-export-reader {__version__}")
        raise typer.Exit()


@app.command()
def export(
    backup: Annotated[
        Path,
        typer.Argument(
            exists=True,
            dir_okay=False,
            readable=True,
            help="FreeOTP backup file (created via the Backup menu entry)",
        ),
    ],
    password_file: Annotated[
        str | None,
        typer.Option(
            "--password-file",
            "-p",
            help=(
                "Read the backup password from this file ('-' for stdin). "
                f"Otherwise, ${PASSWORD_ENV_VAR} is used or the password is "
                "prompted for."
            ),
        ),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output", "-o", help="Write the JSON to this file instead of stdout"
        ),
    ] = None,
    force: Annotated[
        bool, typer.Option("--force", "-f", help="Replace an existing output file")
    ] = False,
    indent: Annotated[int, typer.Option(min=0, max=16, help="JSON indentation")] = 2,
    check: Annotated[
        bool,
        typer.Option(
            "--check",
            help=(
                "Only check for tokens which cannot be decrypted: output a "
                "report with their issuer, label and token ID instead of the "
                "token details (no secrets). Exits with code "
                f"{EXIT_UNDECRYPTABLE} if such tokens are found."
            ),
        ),
    ] = False,
    version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            callback=version_callback,
            is_eager=True,
            help="Show the version and exit",
        ),
    ] = None,
) -> None:
    """Decrypt a FreeOTP backup and output the token details as JSON, ready
    for import into KeePass' OTP feature."""
    try:
        setup_logging()
        password = get_password(password_file)
        try:
            data = backup.read_bytes()
        except OSError as error:
            raise CliError(f"Cannot read backup file: {error}") from error
        result = read_backup(data, password)
        undecryptable = result["undecryptable_token_count"]
        if check:
            result = check_report(result)
        text = json.dumps(result, indent=indent, ensure_ascii=False) + "\n"
        write_output(text, output, force)
    except (CliError, ReaderError) as error:
        typer.echo(f"Error: {error}", err=True)
        raise typer.Exit(1) from None
    if undecryptable:
        typer.echo(
            f"Warning: {undecryptable} token(s) could not be decrypted; see "
            "'undecryptable_tokens' in the output",
            err=True,
        )
        if check:
            raise typer.Exit(EXIT_UNDECRYPTABLE)


def main() -> None:
    """Entry point for the console script."""
    app()


if __name__ == "__main__":
    main()
