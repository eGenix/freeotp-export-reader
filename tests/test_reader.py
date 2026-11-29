"""Tests for the backup reading and decryption logic."""

import base64
import json

import pytest
from backup_builder import (
    build_entries,
    encrypted_key,
    java_serialize_map,
    shared_prefs_xml,
)
from conftest import (
    ODD_LENGTH_SECRET,
    PASSWORD,
    RFC4226_SECRET,
    RFC6238_SECRETS,
    TOKENS,
    UNICODE_ISSUER,
    UNICODE_LABEL,
    UUID_HOTP,
    UUID_STEAM,
    UUID_TOTP_SHA1,
    UUID_TOTP_SHA256,
    UUID_TOTP_SHA512_ALT,
    UUID_UNICODE,
    hotp,
)

import freeotp_export_reader as reader


@pytest.fixture(scope="module")
def tokens(backup_bytes) -> dict[str, dict]:
    """Decoded tokens of the test backup, indexed by uuid."""
    result = reader.read_backup(backup_bytes, PASSWORD)
    return {token["uuid"]: token for token in result["tokens"]}


def secret_of(token: dict) -> bytes:
    """Return the raw secret of an extracted token."""
    secret = token["secret"]
    return base64.b32decode(secret + "=" * (-len(secret) % 8))


### Loading


def test_load_java_serialized_map(backup_bytes, backup_entries):
    assert reader.load_entries(backup_bytes) == backup_entries


def test_load_shared_prefs_xml(backup_entries):
    assert reader.load_entries(shared_prefs_xml(backup_entries)) == backup_entries


def test_load_rejects_unknown_format():
    with pytest.raises(reader.FormatError, match="Unknown backup file format"):
        reader.load_entries(b"PK\x03\x04 not a backup")


def test_load_rejects_truncated_java_stream(backup_bytes):
    with pytest.raises(reader.FormatError):
        reader.load_entries(backup_bytes[: len(backup_bytes) // 2])


def test_load_rejects_xml_doctype():
    data = (
        b'<?xml version="1.0"?><!DOCTYPE map [<!ENTITY a "aaaa">]>'
        b'<map><string name="masterKey">&a;</string></map>'
    )
    with pytest.raises(reader.FormatError, match="DTD"):
        reader.load_entries(data)


def test_load_rejects_wrong_xml_root():
    with pytest.raises(reader.FormatError, match="<map>"):
        reader.load_entries(b"<?xml version='1.0'?><other></other>")


def test_load_rejects_invalid_xml():
    with pytest.raises(reader.FormatError, match="XML"):
        reader.load_entries(b"<?xml version='1.0'?><map><string>")


### Decryption and token extraction


def test_all_tokens_found(tokens):
    assert set(tokens) == {uuid for uuid, _, _ in TOKENS}


def test_token_count(backup_bytes):
    result = reader.read_backup(backup_bytes, PASSWORD)
    assert result["token_count"] == len(TOKENS)


def test_tokens_sorted_by_name(backup_bytes):
    result = reader.read_backup(backup_bytes, PASSWORD)
    names = [token["name"].casefold() for token in result["tokens"]]
    assert names == sorted(names)


def test_secrets_decrypted(tokens):
    for uuid, secret, _ in TOKENS:
        assert secret_of(tokens[uuid]) == secret


def test_secret_base32_matches_spec_example(tokens):
    # Example taken from the FreeOTP Token URI documentation
    assert tokens[UUID_TOTP_SHA1]["secret"] == "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert tokens[UUID_TOTP_SHA1]["secret_encoding"] == "base32"


def test_secret_alternative_encodings(tokens):
    token = tokens[UUID_TOTP_SHA1]
    assert bytes.fromhex(token["secret_hex"]) == RFC6238_SECRETS["SHA1"]
    assert base64.b64decode(token["secret_base64"]) == RFC6238_SECRETS["SHA1"]


def test_base32_secret_without_padding(tokens):
    # 23 byte Steam secret would require padding
    assert "=" not in tokens[UUID_STEAM]["secret"]


def test_totp_defaults(tokens):
    token = tokens[UUID_TOTP_SHA1]
    assert token["type"] == "TOTP"
    assert token["algorithm"] == "SHA1"
    assert token["digits"] == 6
    assert token["period"] == 30
    assert token["counter"] is None


def test_totp_explicit_parameters(tokens):
    token = tokens[UUID_TOTP_SHA256]
    assert token["algorithm"] == "SHA256"
    assert token["digits"] == 8
    assert token["period"] == 60


def test_hotp_parameters(tokens):
    token = tokens[UUID_HOTP]
    assert token["type"] == "HOTP"
    assert token["counter"] == 5
    assert token["digits"] == 6


def test_steam_defaults(tokens):
    token = tokens[UUID_STEAM]
    assert token["digits"] == 5
    assert token["encoder"] == "steam"
    assert tokens[UUID_TOTP_SHA1]["encoder"] is None


@pytest.mark.parametrize(
    ("uuid", "time_step", "expected"),
    [
        # RFC 6238 Appendix B test vectors for T=59 and T=1111111109
        (UUID_TOTP_SHA1, 59 // 30, "287082"),
        (UUID_TOTP_SHA1, 1111111109 // 30, "081804"),
        (UUID_TOTP_SHA256, 59 // 30, "46119246"),
        (UUID_TOTP_SHA256, 1111111109 // 30, "68084774"),
        (UUID_TOTP_SHA512_ALT, 59 // 30, "90693936"),
        (UUID_TOTP_SHA512_ALT, 1111111109 // 30, "25091201"),
    ],
)
def test_rfc6238_vectors(tokens, uuid, time_step, expected):
    token = tokens[uuid]
    code = hotp(secret_of(token), time_step, len(expected), token["algorithm"])
    assert code == expected


def test_rfc4226_vector(tokens):
    # RFC 4226 Appendix D: counter 5 -> 254676
    token = tokens[UUID_HOTP]
    assert secret_of(token) == RFC4226_SECRET
    code = hotp(secret_of(token), token["counter"], token["digits"], "SHA1")
    assert code == "254676"


def test_name_issuer_label(tokens):
    token = tokens[UUID_TOTP_SHA1]
    assert token["issuer"] == "Example"
    assert token["label"] == "eve@redhat.com"
    assert token["name"] == "Example:eve@redhat.com"


def test_issuer_from_issuer_parameter(tokens):
    token = tokens[UUID_TOTP_SHA256]
    assert token["issuer"] == "Provider1"
    assert token["name"] == "Provider1:Eve Smith"


def test_name_without_issuer(backup_entries):
    entries = build_entries(
        PASSWORD,
        [("u1", b"0123456789abcdef", {"label": "solo", "type": "TOTP"})],
        iterations=1000,
    )
    token = reader.decrypt_entries(entries, PASSWORD)["tokens"][0]
    assert token["issuer"] is None
    assert token["name"] == "solo"


def test_alt_labels_ignored(tokens):
    # FreeOTP ignores issuerAlt/labelAlt for restored tokens
    token = tokens[UUID_TOTP_SHA512_ALT]
    assert token["issuer"] == "OldIssuer"
    assert token["label"] == "old-label"
    assert token["metadata"]["issuerAlt"] == "NewIssuer"
    assert token["metadata"]["labelAlt"] == "new-label"


def _single_token(token_data: dict, secret: bytes = b"0123456789abcdef") -> dict:
    """Build a backup with a single token and return its record."""
    entries = build_entries(PASSWORD, [("u1", secret, token_data)], iterations=1000)
    return reader.decrypt_entries(entries, PASSWORD)["tokens"][0]


def test_steam_detection_ignores_issuer_alt():
    token = _single_token({"issuerExt": "Steam", "issuerAlt": "Old", "type": "TOTP"})
    assert token["encoder"] == "steam"
    token = _single_token({"issuerExt": "Old", "issuerAlt": "Steam", "type": "TOTP"})
    assert token["encoder"] is None


def test_empty_issuer_not_replaced():
    # FreeOTP only falls back to issuerInt if issuerExt is null
    token = _single_token(
        {"issuerExt": "", "issuerInt": "Param", "label": "x", "type": "TOTP"}
    )
    assert token["issuer"] == ""
    assert token["name"] == "x"


def test_unicode_and_escaped_labels(tokens):
    token = tokens[UUID_UNICODE]
    assert token["issuer"] == UNICODE_ISSUER
    assert token["label"] == UNICODE_LABEL


def test_lower_case_algorithm(tokens):
    assert tokens[UUID_UNICODE]["algorithm"] == "SHA256"


def test_odd_length_secret(tokens):
    token = tokens[UUID_UNICODE]
    assert secret_of(token) == ODD_LENGTH_SECRET
    assert "=" not in token["secret"]
    # KeePass expects padded base32
    keepass_secret = token["keepass"]["fields"]["TimeOtp-Secret-Base32"]
    assert keepass_secret.endswith("=")
    assert base64.b32decode(keepass_secret) == ODD_LENGTH_SECRET


@pytest.mark.parametrize(
    "token_data",
    [
        {"type": "TOTP", "digits": 0},
        {"type": "TOTP", "digits": -3},
        {"type": "TOTP", "digits": 11},
        {"type": "TOTP", "period": 0},
        {"type": "TOTP", "period": -5},
        {"type": "HOTP", "counter": -1},
        {"type": "TOTP", "digits": True},
        {"type": "TOTP", "period": "30"},
    ],
)
def test_invalid_token_parameters(token_data):
    with pytest.raises(reader.FormatError, match="Invalid"):
        _single_token(token_data)


def test_metadata(tokens):
    meta = tokens[UUID_TOTP_SHA256]["metadata"]
    assert meta["color"] == "a1b2c3"
    assert meta["image"] == "https://example.com/icon.png"
    assert meta["lock"] is True
    meta = tokens[UUID_TOTP_SHA1]["metadata"]
    assert meta["lastUsed"] == 1700000000000
    assert meta["lastUsed_iso"] == "2023-11-14T22:13:20+00:00"


def test_otpauth_uri_totp(tokens):
    assert tokens[UUID_TOTP_SHA1]["otpauth_uri"] == (
        "otpauth://totp/Example:eve%40redhat.com"
        "?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example"
        "&algorithm=SHA1&digits=6&period=30"
    )


def test_otpauth_uri_hotp(tokens):
    uri = tokens[UUID_HOTP]["otpauth_uri"]
    assert uri.startswith("otpauth://hotp/Big%20Corporation:eve%40bigco.com?")
    assert "issuer=Big%20Corporation" in uri
    assert uri.endswith("&counter=5")


def test_otpauth_uri_steam(tokens):
    assert "&encoder=steam" in tokens[UUID_STEAM]["otpauth_uri"]


def test_keepass_totp_fields(tokens):
    keepass = tokens[UUID_TOTP_SHA256]["keepass"]
    assert keepass["fields"] == {
        "TimeOtp-Secret-Base32": tokens[UUID_TOTP_SHA256]["secret"] + "====",
        "TimeOtp-Length": "8",
        "TimeOtp-Period": "60",
        "TimeOtp-Algorithm": "HMAC-SHA-256",
    }
    assert keepass["warnings"] == []


def test_keepass_hotp_fields(tokens):
    keepass = tokens[UUID_HOTP]["keepass"]
    assert keepass["fields"] == {
        "HmacOtp-Secret-Base32": tokens[UUID_HOTP]["secret"],
        "HmacOtp-Counter": "5",
    }
    assert keepass["warnings"] == []


def test_keepass_steam_unsupported(tokens):
    keepass = tokens[UUID_STEAM]["keepass"]
    # No fields, so that KeePass can't generate wrong codes
    assert keepass["fields"] == {}
    assert any("Steam" in warning for warning in keepass["warnings"])


def test_keepass_unsupported_algorithm():
    token = _single_token({"algo": "SHA384", "type": "TOTP"})
    assert token["keepass"]["fields"] == {}
    assert any("SHA384" in warning for warning in token["keepass"]["warnings"])
    # Also not supported by many otpauth URI clients
    assert any("SHA384" in warning for warning in token["warnings"])


@pytest.mark.parametrize(
    "token_data",
    [
        {"algo": "SHA256", "type": "HOTP"},
        {"digits": 8, "type": "HOTP"},
    ],
)
def test_keepass_unsupported_hotp(token_data):
    keepass = _single_token(token_data)["keepass"]
    assert keepass["fields"] == {}
    assert keepass["warnings"]


def test_hotp_counter_warning(tokens):
    assert any("counter" in warning for warning in tokens[UUID_HOTP]["warnings"])
    assert tokens[UUID_TOTP_SHA1]["warnings"] == []


def test_pbkdf2_sha1_fallback():
    entries = build_entries(
        PASSWORD,
        [("u1", b"0123456789abcdef", {"label": "x", "type": "TOTP"})],
        algorithm="PBKDF2withHmacSHA1",
        iterations=1000,
    )
    token = reader.decrypt_entries(entries, PASSWORD)["tokens"][0]
    assert secret_of(token) == b"0123456789abcdef"


def test_xml_backup_decrypts(backup_entries):
    result = reader.read_backup(shared_prefs_xml(backup_entries), PASSWORD)
    assert result["token_count"] == len(TOKENS)


def test_output_is_json_serializable(backup_bytes):
    result = reader.read_backup(backup_bytes, PASSWORD)
    assert json.loads(json.dumps(result)) == result


### Failure modes


def test_wrong_password(backup_bytes):
    with pytest.raises(reader.BadPasswordError):
        reader.read_backup(backup_bytes, "wrong password")


def test_missing_master_key(backup_entries):
    entries = dict(backup_entries)
    del entries["masterKey"]
    with pytest.raises(reader.FormatError, match="masterKey"):
        reader.decrypt_entries(entries, PASSWORD)


def _undecryptable(entries: dict, extra: int = 0) -> dict[str, dict]:
    """Decrypt entries, check that all other tokens still get decrypted and
    return the undecryptable tokens indexed by uuid.

    extra is the number of additional (non fixture) tokens in entries.

    """
    result = reader.decrypt_entries(entries, PASSWORD)
    problems = {token["uuid"]: token for token in result["undecryptable_tokens"]}
    assert result["undecryptable_token_count"] == len(problems)
    assert result["token_count"] == len(TOKENS) + extra - len(problems)
    return problems


def _modify_key(entries: dict, uuid: str, **changes) -> None:
    """Modify fields of the EncryptedKey object stored for uuid."""
    key = json.loads(json.loads(entries[uuid])["key"])
    key.update(changes)
    entries[uuid] = json.dumps({"key": json.dumps(key)})


def test_no_undecryptable_tokens(backup_bytes):
    result = reader.read_backup(backup_bytes, PASSWORD)
    assert result["undecryptable_token_count"] == 0
    assert result["undecryptable_tokens"] == []
    assert result["unrecognized_entries"] == []


def test_missing_secret_entry(backup_entries, caplog):
    entries = dict(backup_entries)
    del entries[UUID_HOTP]
    problem = _undecryptable(entries)[UUID_HOTP]
    assert problem["issuer"] == "Big Corporation"
    assert problem["label"] == "eve@bigco.com"
    assert problem["name"] == "Big Corporation:eve@bigco.com"
    assert problem["type"] == "HOTP"
    assert "no encrypted secret entry" in problem["reason"]
    assert "Android Keystore" in problem["reason"]
    assert problem["metadata"]["counter"] == 5
    assert problem["related_entries"] == []
    # The warning names the token
    assert "Big Corporation:eve@bigco.com" in caplog.text
    assert UUID_HOTP in caplog.text


def test_missing_secret_related_entries(backup_entries):
    # A secret stored under an unexpected name shows up as related entry
    entries = dict(backup_entries)
    entries[UUID_HOTP.upper() + "-key"] = entries.pop(UUID_HOTP)
    problems = _undecryptable(entries, extra=1)
    assert problems[UUID_HOTP]["related_entries"] == [UUID_HOTP.upper() + "-key"]
    # The renamed entry itself is reported as a secret without token data
    assert "no token data entry" in problems[UUID_HOTP.upper() + "-key"]["reason"]


def test_missing_token_data(backup_entries):
    entries = dict(backup_entries)
    del entries[UUID_HOTP + "-token"]
    problem = _undecryptable(entries)[UUID_HOTP]
    assert problem["name"] is None
    assert problem["issuer"] is None
    assert problem["metadata"] is None
    assert "no token data entry" in problem["reason"]


def test_tampered_token_ciphertext(backup_entries):
    entries = dict(backup_entries)
    key = json.loads(json.loads(entries[UUID_HOTP])["key"])
    cipher_text = key["mCipherText"]
    cipher_text[0] = (cipher_text[0] + 1) % 128
    _modify_key(entries, UUID_HOTP, mCipherText=cipher_text)
    problem = _undecryptable(entries)[UUID_HOTP]
    assert "could not be decrypted" in problem["reason"]
    assert problem["name"] == "Big Corporation:eve@bigco.com"


def test_secret_from_other_master_key(backup_entries):
    # Secret encrypted with the master key of another backup
    other = build_entries(PASSWORD, TOKENS[:1], iterations=1000)
    entries = dict(backup_entries)
    entries[TOKENS[0][0]] = other[TOKENS[0][0]]
    problem = _undecryptable(entries)[TOKENS[0][0]]
    assert "master key" in problem["reason"]


def test_swapped_token_algorithm_detected(backup_entries):
    # The key algorithm is authenticated as AAD, so changing it must fail
    entries = dict(backup_entries)
    _modify_key(entries, UUID_HOTP, mToken="HmacSHA256")
    assert "could not be decrypted" in _undecryptable(entries)[UUID_HOTP]["reason"]


def test_unsupported_cipher(backup_entries):
    entries = dict(backup_entries)
    _modify_key(entries, UUID_HOTP, mCipher="AES/CBC/PKCS5Padding")
    reason = _undecryptable(entries)[UUID_HOTP]["reason"]
    assert reason.startswith("invalid encrypted secret entry")
    assert "cipher" in reason


def test_non_string_entry_value(backup_entries):
    entries = dict(backup_entries)
    entries[UUID_HOTP] = 42
    assert "Expected a string" in _undecryptable(entries)[UUID_HOTP]["reason"]


def test_undecryptable_with_unreadable_token_data(backup_entries):
    entries = dict(backup_entries)
    del entries[UUID_HOTP]
    entries[UUID_HOTP + "-token"] = "{broken"
    problem = _undecryptable(entries)[UUID_HOTP]
    assert problem["name"] is None
    assert "unreadable" in problem["reason"]


def test_undecryptable_output_has_no_secrets(backup_entries):
    entries = dict(backup_entries)
    _modify_key(entries, UUID_HOTP, mCipher="AES/CBC/PKCS5Padding")
    problem = _undecryptable(entries)[UUID_HOTP]
    text = json.dumps(problem)
    assert "mCipherText" not in text
    assert "secret" not in problem


def test_unrecognized_entries_reported(backup_entries):
    # FreeOTP may store a "restoreComplete" flag in the backup preferences
    entries = dict(backup_entries)
    entries["restoreComplete"] = True
    entries["someSetting"] = '{"a": 1, "b": "x"}'
    result = reader.decrypt_entries(entries, PASSWORD)
    assert result["token_count"] == len(TOKENS)
    assert result["undecryptable_tokens"] == []
    assert result["unrecognized_entries"] == [
        {"name": "restoreComplete", "type": "bool", "json_fields": None},
        {"name": "someSetting", "type": "str", "json_fields": ["a", "b"]},
    ]


@pytest.mark.parametrize("serialize", [java_serialize_map, shared_prefs_xml])
def test_boolean_entries_loaded(backup_entries, serialize):
    entries = dict(backup_entries)
    entries["restoreComplete"] = True
    loaded = reader.load_entries(serialize(entries))
    assert loaded["restoreComplete"] is True
    result = reader.decrypt_entries(loaded, PASSWORD)
    assert result["token_count"] == len(TOKENS)
    assert [e["name"] for e in result["unrecognized_entries"]] == ["restoreComplete"]


def test_key_only_entry_without_partner(backup_entries):
    # An entry with a "key" field but no token data is reported as token
    entries = dict(backup_entries)
    entries["extra-uuid"] = entries[UUID_HOTP]
    problem = _undecryptable(entries, extra=1)["extra-uuid"]
    assert "no token data entry" in problem["reason"]


def test_java_map_size_mismatch(backup_entries):
    data = java_serialize_map(backup_entries, size=len(backup_entries) + 1)
    with pytest.raises(reader.FormatError, match="declares"):
        reader.load_entries(data)


def test_check_report(backup_entries):
    entries = dict(backup_entries)
    del entries[UUID_HOTP]
    result = reader.decrypt_entries(entries, PASSWORD)
    report = reader.check_report(result)
    assert set(report) == {
        "token_count",
        "decryptable_token_count",
        "undecryptable_token_count",
        "undecryptable_tokens",
        "unrecognized_entries",
    }
    assert report["token_count"] == len(TOKENS)
    assert report["decryptable_token_count"] == len(TOKENS) - 1
    assert report["undecryptable_token_count"] == 1
    assert report["undecryptable_tokens"][0]["uuid"] == UUID_HOTP


def test_unsupported_kdf(backup_entries):
    entries = dict(backup_entries)
    master = json.loads(entries["masterKey"])
    master["mAlgorithm"] = "scrypt"
    entries["masterKey"] = json.dumps(master)
    with pytest.raises(reader.FormatError, match="scrypt"):
        reader.decrypt_entries(entries, PASSWORD)


def test_excessive_iterations_rejected(backup_entries):
    entries = dict(backup_entries)
    master = json.loads(entries["masterKey"])
    master["mIterations"] = 10**12
    entries["masterKey"] = json.dumps(master)
    with pytest.raises(reader.FormatError, match="iteration"):
        reader.decrypt_entries(entries, PASSWORD)


def test_invalid_master_key_json(backup_entries):
    entries = dict(backup_entries)
    entries["masterKey"] = "{not json"
    with pytest.raises(reader.FormatError, match="masterKey"):
        reader.decrypt_entries(entries, PASSWORD)


def test_invalid_java_byte_values(backup_entries):
    entries = dict(backup_entries)
    master = json.loads(entries["masterKey"])
    master["mSalt"][0] = 300
    entries["masterKey"] = json.dumps(master)
    with pytest.raises(reader.FormatError, match="byte"):
        reader.decrypt_entries(entries, PASSWORD)


def test_invalid_gcm_parameters(backup_entries):
    entries = dict(backup_entries)
    master = json.loads(entries["masterKey"])
    master["mEncryptedKey"]["mParameters"] = [48, 3, 4, 1, 0]
    entries["masterKey"] = json.dumps(master)
    with pytest.raises(reader.FormatError, match="GCM"):
        reader.decrypt_entries(entries, PASSWORD)


def test_invalid_token_type(backup_entries):
    entries = dict(backup_entries)
    data = json.loads(entries[UUID_HOTP + "-token"])
    data["type"] = "FOO"
    entries[UUID_HOTP + "-token"] = json.dumps(data)
    with pytest.raises(reader.FormatError, match="type"):
        reader.decrypt_entries(entries, PASSWORD)


def test_token_algorithm_mismatch(backup_entries):
    # Token data says SHA256, but the key was stored as HmacSHA1
    entries = dict(backup_entries)
    data = json.loads(entries[UUID_HOTP + "-token"])
    data["algo"] = "SHA256"
    entries[UUID_HOTP + "-token"] = json.dumps(data)
    with pytest.raises(reader.FormatError, match="algorithm"):
        reader.decrypt_entries(entries, PASSWORD)


def test_unknown_encrypted_key_token(backup_entries):
    entries = dict(backup_entries)
    master = json.loads(entries["masterKey"])
    master["mEncryptedKey"] = encrypted_key(b"\x00" * 32, b"\x00" * 32, "DES")
    entries["masterKey"] = json.dumps(master)
    with pytest.raises(reader.FormatError, match="AES"):
        reader.decrypt_entries(entries, PASSWORD)


def test_short_gcm_iv(backup_entries):
    entries = dict(backup_entries)
    master = json.loads(entries["masterKey"])
    master["mEncryptedKey"]["mParameters"] = [48, 6, 4, 1, 0, 2, 1, 16]
    entries["masterKey"] = json.dumps(master)
    with pytest.raises(reader.FormatError, match="IV"):
        reader.decrypt_entries(entries, PASSWORD)


@pytest.mark.parametrize(
    "text",
    [
        '{"type": "TOTP", "digits": ' + "9" * 5000 + "}",
        "[" * 200000,
        '{"type": "TOTP", "period": NaN}',
        '{"type": "TOTP", "lastUsed": Infinity}',
    ],
)
def test_malformed_token_json(backup_entries, text):
    entries = dict(backup_entries)
    entries[UUID_HOTP + "-token"] = text
    with pytest.raises(reader.FormatError, match="JSON"):
        reader.decrypt_entries(entries, PASSWORD)


def test_load_rejects_utf16_xml_doctype():
    data = (
        "<?xml version='1.0' encoding='utf-16'?>"
        "<!DOCTYPE map [<!ENTITY a 'xx'>]><map></map>"
    ).encode("utf-16-le")
    with pytest.raises(reader.FormatError):
        reader.load_entries(b"\xff\xfe" + data)
    with pytest.raises(reader.FormatError):
        reader.load_entries(data)


def test_load_rejects_xml_string_children():
    with pytest.raises(reader.FormatError, match="child"):
        reader.load_entries(b"<map><string name='a'>x<b/>y</string></map>")


def test_load_rejects_self_referencing_map():
    # A HashMap containing itself as key (back reference to handle 0x7e0000)
    from backup_builder import java_serialize_map

    data = bytearray(java_serialize_map({"a": "b"}))
    key_start = data.index(b"\x74\x00\x01a")
    data[key_start : key_start + 4] = b"\x71\x00\x7e\x00\x01"
    with pytest.raises(reader.FormatError):
        reader.load_entries(bytes(data))


def test_empty_backup():
    entries = build_entries(PASSWORD, [], iterations=1000)
    result = reader.read_backup(java_serialize_map(entries), PASSWORD)
    assert result["tokens"] == []
    assert result["token_count"] == 0
