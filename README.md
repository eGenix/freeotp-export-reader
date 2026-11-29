# freeotp-export-reader

[![Tests](https://github.com/eGenix/freeotp-export-reader/actions/workflows/tests.yml/badge.svg)](https://github.com/eGenix/freeotp-export-reader/actions/workflows/tests.yml)
[![Documentation](https://img.shields.io/badge/docs-online-blue)](https://egenix.github.io/freeotp-export-reader/)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE.md)

A command line tool to extract the OTP token details from a [FreeOTP](https://freeotp.github.io/) (Android) backup file. You can then add your tokens to the OTP feature of [KeePass](https://keepass.info/) or [KeePassXC](https://keepassxc.org/).

The tool decrypts the backup using your backup password and writes the details of all tokens as pretty-printed JSON. For each token, you get:

- name, issuer and label
- token type (TOTP or HOTP)
- the secret key in base32 (plus hex and base64)
- hash algorithm, digits, period and counter
- the Steam code encoding, where used
- ready-to-use KeePass OTP fields and an `otpauth://` URI
- all other metadata stored in the backup (color, image, lock flag, last use, ...)

**Documentation:** https://egenix.github.io/freeotp-export-reader/

## Installation

- **Standalone executable:** download the file for your platform from the [releases page](https://github.com/eGenix/freeotp-export-reader/releases). Executables are available for Windows (x64), Linux (x64) and macOS (Apple Silicon). No Python needed.
- **Single script:** `freeotp_export_reader.py` is the whole tool. You can copy it anywhere and run it on its own. It needs [uv](https://docs.astral.sh/uv/), which installs Python 3.14 and the dependencies for you ([PEP 723](https://peps.python.org/pep-0723/)).
- **With uvx:** `uvx --from git+https://github.com/eGenix/freeotp-export-reader freeotp-export-reader`

## Getting started

Create a backup in the FreeOTP app: open the menu, choose **Backup** and save the file (e.g. `freeotp-backup.xml`). Copy it to your computer, then run:

```bash
./freeotp_export_reader.py freeotp-backup.xml
```

The tool prompts for the backup password and prints the JSON to stdout. Use `-o FILE` to write it to a file instead, and `--check` to only check the backup for tokens which cannot be decrypted, without writing out any secrets. See the [usage docs](https://egenix.github.io/freeotp-export-reader/usage/) for all options.

> **Warning:** The output contains your OTP secrets in plain text. Handle it like a password file: keep it only as long as needed and never commit it anywhere.

## Tokens which cannot be decrypted

FreeOTP does not always store the secrets of all tokens in its backups. In particular, tokens added after restoring a backup with FreeOTP 2.0.2 to 2.0.4, or after moving to a new device, may be missing their secret. The tool lists these tokens in the `undecryptable_tokens` section of its output, with the reason. Their secrets can't be recovered from the backup; re-enroll these accounts with their services.

Details: [Tokens which cannot be decrypted](https://egenix.github.io/freeotp-export-reader/undecryptable/)

## Development

```bash
uv sync              # set up the venv
uv run just test     # run the tests
uv run just lint     # run the pre-commit hooks
uv run just --list   # show all tasks
```

See the [development docs](https://egenix.github.io/freeotp-export-reader/development/) for details and the release process, and [CHANGELOG.md](CHANGELOG.md) for the release history.

## Security

Please report security issues privately, see [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE.md).

Copyright (c) 2026, eGenix.com Software, Skills and Services GmbH, Langenfeld, Germany.

Authors: Marc-André Lemburg <mal@egenix.com>, eGenix.com Software, Skills and Services GmbH
