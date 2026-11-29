"""Smoke tests for a standalone executable built with PyInstaller.

These tests only run if the environment variable
FREEOTP_EXPORT_READER_EXE points to the executable to test, e.g.:

    FREEOTP_EXPORT_READER_EXE=build/exe/freeotp-export-reader-... \\
        uv run pytest tests/test_executable.py --no-cov

"""

import json
import os
import subprocess
from pathlib import Path

import pytest
from conftest import PASSWORD, TOKENS

import freeotp_export_reader as reader

EXE_ENV_VAR = "FREEOTP_EXPORT_READER_EXE"

pytestmark = [
    pytest.mark.skipif(
        not os.environ.get(EXE_ENV_VAR),
        reason=f"{EXE_ENV_VAR} is not set",
    ),
    # Starting a onefile executable unpacks it first, which takes a while
    pytest.mark.timeout(120),
]


def run_exe(*args, env_password=PASSWORD):
    env = {
        key: value
        for key, value in os.environ.items()
        if key != reader.PASSWORD_ENV_VAR
    }
    if env_password is not None:
        env[reader.PASSWORD_ENV_VAR] = env_password
    exe = Path(os.environ[EXE_ENV_VAR]).resolve()
    return subprocess.run(
        [str(exe), *map(str, args)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        stdin=subprocess.DEVNULL,
        timeout=110,
        check=False,
    )


def test_exe_version():
    result = run_exe("--version")
    assert result.returncode == 0, result.stderr
    assert reader.__version__ in result.stdout


def test_exe_export_matches_module(backup_file, backup_bytes):
    result = run_exe(backup_file)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == reader.read_backup(backup_bytes, PASSWORD)
    assert json.loads(result.stdout)["token_count"] == len(TOKENS)


def test_exe_check_mode(backup_file):
    result = run_exe("--check", backup_file)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["undecryptable_token_count"] == 0
    assert '"secret' not in result.stdout


def test_exe_wrong_password(backup_file):
    result = run_exe(backup_file, env_password="wrong password")
    assert result.returncode == 1
    assert result.stdout == ""
