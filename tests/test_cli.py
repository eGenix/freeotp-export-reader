"""Tests for the command line interface."""

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import PASSWORD, TOKENS
from typer.testing import CliRunner

import freeotp_export_reader as reader

PROJECT_DIR = Path(__file__).resolve().parent.parent
SCRIPT = PROJECT_DIR / "freeotp_export_reader.py"

runner = CliRunner()


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    """Make sure tests don't depend on env settings of the caller."""
    monkeypatch.delenv(reader.PASSWORD_ENV_VAR, raising=False)
    monkeypatch.delenv(reader.LOG_LEVEL_ENV_VAR, raising=False)


def invoke(*args, **kwargs):
    """Invoke the CLI app."""
    return runner.invoke(reader.app, [str(arg) for arg in args], **kwargs)


def test_password_from_prompt(backup_file):
    result = invoke(backup_file, input=PASSWORD + "\n")
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["token_count"] == len(TOKENS)


def test_password_from_env(backup_file, monkeypatch):
    monkeypatch.setenv(reader.PASSWORD_ENV_VAR, PASSWORD)
    result = invoke(backup_file)
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["token_count"] == len(TOKENS)


def test_password_from_file(backup_file, tmp_path):
    password_file = tmp_path / "password.txt"
    password_file.write_text(PASSWORD + "\n")
    result = invoke(backup_file, "--password-file", password_file)
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["token_count"] == len(TOKENS)


def test_password_from_stdin(backup_file):
    result = invoke(backup_file, "--password-file", "-", input=PASSWORD + "\n")
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["token_count"] == len(TOKENS)


def test_output_is_pretty_printed(backup_file, monkeypatch):
    monkeypatch.setenv(reader.PASSWORD_ENV_VAR, PASSWORD)
    result = invoke(backup_file)
    assert result.stdout.startswith('{\n  "')


def test_output_file(backup_file, tmp_path, monkeypatch):
    monkeypatch.setenv(reader.PASSWORD_ENV_VAR, PASSWORD)
    output = tmp_path / "tokens.json"
    result = invoke(backup_file, "--output", output)
    assert result.exit_code == 0, result.output
    assert result.stdout == ""
    assert json.loads(output.read_text())["token_count"] == len(TOKENS)
    # The output contains secrets, so only the owner may read it
    assert stat.S_IMODE(output.stat().st_mode) == 0o600


def test_output_file_not_overwritten(backup_file, tmp_path, monkeypatch):
    monkeypatch.setenv(reader.PASSWORD_ENV_VAR, PASSWORD)
    output = tmp_path / "tokens.json"
    output.write_text("keep me")
    result = invoke(backup_file, "--output", output)
    assert result.exit_code != 0
    assert "exists" in result.output
    assert output.read_text() == "keep me"


def test_output_file_force_overwrite(backup_file, tmp_path, monkeypatch):
    monkeypatch.setenv(reader.PASSWORD_ENV_VAR, PASSWORD)
    output = tmp_path / "tokens.json"
    output.write_text("replace me")
    output.chmod(0o644)
    result = invoke(backup_file, "--output", output, "--force")
    assert result.exit_code == 0, result.output
    assert json.loads(output.read_text())["token_count"] == len(TOKENS)
    assert stat.S_IMODE(output.stat().st_mode) == 0o600


def test_wrong_password_error(backup_file, monkeypatch):
    monkeypatch.setenv(reader.PASSWORD_ENV_VAR, "wrong")
    result = invoke(backup_file)
    assert result.exit_code == 1
    assert "password" in result.output.lower()
    assert "Traceback" not in result.output


def test_missing_backup_file(tmp_path, monkeypatch):
    monkeypatch.setenv(reader.PASSWORD_ENV_VAR, PASSWORD)
    result = invoke(tmp_path / "does-not-exist.xml")
    assert result.exit_code != 0


def test_invalid_backup_file(tmp_path, monkeypatch):
    monkeypatch.setenv(reader.PASSWORD_ENV_VAR, PASSWORD)
    path = tmp_path / "bogus.xml"
    path.write_bytes(b"garbage")
    result = invoke(path)
    assert result.exit_code == 1
    assert "Unknown backup file format" in result.output


def test_empty_password_file_rejected(backup_file, tmp_path):
    password_file = tmp_path / "password.txt"
    password_file.write_text("\n")
    result = invoke(backup_file, "--password-file", password_file)
    assert result.exit_code == 1
    assert "empty" in result.output.lower()


def test_version(monkeypatch):
    result = invoke("--version")
    assert result.exit_code == 0
    assert reader.__version__ in result.stdout


def test_invalid_log_level(backup_file, monkeypatch):
    monkeypatch.setenv(reader.PASSWORD_ENV_VAR, PASSWORD)
    monkeypatch.setenv(reader.LOG_LEVEL_ENV_VAR, "CHATTY")
    result = invoke(backup_file)
    assert result.exit_code == 1
    assert reader.LOG_LEVEL_ENV_VAR in result.output


def test_script_runs_standalone(backup_file, tmp_path):
    # The script must work on its own, without any other project files:
    # run a copy in an empty dir, in isolated mode (no user site, no
    # PYTHON* env vars, script dir not added to sys.path)
    script = tmp_path / "standalone" / SCRIPT.name
    script.parent.mkdir()
    shutil.copy(SCRIPT, script)
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in ("PYTHONPATH", reader.LOG_LEVEL_ENV_VAR)
    }
    env[reader.PASSWORD_ENV_VAR] = PASSWORD
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            str(script),
            str(backup_file),
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["token_count"] == len(TOKENS)


def test_stdout_is_utf8_with_other_locale_encoding(backup_file, backup_bytes):
    # JSON output must be UTF-8, even if stdout uses a different encoding,
    # e.g. a Windows code page when the output is redirected
    env = {
        key: value
        for key, value in os.environ.items()
        if key != reader.LOG_LEVEL_ENV_VAR
    }
    env[reader.PASSWORD_ENV_VAR] = PASSWORD
    env["PYTHONIOENCODING"] = "cp1252"
    env["PYTHONUTF8"] = "0"
    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(backup_file)],
        capture_output=True,
        env=env,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", "replace")
    output = json.loads(result.stdout.decode("utf-8"))
    assert output == reader.read_backup(backup_bytes, PASSWORD)


def test_version_in_sync_with_pyproject():
    import tomllib

    with open(PROJECT_DIR / "pyproject.toml", "rb") as f:
        pyproject = tomllib.load(f)
    assert pyproject["project"]["version"] == reader.__version__


def test_script_dependencies_in_sync_with_pyproject():
    import re
    import tomllib

    with open(PROJECT_DIR / "pyproject.toml", "rb") as f:
        pyproject = tomllib.load(f)
    script = SCRIPT.read_text()
    block = re.search(
        r"^# /// script\n(.*?)^# ///$", script, re.MULTILINE | re.DOTALL
    ).group(1)
    metadata = tomllib.loads(
        "\n".join(
            line.removeprefix("# ").removeprefix("#") for line in block.splitlines()
        )
    )
    assert metadata["dependencies"] == pyproject["project"]["dependencies"]
    assert metadata["requires-python"] == pyproject["project"]["requires-python"]


def test_password_file_with_bom(backup_file, tmp_path):
    password_file = tmp_path / "password.txt"
    password_file.write_bytes(b"\xef\xbb\xbf" + PASSWORD.encode() + b"\r\n")
    result = invoke(backup_file, "--password-file", password_file)
    assert result.exit_code == 0, result.output


def test_password_file_not_utf8(backup_file, tmp_path):
    password_file = tmp_path / "password.txt"
    password_file.write_bytes(b"\xff\xfe\xfa password\n")
    result = invoke(backup_file, "--password-file", password_file)
    assert result.exit_code == 1
    assert "UTF-8" in result.output
    assert "Traceback" not in result.output


@pytest.mark.skipif(not Path("/dev/full").exists(), reason="needs /dev/full")
def test_output_write_error(backup_file, monkeypatch):
    monkeypatch.setenv(reader.PASSWORD_ENV_VAR, PASSWORD)
    result = invoke(backup_file, "--output", "/dev/full", "--force")
    assert result.exit_code == 1
    assert "Cannot write output file" in result.output


def test_output_dir_missing(backup_file, tmp_path, monkeypatch):
    monkeypatch.setenv(reader.PASSWORD_ENV_VAR, PASSWORD)
    result = invoke(backup_file, "--output", tmp_path / "missing" / "out.json")
    assert result.exit_code == 1
    assert "Cannot write output file" in result.output


def test_output_no_temp_files_left(backup_file, tmp_path, monkeypatch):
    monkeypatch.setenv(reader.PASSWORD_ENV_VAR, PASSWORD)
    output_dir = tmp_path / "out"
    output_dir.mkdir()
    output = output_dir / "tokens.json"
    assert invoke(backup_file, "--output", output).exit_code == 0
    assert invoke(backup_file, "--output", output).exit_code == 1
    assert invoke(backup_file, "--output", output, "--force").exit_code == 0
    assert [path.name for path in output_dir.iterdir()] == ["tokens.json"]


def test_output_symlink_not_followed(backup_file, tmp_path, monkeypatch):
    monkeypatch.setenv(reader.PASSWORD_ENV_VAR, PASSWORD)
    target = tmp_path / "target.txt"
    target.write_text("keep me")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    result = invoke(backup_file, "--output", link)
    assert result.exit_code == 1
    result = invoke(backup_file, "--output", link, "--force")
    assert result.exit_code == 0
    # The link gets replaced, the target stays untouched
    assert target.read_text() == "keep me"
    assert not link.is_symlink()


def test_script_is_executable():
    assert os.access(SCRIPT, os.X_OK)
    assert SCRIPT.read_text().startswith("#!/usr/bin/env -S uv run --script\n")


def test_script_imports_no_project_modules():
    # Only stdlib and the declared third-party dependencies may be imported
    import ast

    tree = ast.parse(SCRIPT.read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "relative imports are not allowed"
            imported.add(node.module.split(".")[0])
    third_party = imported - set(sys.stdlib_module_names)
    assert third_party == {"cryptography", "javaobj", "typer"}


@pytest.fixture
def broken_backup_file(tmp_path, backup_entries):
    """Backup file with one token lacking its encrypted secret."""
    from backup_builder import java_serialize_map
    from conftest import UUID_HOTP

    entries = dict(backup_entries)
    del entries[UUID_HOTP]
    path = tmp_path / "broken-backup.xml"
    path.write_bytes(java_serialize_map(entries))
    return path


def test_check_mode_clean(backup_file, monkeypatch):
    monkeypatch.setenv(reader.PASSWORD_ENV_VAR, PASSWORD)
    result = invoke(backup_file, "--check")
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert report["undecryptable_token_count"] == 0
    assert report["decryptable_token_count"] == len(TOKENS)
    assert "tokens" not in report


def test_check_mode_finds_undecryptable(broken_backup_file, monkeypatch):
    from conftest import UUID_HOTP

    monkeypatch.setenv(reader.PASSWORD_ENV_VAR, PASSWORD)
    result = invoke(broken_backup_file, "--check")
    assert result.exit_code == reader.EXIT_UNDECRYPTABLE
    report = json.loads(result.stdout)
    assert report["undecryptable_token_count"] == 1
    problem = report["undecryptable_tokens"][0]
    assert problem["uuid"] == UUID_HOTP
    assert problem["issuer"] == "Big Corporation"
    assert problem["label"] == "eve@bigco.com"
    # No secrets in the check output
    assert '"secret' not in result.stdout
    assert "GEZDGNBV" not in result.stdout
    assert "could not be decrypted" in result.stderr


def test_check_mode_output_file(broken_backup_file, tmp_path, monkeypatch):
    monkeypatch.setenv(reader.PASSWORD_ENV_VAR, PASSWORD)
    output = tmp_path / "report.json"
    result = invoke(broken_backup_file, "--check", "--output", output)
    assert result.exit_code == reader.EXIT_UNDECRYPTABLE
    assert json.loads(output.read_text())["undecryptable_token_count"] == 1


def test_regular_mode_reports_undecryptable(broken_backup_file, monkeypatch):
    monkeypatch.setenv(reader.PASSWORD_ENV_VAR, PASSWORD)
    result = invoke(broken_backup_file)
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["token_count"] == len(TOKENS) - 1
    assert data["undecryptable_token_count"] == 1
    assert "could not be decrypted" in result.stderr


def test_check_mode_wrong_password(broken_backup_file, monkeypatch):
    monkeypatch.setenv(reader.PASSWORD_ENV_VAR, "wrong")
    result = invoke(broken_backup_file, "--check")
    assert result.exit_code == 1
