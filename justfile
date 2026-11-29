# Development tasks for freeotp-export-reader (requires uv; run via "uv run just")

export VIRTUAL_ENV := ""

# On Windows, use the bash shipped with Git for Windows
set windows-shell := ["bash", "-cu"]

# Project version, from pyproject.toml
version := `uv version --short`

# Platform name used for the standalone executables, e.g. "linux-x86_64"
platform := os() + "-" + arch()

# List available targets
default:
    @just --list

# Install the development environment
install:
    uv sync

# Run the test suite (with coverage)
test *ARGS:
    uv run pytest {{ARGS}}

# Run the pre-commit hooks on all files
lint:
    uv run prek run --all-files

# Build the documentation into site/
docs:
    uv run --group docs zensical build --clean

# Serve the documentation locally, rebuilding on changes
docs-serve:
    uv run --group docs zensical serve

# Build the package (wheel and sdist) into build/
build:
    uv build --out-dir build/

# Build a standalone executable for this platform into build/exe/
exe:
    uv run --group build pyinstaller --noconfirm --clean --onefile \
        --name freeotp-export-reader-{{version}}-{{platform}} \
        --distpath build/exe --workpath build/pyinstaller \
        --specpath build/pyinstaller freeotp_export_reader.py

# Create the distribution files in dist/ (packages, script and executable)
dist: build exe
    mkdir -p dist
    cp build/*.whl build/*.tar.gz dist/
    cp freeotp_export_reader.py dist/freeotp_export_reader-{{version}}.py
    cp build/exe/* dist/

# Check that a release tag (e.g. "v1.2.3") matches the project version
check-tag TAG:
    @test "{{TAG}}" = "v{{version}}" || \
        { echo "Tag {{TAG}} does not match project version {{version}}" >&2; exit 1; }

# Print the changelog entries of a release (default: the project version)
release-notes VERSION=version:
    #!/usr/bin/env sh
    notes=$(awk -v hdr="## [{{VERSION}}]" \
        'index($0, "## [") == 1 { found = (index($0, hdr) == 1); next } found' \
        CHANGELOG.md)
    if [ -z "$(printf '%s' "$notes" | tr -d '[:space:]')" ]; then
        echo "No changelog entries found for version {{VERSION}}" >&2
        exit 1
    fi
    printf '%s\n' "$notes"

# Run the tool, e.g. "just run backup.xml"
run *ARGS:
    uv run freeotp-export-reader {{ARGS}}

# Remove build and distribution artifacts
clean:
    rm -rf build dist site *.egg-info

# Additionally remove caches, bytecode and editor backup files
distclean: clean
    rm -rf .pytest_cache .coverage .ruff_cache
    find . -path ./.venv -prune -o -path ./agent -prune -o -path ./.git -prune -o \
        \( -name __pycache__ -o -name '*.pyc' -o -name '*~' -o -name '*.bak' \) \
        -print0 | xargs -0 rm -rf
