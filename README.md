# check-packages

A simple python script to check bad packages in a project. Runs through a root folder, tries to find sub project folders, tries to get package versions either via npm ls or scans the package-lock files (in case you wan to run this on a checked out branch before any npm ci)

## Installation

Requires [uv](https://github.com/astral-sh/uv).

```bash
git clone <repo>
cd check-packages
uv sync

```

## Usage

```bash
uv run check-packages --root ./frontend --packages badpackages.yaml --input-format yaml --outfile report.json --format json
```

## Input formats

- `list`: one `pkg@version` per line
- `flex`: `pkg version1 version2,...`
- `markdown`: copy-paste from markdown tables
- `yaml`: structured mapping

Options:

```
--root: Root directory to scan (required)
--packages: File with compromised packages list (required)
--outfile: Output log file (required)
--format: Output format (text, json, csv). Default is text.
--skip: Comma-separated list of additional directories to skip (extends defaults)
--skip-file: File with directories to skip (one per line, # for comments)
--no-default-skip: Disable default skip list (only use --skip if provided)
--lockfile-only: Only read package-lock.json files (never run npm ls)
```
