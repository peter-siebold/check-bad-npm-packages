# Check Bad npm Packages

A simple python script to check bad packages in a project. Runs through a root folder, tries to find sub project folders, tries to get package versions either via npm ls or scans the package-lock files (in case you wan to run this on a checked out branch before any npm ci)

Scan npm projects for specific package versions and warn if compromised versions are found.

Usage:

```
./check-packages.py --root /Development --packages list.txt --outfile /tmp/versions.log [--format text|json|csv] [--skip dir1,dir2] [--no-default-skip] [--lockfile-only]
```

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

Description:
This script recursively scans npm projects starting from the specified root directory.
It looks for package.json files and checks installed versions of packages listed in the
compromised packages file. If any compromised versions are found, it logs warnings.

The compromised packages file should list packages in the format:

```
	package-name@version
```

Lines starting with '#' are treated as comments and ignored.

The script can output results in text, JSON, or CSV format. It also supports skipping
certain directories during the scan.
By default, the script skips common directories like `node_modules`, `.next`, `.venv`, `.git, dist`, and `build`.
Use `--no-default-skip` to disable this behavior and only skip directories specified with `--skip`.
The `--lockfile-only` option restricts the scan to only read package-lock.json files, avoiding
the potentially slow `npm ls` command.

Examples:

```
./check-packages.py --root /Development --packages compromised.txt --outfile /tmp/report.txt
./check-packages.py --root /Projects --packages compromised.txt --outfile /tmp/report.json --format json --skip dist,build
./check-packages.py --root /Projects --packages compromised.txt --outfile /tmp/report.json --format json --skip-file skiplist.txt
./check-packages.py --root /Apps --packages compromised.txt --outfile /tmp/report.csv --format csv --no-default-skip --skip temp
./check-packages.py --root /MyProjects --packages compromised.txt --outfile /tmp/report.txt --lockfile-only
```

Notes: - Ensure you have Python 3 installed. - The script requires npm to be installed and accessible in the system PATH. - Running `npm ls` can be slow for large projects; consider using --lockfile-only for faster scans. - The script handles both npm v1 (nested dependencies) and npm v2/v3 (flat dependencies) lockfile formats. - Exit code is 0 if no compromised versions are found, 1 if any are found.
