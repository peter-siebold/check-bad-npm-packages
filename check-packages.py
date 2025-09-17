#!/usr/bin/env python3
"""
check-packages.py

Scan npm projects for specific package versions and warn if compromised versions are found.

Usage:
    ./check-packages.py --root /Development --packages list.txt --outfile /tmp/versions.log [--format text|json|csv] [--skip dir1,dir2] [--no-default-skip] [--lockfile-only]
Options:
    --root: Root directory to scan (required)
    --packages: File with compromised packages list (required)
    --outfile: Output log file (required)
    --format: Output format (text, json, csv). Default is text.
    --skip: Comma-separated list of additional directories to skip (extends defaults)
    --skip-file: File with directories to skip (one per line, # for comments)
    --no-default-skip: Disable default skip list (only use --skip if provided)
    --lockfile-only: Only read package-lock.json files (never run npm ls)
    --input-format: Format of the compromised package list (list, flex, markdown, yaml). Default is list.
Description:
    This script recursively scans npm projects starting from the specified root directory.
    It looks for package.json files and checks installed versions of packages listed in the
    compromised packages file. If any compromised versions are found, it logs warnings.

    The compromised packages file should list packages in the format:
        package-name@version
    Lines starting with '#' are treated as comments and ignored.

    The script can output results in text, JSON, or CSV format. It also supports skipping
    certain directories during the scan.
    By default, the script skips common directories like node_modules, .next, .venv, .git, dist, and build.
    Use --no-default-skip to disable this behavior and only skip directories specified with --skip.
    The --lockfile-only option restricts the scan to only read package-lock.json files, avoiding
    the potentially slow `npm ls` command.
Examples:
    ./check-packages.py --root /Development --packages compromised.txt --outfile /tmp/report.txt
    ./check-packages.py --root /Projects --packages compromised.txt --outfile /tmp/report.json --format json --skip dist,build
    ./check-packages.py --root /Projects --packages compromised.txt --outfile /tmp/report.json --format json --skip-file skiplist.txt
    ./check-packages.py --root /Apps --packages compromised.txt --outfile /tmp/report.csv --format csv --no-default-skip --skip temp
    ./check-packages.py --root /MyProjects --packages compromised.txt --outfile /tmp/report.txt --lockfile-only
Notes:
    - Ensure you have Python 3 installed.
    - The script requires npm to be installed and accessible in the system PATH.
    - Running `npm ls` can be slow for large projects; consider using --lockfile-only for faster scans.
    - The script handles both npm v1 (nested dependencies) and npm v2/v3 (flat dependencies) lockfile formats.
    - Exit code is 0 if no compromised versions are found, 1 if any are found.
"""

import argparse
import csv
import json
import yaml
import os
import subprocess
import sys
from collections import defaultdict
from typing import Dict, List, Set


# Parse different input formats for compromised packages
def parse_list(path: str) -> Dict[str, Set[str]]:
    """Format: one package@version per line."""
    compromised = defaultdict(set)
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if not line or "@" not in line:
                continue
            name, ver = line.rsplit("@", 1)
            compromised[name].add(ver)
    return dict(compromised)


def parse_flex(path: str) -> Dict[str, Set[str]]:
    """Format: package version1 version2 OR package version1,version2."""
    compromised = defaultdict(set)
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.replace(",", " ").split()
            if len(parts) < 2:
                continue
            pkg, versions = parts[0], parts[1:]
            for v in versions:
                compromised[pkg].add(v)
    return dict(compromised)


def parse_markdown(path: str) -> Dict[str, Set[str]]:
    """Format: markdown table with columns Package | Versions."""
    compromised = defaultdict(set)
    with open(path, encoding="utf-8") as f:
        lines = [l.strip() for l in f if l.strip()]
    for line in lines:
        if line.startswith("| Package"):
            continue
        if line.startswith("| ---"):
            continue
        if not line.startswith("|"):
            continue
        cols = [c.strip() for c in line.strip("|").split("|")]
        if len(cols) < 2:
            continue
        pkg, vers = cols[0], cols[1]
        for v in vers.replace(",", " ").split():
            compromised[pkg].add(v)
    return dict(compromised)


def parse_yaml(path: str) -> Dict[str, Set[str]]:
    compromised = defaultdict(set)
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f)
    if isinstance(data, dict):
        for pkg, vers in data.items():
            if isinstance(vers, (list, set, tuple)):
                compromised[pkg].update(str(v) for v in vers)
            else:
                compromised[pkg].add(str(vers))
    return dict(compromised)


def read_compromised(path: str, fmt: str) -> Dict[str, Set[str]]:
    if fmt == "list":
        return parse_list(path)
    elif fmt == "flex":
        return parse_flex(path)
    elif fmt == "markdown":
        return parse_markdown(path)
    elif fmt == "yaml":
        return parse_yaml(path)
    else:
        raise ValueError(f"Unsupported input format: {fmt}")


# Scan skip list
def read_skip_file(path: str) -> Set[str]:
    """Read skip directories from file, one per line, ignoring comments."""
    skips: Set[str] = set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                skips.add(line)
    return skips


# Scan compromised packages files


def npm_ls_versions(proj_dir: str, pkg: str) -> List[str]:
    """Return all installed versions of pkg found via `npm ls`."""
    try:
        out = subprocess.check_output(
            ["npm", "ls", pkg, "--json", "--all", "--depth=99", "--prefix", proj_dir],
            stderr=subprocess.DEVNULL,
        )
        data = json.loads(out)
    except (subprocess.CalledProcessError, json.JSONDecodeError):
        return []

    versions: Set[str] = set()

    def collect(node: dict):
        deps = node.get("dependencies", {})
        if pkg in deps and "version" in deps[pkg]:
            versions.add(deps[pkg]["version"])
        for child in deps.values():
            collect(child)

    collect(data)
    return sorted(versions)


def lockfile_versions(proj_dir: str, pkg: str) -> List[str]:
    """Return all installed versions of pkg from package-lock.json (v1/v2/v3)."""
    lock_path = os.path.join(proj_dir, "package-lock.json")
    if not os.path.exists(lock_path):
        return []
    try:
        with open(lock_path, encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError:
        return []

    versions: Set[str] = set()

    # npm v2/v3 format
    packages = data.get("packages")
    if isinstance(packages, dict):
        nm_path = os.path.join("node_modules", pkg).replace("\\", "/")
        for k, v in packages.items():
            if not isinstance(v, dict):
                continue
            if k.endswith(nm_path) and "version" in v:
                versions.add(v["version"])

    # npm v1 format (nested deps)
    def collect(node: dict):
        deps = node.get("dependencies", {})
        if pkg in deps and "version" in deps[pkg]:
            versions.add(deps[pkg]["version"])
        for child in deps.values():
            collect(child)

    if "dependencies" in data:
        collect(data)

    return sorted(versions)


def main():
    parser = argparse.ArgumentParser(
        description="Check for compromised npm package versions."
    )
    parser.add_argument("--root", required=True, help="Root directory to scan")
    parser.add_argument(
        "--packages", required=True, help="File with compromised packages list"
    )
    parser.add_argument("--outfile", required=True, help="Output log file")
    parser.add_argument(
        "--format",
        choices=["text", "json", "csv"],
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument(
        "--skip",
        help="Comma-separated list of additional directories to skip (extends defaults)",
    )
    parser.add_argument(
        "--skip-file",
        help="File with directories to skip (one per line, # for comments)",
    )
    parser.add_argument(
        "--no-default-skip",
        action="store_true",
        help="Disable default skip list (only use --skip if provided)",
    )
    parser.add_argument(
        "--lockfile-only",
        action="store_true",
        help="Only read package-lock.json files (never run npm ls)",
    )
    parser.add_argument(
        "--input-format",
        choices=["list", "flex", "markdown", "yaml"],
        default="list",
        help="Format of the compromised package list (default: list)",
    )

    args = parser.parse_args()

    # Default skip list
    default_skip = {"node_modules", ".git", "dist", "build"}

    if args.no_default_skip:
        skip_dirs = set()
    else:
        skip_dirs = set(default_skip)

    if args.skip:
        skip_dirs.update(s.strip() for s in args.skip.split(",") if s.strip())

    if args.skip_file:
        skip_dirs.update(read_skip_file(args.skip_file))

    compromised = read_compromised(args.packages, args.input_format)

    total_warnings = 0
    results = []

    # Walk projects
    for dirpath, dirs, files in os.walk(args.root):
        # prune unwanted dirs
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        if "package.json" not in files:
            continue

        proj_dir = dirpath
        print(f"Scanning project: {proj_dir}")

        for pkg, badvers in compromised.items():
            versions = []
            if not args.lockfile_only:
                versions = npm_ls_versions(proj_dir, pkg)
            if not versions:
                versions = lockfile_versions(proj_dir, pkg)

            for v in versions:
                compromised_flag = v in badvers
                results.append(
                    {
                        "project": proj_dir,
                        "package": pkg,
                        "version": v,
                        "compromised": compromised_flag,
                    }
                )
                if compromised_flag:
                    print(f"\033[91mWARNING: {pkg}@{v} found in {proj_dir}\033[0m")
                    total_warnings += 1

    # Write output
    if args.format == "text":
        with open(args.outfile, "w", encoding="utf-8") as out:
            out.write(f"== Package scan report ({args.root}) ==\n")

            # group results by project -> package -> versions
            grouped: Dict[str, Dict[str, List[dict]]] = {}
            for entry in results:
                proj = entry["project"]
                pkg = entry["package"]
                grouped.setdefault(proj, {}).setdefault(pkg, []).append(entry)

            for proj, pkgs in grouped.items():
                out.write(f"\n## Project: {proj}\n")
                for pkg, entries in pkgs.items():
                    out.write(f"- {pkg}:\n")
                    for e in sorted(entries, key=lambda x: x["version"]):
                        line = f"  - {e['version']}"
                        if e["compromised"]:
                            line += "  ⚠ COMPROMISED"
                        out.write(line + "\n")

    elif args.format == "json":
        grouped: Dict[str, Dict[str, List[dict]]] = {}
        for entry in results:
            proj = entry["project"]
            pkg = entry["package"]
            grouped.setdefault(proj, {}).setdefault(pkg, []).append(
                {"version": entry["version"], "compromised": entry["compromised"]}
            )
        with open(args.outfile, "w", encoding="utf-8") as out:
            json.dump(grouped, out, indent=2)

    elif args.format == "csv":
        with open(args.outfile, "w", newline="", encoding="utf-8") as out:
            writer = csv.DictWriter(
                out, fieldnames=["project", "package", "version", "compromised"]
            )
            writer.writeheader()
            writer.writerows(results)

    # Summary
    print(f"\nScan complete. Results written to {args.outfile}")
    if total_warnings:
        print(f"⚠ {total_warnings} compromised versions found!")
        sys.exit(1)
    else:
        print("No compromised versions found.")
        sys.exit(0)


if __name__ == "__main__":
    main()
