#!/usr/bin/env python3
"""
check-packages.py

Scan npm/pnpm projects for specific package versions and warn if compromised versions are found.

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
    --lockfile-only: Only read lock files (never run npm ls)
    --input-format: Format of the compromised package list (list, flex, markdown, yaml). Default is list.
    --package-manager: Which package manager data to use:
        auto (default): use npm; if pnpm-lock.yaml exists under --root, also use pnpm
        npm:            npm only (npm ls + package-lock.json)
        pnpm:           pnpm only (pnpm-lock.yaml; error if not found)
        both:           always use both npm and pnpm mechanisms

Description:
    This script recursively scans npm/pnpm projects starting from the specified root directory.
    It looks for package.json files and checks installed versions of packages listed in the
    compromised packages file. If any compromised versions are found, it logs warnings.

    The compromised packages file should list packages in the format:
        package-name@version
    Lines starting with '#' are treated as comments and ignored.

    The script can output results in text, JSON, or CSV format. It also supports skipping
    certain directories during the scan.
    By default, the script skips common directories like node_modules, .next, .venv, .git, dist, and build.
    Use --no-default-skip to disable this behavior and only skip directories specified with --skip.

    For npm, the script can use both `npm ls` and package-lock.json:
        - `npm ls` is used to discover installed versions (including nested dependencies).
        - package-lock.json (v1/v2/v3) is used as a fallback when `npm ls` is not available
          or when --lockfile-only is specified.

    For pnpm, the script reads pnpm-lock.yaml at the workspace root:
        - Each importer (workspace package) is mapped to its direct dependencies.
        - When scanning a project directory, its path relative to the workspace root is matched
          to the corresponding importer; the direct dependency versions for that importer are used.
        - Currently only direct dependencies from the lockfile are checked; transitive dependencies
          are not fully traversed.

    The --lockfile-only option restricts the scan to only read lock files (package-lock.json and/or
    pnpm-lock.yaml), avoiding the potentially slow `npm ls` command.

Examples:
    ./check-packages.py --root /Development --packages compromised.txt --outfile /tmp/report.txt
    ./check-packages.py --root /Projects --packages compromised.txt --outfile /tmp/report.json --format json --skip dist,build
    ./check-packages.py --root /Projects --packages compromised.txt --outfile /tmp/report.json --format json --skip-file skiplist.txt
    ./check-packages.py --root /Apps --packages compromised.txt --outfile /tmp/report.csv --format csv --no-default-skip --skip temp
    ./check-packages.py --root /MyProjects --packages compromised.txt --outfile /tmp/report.txt --lockfile-only
    ./check-packages.py --root /MyPnpmWorkspace --packages compromised.md --input-format markdown --outfile /tmp/report.txt --package-manager pnpm

Notes:
    - Ensure you have Python 3 installed.
    - For npm scanning, the script requires npm to be installed and accessible in the system PATH.
    - Running `npm ls` can be slow for large projects; consider using --lockfile-only for faster scans.
    - The script handles both npm v1 (nested dependencies) and npm v2/v3 (flat dependencies) lockfile formats.
    - For pnpm workspaces, set --root to the workspace root where pnpm-lock.yaml lives.
    - Exit code is 0 if no compromised versions are found, 1 if any are found, 2 for some fatal configuration errors.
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
from check_packages.hulud_detector import detect_all_hulud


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
    except (subprocess.CalledProcessError, json.JSONDecodeError, FileNotFoundError):
        return []

    versions: Set[str] = set()

    def collect(node: dict):
        deps = node.get("dependencies", {})
        if pkg in deps and "version" in deps[pkg]:
            versions.add(deps[pkg]["version"])
        for child in deps.values():
            if isinstance(child, dict):
                collect(child)

    if isinstance(data, dict):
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
            if isinstance(child, dict):
                collect(child)

    if "dependencies" in data and isinstance(data["dependencies"], dict):
        collect(data)

    return sorted(versions)


def load_pnpm_importer_versions(lock_path: str) -> Dict[str, Dict[str, Set[str]]]:
    """
    Parse pnpm-lock.yaml and build:
        importer_key -> { package_name -> {versions} }

    Supports:
      - Older format: dependencies: { foo: "1.0.0_@peer@1.0.0" }
      - Newer format: dependencies: { foo: { specifier: "^1.0.0", version: "1.0.0" } }
    """
    with open(lock_path, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}

    importer_versions: Dict[str, Dict[str, Set[str]]] = defaultdict(
        lambda: defaultdict(set)
    )

    importers_section = data.get("importers")
    if isinstance(importers_section, dict) and importers_section:
        importers = importers_section
    else:
        # Treat single-project lockfile as importer "."
        importers = {".": data}

    for importer_key, importer_data in importers.items():
        if not isinstance(importer_data, dict):
            continue
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = importer_data.get(section, {})
            if not isinstance(deps, dict):
                continue
            for pkg_name, entry in deps.items():
                if isinstance(entry, str):
                    if entry.startswith("link:") or entry.startswith("file:"):
                        # workspace/file links; linked project has its own importer entry
                        continue
                    base_ver = _extract_base_version(entry)
                    if base_ver:
                        importer_versions[importer_key][pkg_name].add(base_ver)
                elif isinstance(entry, dict):
                    ver = entry.get("version")
                    if not ver:
                        continue
                    base_ver = _extract_base_version(ver)
                    if base_ver:
                        importer_versions[importer_key][pkg_name].add(base_ver)

    return {imp: dict(pkgs) for imp, pkgs in importer_versions.items()}


# ------------------------------
# pnpm helpers
# ------------------------------


def _extract_base_version(ver: str) -> str:
    """
    Strip peer/context suffixes like:
      "1.0.0_@scope+peer@2.0.0" or "1.0.0(date-fns@4.1.0)(moment@2.30.1)".
    We want the plain version "1.0.0".
    """
    if not isinstance(ver, str):
        ver = str(ver)
    ver = ver.split("_", 1)[0]
    ver = ver.split("(", 1)[0]
    return ver


def load_pnpm_lock_data(lock_path: str):
    """Load pnpm-lock.yaml once and return the parsed data."""
    with open(lock_path, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return data


def build_pnpm_importer_versions(lock_data) -> Dict[str, Dict[str, Set[str]]]:
    """
    Build importer -> { package_name -> {versions} } from pnpm lock data.

    Only uses importer-level dependencies (direct deps):
      importers:
        apps/web-ui:
          dependencies:
            antd:
              specifier: ^5.27.6
              version: 5.27.6(date-fns@4.1.0)(moment@2.30.1)
    """
    importer_versions: Dict[str, Dict[str, Set[str]]] = defaultdict(
        lambda: defaultdict(set)
    )
    importers_section = (
        lock_data.get("importers") if isinstance(lock_data, dict) else None
    )

    if isinstance(importers_section, dict) and importers_section:
        importers = importers_section
    else:
        # Single-project lockfile: treat whole file as importer "."
        importers = {".": lock_data}

    for importer_key, importer_data in importers.items():
        if not isinstance(importer_data, dict):
            continue
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = importer_data.get(section, {})
            if not isinstance(deps, dict):
                continue
            for pkg_name, entry in deps.items():
                if isinstance(entry, str):
                    # link/file deps don't give us a concrete version here
                    if entry.startswith("link:") or entry.startswith("file:"):
                        continue
                    base_ver = _extract_base_version(entry)
                    if base_ver:
                        importer_versions[importer_key][pkg_name].add(base_ver)
                elif isinstance(entry, dict):
                    ver = entry.get("version")
                    if not ver:
                        continue
                    base_ver = _extract_base_version(ver)
                    if base_ver:
                        importer_versions[importer_key][pkg_name].add(base_ver)

    # Convert inner sets to plain dicts of sets
    return {imp: dict(pkgs) for imp, pkgs in importer_versions.items()}


def pnpm_lockfile_versions_for_project(
    workspace_root: str,
    proj_dir: str,
    pkg: str,
    pnpm_importer_versions: Dict[str, Dict[str, Set[str]]],
) -> List[str]:
    """
    Importer-aware lookup: which versions of `pkg` are direct deps
    of the importer corresponding to this project path?
    """
    if not pnpm_importer_versions:
        return []

    rel = os.path.relpath(proj_dir, workspace_root)
    if rel == ".":
        importer_key = "."
    else:
        importer_key = rel.replace("\\", "/")

    versions: Set[str] = set()

    if importer_key in pnpm_importer_versions:
        versions.update(pnpm_importer_versions[importer_key].get(pkg, set()))

    # Fallback for simple setups where only "." importer is used
    if not versions and "." in pnpm_importer_versions:
        versions.update(pnpm_importer_versions["."].get(pkg, set()))

    return sorted(versions)


def pnpm_global_versions_for_pkg(lock_data, pkg: str) -> Set[str]:
    """
    Global lookup: any occurrence of `pkg@X.Y.Z` in the "packages" section.

    This catches transitive deps like:

        packages:
          moment@2.30.1:
            resolution: ...

          antd@5.27.6(date-fns@4.1.0)(moment@2.30.1)(...):

    We only inspect the *keys* and look for the pattern "{pkg}@{version}".
    """
    versions: Set[str] = set()
    packages = lock_data.get("packages") if isinstance(lock_data, dict) else None
    if not isinstance(packages, dict):
        return versions

    needle = pkg + "@"

    for key in packages.keys():
        if not isinstance(key, str):
            continue
        if needle in key:
            # Take everything after "<pkg>@" and clean it up
            pos = key.find(needle)
            v = key[pos + len(needle) :]
            v = _extract_base_version(v)
            if v:
                versions.add(v)

    return versions


def main():
    parser = argparse.ArgumentParser(
        description="Check for compromised npm/pnpm package versions."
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
        help="Only read lock files (never run npm ls)",
    )
    parser.add_argument(
        "--input-format",
        choices=["list", "flex", "markdown", "yaml"],
        default="list",
        help="Format of the compromised package list (default: list)",
    )
    parser.add_argument(
        "--package-manager",
        choices=["auto", "npm", "pnpm", "both"],
        default="auto",
        help=(
            "Which package manager data to use: "
            "auto (default, detect pnpm and use npm too), "
            "npm (npm only), pnpm (pnpm only), both (try all)"
        ),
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

    pm = args.package_manager
    pnpm_lock_path_yaml = os.path.join(args.root, "pnpm-lock.yaml")

    # Decide which mechanisms to use
    use_npm = pm in ("npm", "both", "auto")
    use_pnpm = pm in ("pnpm", "both", "auto")

    pnpm_lock_data = None
    pnpm_importer_versions: Dict[str, Dict[str, Set[str]]] = {}

    if use_pnpm:
        if os.path.exists(pnpm_lock_path_yaml):
            try:
                pnpm_lock_data = load_pnpm_lock_data(pnpm_lock_path_yaml)
                pnpm_importer_versions = build_pnpm_importer_versions(pnpm_lock_data)
                print(f"Detected pnpm lockfile at {pnpm_lock_path_yaml}")
            except Exception as e:
                print(f"Warning: failed to parse pnpm-lock.yaml: {e}", file=sys.stderr)
                if pm == "pnpm":
                    print(
                        "Fatal: --package-manager pnpm but pnpm-lock.yaml could not be parsed.",
                        file=sys.stderr,
                    )
                    sys.exit(2)
                else:
                    use_pnpm = False
        else:
            msg = f"pnpm-lock.yaml not found under root: {args.root}"
            if pm == "pnpm":
                print(f"Fatal: --package-manager pnpm but {msg}", file=sys.stderr)
                sys.exit(2)
            else:
                print(f"Note: {msg}. pnpm data will not be used.", file=sys.stderr)
                use_pnpm = False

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

        # ----------------------------------------
        # Hulud 1 & 2 behavioral detection
        # ----------------------------------------
        hulud_findings = detect_all_hulud(proj_dir)
        for finding in hulud_findings:
            results.append(
                {
                    "project": proj_dir,
                    "package": finding["indicator"],
                    "version": finding.get("path", ""),
                    "compromised": True,
                }
            )
            print(
                f"\033[91mHULUD DETECTION: {finding['indicator']} → {finding.get('path','')} ({finding['description']})\033[0m"
            )
            total_warnings += 1

        for pkg, badvers in compromised.items():
            versions_set: Set[str] = set()

            # npm-based detection
            if use_npm and not args.lockfile_only:
                versions_set.update(npm_ls_versions(proj_dir, pkg))

            if use_npm:
                versions_set.update(lockfile_versions(proj_dir, pkg))

            # pnpm-based detection (direct deps)
            if use_pnpm and pnpm_importer_versions:
                versions_set.update(
                    pnpm_lockfile_versions_for_project(
                        workspace_root=args.root,
                        proj_dir=proj_dir,
                        pkg=pkg,
                        pnpm_importer_versions=pnpm_importer_versions,
                    )
                )

            # pnpm-based detection (global/transitive fallback)
            if use_pnpm and pnpm_lock_data is not None and not versions_set:
                # If we didn't see the package as a direct dep of this importer,
                # fall back to "anywhere in the lockfile".
                versions_set.update(pnpm_global_versions_for_pkg(pnpm_lock_data, pkg))

            versions = sorted(versions_set)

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
