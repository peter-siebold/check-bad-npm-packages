#!/usr/bin/env python3
import argparse
import re
import yaml
from pathlib import Path


# -----------------------------------------
# Format detection
# -----------------------------------------


def detect_format(text: str):
    if text.strip().startswith("|"):  # markdown table
        return "markdown"
    if re.search(r'".+":\s*\n', text) or re.search(r"^\S+:", text, re.MULTILINE):
        return "yaml"
    if re.search(r"@.+\d", text):  # could be list or flex
        # list format has `@version` attached to name
        if re.search(r".+@\d", text):
            return "list"
        return "flex"
    return "unknown"


# -----------------------------------------
# Parsers
# -----------------------------------------


def parse_markdown(text: str):
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    data = {}

    # Skip header and separator rows
    for line in lines:
        if line.startswith("| Package") or line.startswith("| ---"):
            continue
        if line.startswith("|"):
            parts = [p.strip() for p in line.strip("|").split("|")]
            if len(parts) >= 2:
                pkg = parts[0]
                versions = [v.strip() for v in parts[1].split(",")]
                data[pkg] = versions
    return data


def parse_yaml(text: str):
    y = yaml.safe_load(text) or {}
    data = {}
    for pkg, versions in y.items():
        if versions is None:
            data[pkg] = []
        elif isinstance(versions, list):
            data[pkg] = [str(v) for v in versions]
        else:
            data[pkg] = [str(versions)]
    return data


def parse_list(text: str):
    data = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or "@" not in line:
            continue
        pkg, ver = line.rsplit("@", 1)
        data.setdefault(pkg, []).append(ver)
    return data


def parse_flex(text: str):
    data = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        pkg, *vers = line.split(" ", 1)
        if not vers:
            continue
        versions = [v.strip() for v in vers[0].split(",")]
        data[pkg] = versions
    return data


# -----------------------------------------
# Writers
# -----------------------------------------


def write_markdown(outfile: Path, data: dict):
    with outfile.open("w") as f:
        f.write("| Package | Versions |\n")
        f.write("|---------|----------|\n")
        for pkg, versions in data.items():
            f.write(f"| {pkg} | {', '.join(versions)} |\n")


def write_yaml(outfile: Path, data: dict):
    with outfile.open("w") as f:
        yaml.dump(data, f, sort_keys=True)


def write_list(outfile: Path, data: dict):
    with outfile.open("w") as f:
        for pkg, versions in data.items():
            for v in versions:
                f.write(f"{pkg}@{v}\n")


def write_flex(outfile: Path, data: dict):
    with outfile.open("w") as f:
        for pkg, versions in data.items():
            f.write(f"{pkg} {', '.join(versions)}\n")


# -----------------------------------------
# Main
# -----------------------------------------


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", "-i", required=True)
    args = parser.parse_args()

    infile = Path(args.input)
    text = infile.read_text(encoding="utf-8")

    fmt = detect_format(text)

    if fmt == "markdown":
        data = parse_markdown(text)
    elif fmt == "yaml":
        data = parse_yaml(text)
    elif fmt == "list":
        data = parse_list(text)
    elif fmt == "flex":
        data = parse_flex(text)
    else:
        raise ValueError("Unknown input format")

    base = infile.stem

    # Write all output formats
    if fmt != "markdown":
        write_markdown(infile.with_name(f"{base}.md"), data)

    write_yaml(infile.with_name(f"{base}.yml"), data)
    write_list(infile.with_name(f"{base}.list.txt"), data)
    write_flex(infile.with_name(f"{base}.flex.txt"), data)

    print(f"Converted {fmt} → markdown/yml/list/flex")


if __name__ == "__main__":
    main()
