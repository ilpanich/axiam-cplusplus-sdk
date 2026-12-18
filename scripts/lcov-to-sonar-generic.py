#!/usr/bin/env python3
"""Convert an lcov report (SF/DA records) into SonarQube generic coverage XML.

SonarQube Cloud has no native Swift coverage import; its generic format is

    <coverage version="1">
      <file path="repo/relative/path.swift">
        <lineToCover lineNumber="12" covered="true"/>
      </file>
    </coverage>

llvm-cov run in a container records absolute container paths
(/__w/<repo>/<repo>/Sources/...). --root names the checkout root to strip so
the emitted paths are repo-relative, which is what the scanner resolves.
Files outside the root are skipped with a warning. Stdlib only.

Usage: lcov-to-sonar-generic.py --root DIR [--output FILE] LCOV
"""
import argparse
import os
import sys
import xml.etree.ElementTree as ET


def parse(lcov_path, root):
    files = {}  # relative path -> {line: covered}
    current = None
    skipped = set()
    root = os.path.normpath(root)
    with open(lcov_path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if line.startswith("SF:"):
                path = os.path.normpath(line[3:])
                if os.path.isabs(path):
                    if path == root or not path.startswith(root + os.sep):
                        skipped.add(path)
                        current = None
                        continue
                    path = os.path.relpath(path, root)
                current = files.setdefault(path, {})
            elif line.startswith("DA:") and current is not None:
                num, _, rest = line[3:].partition(",")
                hits = rest.split(",")[0]
                n = int(num)
                current[n] = current.get(n, False) or float(hits) > 0
            elif line == "end_of_record":
                current = None
    return files, skipped


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("lcov")
    ap.add_argument("--root", required=True, help="checkout root to strip from absolute SF paths")
    ap.add_argument("--output", default="sonar-coverage.xml")
    args = ap.parse_args()

    files, skipped = parse(args.lcov, args.root)
    for p in sorted(skipped):
        print(f"warning: skipping {p} (outside root {args.root})", file=sys.stderr)
    if not files:
        print("error: no files with coverage data after path mapping", file=sys.stderr)
        return 1

    cov = ET.Element("coverage", version="1")
    for path in sorted(files):
        f = ET.SubElement(cov, "file", path=path)
        for n in sorted(files[path]):
            ET.SubElement(f, "lineToCover", lineNumber=str(n),
                          covered="true" if files[path][n] else "false")
    ET.indent(cov)
    ET.ElementTree(cov).write(args.output, encoding="utf-8", xml_declaration=True)
    print(f"{args.output}: {len(files)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
