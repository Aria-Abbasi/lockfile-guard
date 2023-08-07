#!/usr/bin/env python3
"""Validate and extend the bundled typosquat corpora.

The corpora are curated plain-text files. This script is the maintenance entry
point: it verifies that each file parses, declares an accurate entry count, and
reaches the minimum size, and it can merge an additional list of package names
(for example an export of the public download rankings) into a corpus.

Usage:
    python scripts/build_corpus.py --check
    python scripts/build_corpus.py --ecosystem npm --add extra-names.txt
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lockfile_guard.models import Ecosystem  # noqa: E402
from lockfile_guard.scanners.corpus import (  # noqa: E402
    CORPUS_MINIMUM_ENTRIES,
    DEFAULT_CORPUS_FILES,
    corpus_summary,
    load_corpus,
    parse_corpus_text,
)

DATA_DIR = REPO_ROOT / "lockfile_guard" / "data"


def corpus_path(ecosystem: Ecosystem) -> Path:
    return DATA_DIR / DEFAULT_CORPUS_FILES[ecosystem]


def read_extra_names(path: Path) -> list[str]:
    names: list[str] = []
    for lineno, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        names.extend(line.split())
        if len(names) > 100_000:
            raise SystemExit(f"{path}:{lineno}: refusing to read more than 100000 names")
    return names


def rewrite_corpus(path: Path, ecosystem: Ecosystem, added: list[str]) -> int:
    text = path.read_text(encoding="utf-8")
    header: list[str] = []
    existing: set[str] = set()
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            if stripped.startswith("# count:"):
                header.append("# count: __COUNT__")
            else:
                header.append(stripped)
            continue
        existing.update(ecosystem.normalize(token) for token in stripped.split())
    merged = sorted(existing | {ecosystem.normalize(name) for name in added})
    body: list[str] = []
    for index in range(0, len(merged), 10):
        body.append(" ".join(merged[index : index + 10]))
    candidate = "\n".join(header + ["#"] + body) + "\n"
    corpus = parse_corpus_text(
        candidate.replace("__COUNT__", str(len(merged))), ecosystem=ecosystem, source=str(path)
    )
    if corpus.count != len(merged):
        raise SystemExit("internal error: merged corpus lost entries")
    path.write_text(
        candidate.replace("__COUNT__", str(len(merged))), encoding="utf-8"
    )
    return len(merged)


def command_check() -> int:
    problems = 0
    for ecosystem in DEFAULT_CORPUS_FILES:
        corpus = load_corpus(ecosystem)
        status = "ok"
        if corpus.count < CORPUS_MINIMUM_ENTRIES:
            status = f"below minimum of {CORPUS_MINIMUM_ENTRIES}"
            problems += 1
        print(f"{ecosystem.slug:5s} {corpus.count:5d} entries  {status}")
        print(f"      provenance: {corpus.provenance}")
        for summary in corpus_summary({ecosystem: corpus}):
            print(
                "      aliases: {aliases}  known scopes: {scopes}".format(
                    aliases=summary["aliases"], scopes=len(summary["known_scopes"])
                )
            )
    return 1 if problems else 0


def command_add(ecosystem: Ecosystem, extra: Path, output: Path | None) -> int:
    target = output if output is not None else corpus_path(ecosystem)
    names = read_extra_names(extra)
    total = rewrite_corpus(target, ecosystem, names)
    print(f"wrote {target} with {total} entries ({len(names)} names considered)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate or extend corpus files")
    parser.add_argument("--check", action="store_true", help="validate both bundled corpora")
    parser.add_argument("--ecosystem", choices=["pypi", "npm"], help="corpus to extend")
    parser.add_argument("--add", type=Path, help="file with additional package names")
    parser.add_argument("--output", type=Path, help="write to this path instead of the corpus")
    args = parser.parse_args(argv)

    if args.check:
        return command_check()
    if args.ecosystem and args.add:
        return command_add(Ecosystem.from_slug(args.ecosystem), args.add, args.output)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
