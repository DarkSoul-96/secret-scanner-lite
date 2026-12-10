#!/usr/bin/env python3
"""secret-scanner-lite: find likely leaked secrets in a folder, read-only.

The scanner never modifies, moves, or deletes anything it inspects, and it
never prints a matched secret in full -- every finding is reported as
``path:line: [rule] ***REDACTED***``.

Exit codes:
    0  no likely secrets found
    1  at least one likely secret found
    2  usage error (for example, the target path does not exist)

Only the Python standard library is used, so the tool runs anywhere
Python 3.9+ is available with nothing to install.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Iterator, Sequence

__version__ = "1.0.0"

REDACTED = "***REDACTED***"

# Directories that are never worth scanning: version-control internals,
# caches, and vendored dependencies would only produce noise.
SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
    ".tox",
    "dist",
    "build",
}

# Extensions that are binary by nature; decoding them as text is pointless.
BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp",
    ".pdf", ".zip", ".gz", ".tar", ".xz", ".7z", ".rar",
    ".exe", ".dll", ".so", ".dylib", ".class", ".pyc", ".o", ".a",
    ".mp3", ".mp4", ".wav", ".ogg", ".mov", ".avi",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
}

DEFAULT_MAX_BYTES = 1_000_000

# Values that look like placeholders rather than real credentials. A generic
# assignment whose value contains one of these markers is ignored.
_PLACEHOLDER_MARKERS = (
    "example",
    "changeme",
    "change-me",
    "your-",
    "your_",
    "placeholder",
    "dummy",
    "sample",
    "redacted",
    "xxxx",
    "todo",
    "<",
    "${",
    "{{",
    "os.environ",
    "getenv",
    "process.env",
    "none",
    "null",
    "true",
    "false",
)


@dataclass(frozen=True)
class Finding:
    """One likely secret, with the secret itself already removed."""

    path: str
    line: int
    rule: str

    def render(self) -> str:
        return f"{self.path}:{self.line}: [{self.rule}] {REDACTED}"


@dataclass(frozen=True)
class Rule:
    name: str
    pattern: re.Pattern[str]
    # Index of the capture group that holds the secret, or 0 for the
    # whole match. Used only to test the value (e.g. for placeholders);
    # the value is never stored or printed.
    secret_group: int = 0
    check_placeholder: bool = False


def _compile(pattern: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(pattern, flags)


# Well-known credential shapes. Each pattern is deliberately specific so a
# match is a strong signal on its own, without needing surrounding context.
_SHAPE_RULES: tuple[Rule, ...] = (
    Rule("aws-access-key-id", _compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    Rule("github-token", _compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    Rule("github-fine-grained-token", _compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    Rule("openai-api-key", _compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    Rule("slack-token", _compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    Rule("google-api-key", _compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    Rule(
        "private-key-block",
        _compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    Rule(
        "jwt",
        _compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
    ),
    Rule(
        "bearer-token",
        _compile(r"(?i)\bBearer\s+([A-Za-z0-9_\-\.]{16,})"),
        secret_group=1,
        check_placeholder=True,
    ),
    Rule(
        "url-with-password",
        _compile(r"\b[a-z][a-z0-9+.\-]*://[^/\s:@]+:([^/\s@]{3,})@"),
        secret_group=1,
        check_placeholder=True,
    ),
)

# Generic fallback: a suggestive variable / key name assigned a quoted
# literal, e.g.  api_key = "..."   or   "password": "..."
_GENERIC_RULE = Rule(
    "generic-secret-assignment",
    _compile(
        r"(?i)\b(?:api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|"
        r"auth[_-]?token|password|passwd|pwd|private[_-]?key|client[_-]?secret)"
        r"\b\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']"
    ),
    secret_group=1,
    check_placeholder=True,
)

ALL_RULES: tuple[Rule, ...] = _SHAPE_RULES + (_GENERIC_RULE,)


def _looks_like_placeholder(value: str) -> bool:
    lowered = value.lower()
    if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
        return True
    # A run of one repeated character (e.g. "aaaaaaaa") is not a credential.
    return len(set(value)) == 1


def scan_line(line: str) -> list[str]:
    """Return the names of the rules that match one line of text.

    Rule names only -- the matched secret is never returned, so callers
    cannot accidentally log or print it.
    """
    hits: list[str] = []
    for rule in ALL_RULES:
        for match in rule.pattern.finditer(line):
            if rule.check_placeholder:
                value = match.group(rule.secret_group) or ""
                if _looks_like_placeholder(value):
                    continue
            hits.append(rule.name)
            break  # one finding per rule per line is enough
    return hits


def _is_probably_binary(chunk: bytes) -> bool:
    return b"\x00" in chunk


def iter_files(root: Path, extra_excludes: Iterable[str] = ()) -> Iterator[Path]:
    """Yield scannable files under *root* (or *root* itself if a file)."""
    excluded = set(extra_excludes)
    if root.is_file():
        if root.name not in excluded:
            yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        # Prune in place so os.walk does not descend into skipped trees.
        dirnames[:] = sorted(
            d for d in dirnames if d not in SKIP_DIRS and d not in excluded
        )
        for name in sorted(filenames):
            if name in excluded:
                continue
            path = Path(dirpath) / name
            if path.suffix.lower() in BINARY_SUFFIXES:
                continue
            if path.is_symlink():
                # Following links could escape the folder the user asked
                # to scan; a read-only audit should stay inside it.
                continue
            yield path


def scan_file(path: Path, display_path: str, max_bytes: int) -> list[Finding]:
    try:
        if path.stat().st_size > max_bytes:
            return []
        raw = path.read_bytes()
    except OSError:
        return []
    if _is_probably_binary(raw[:8192]):
        return []
    text = raw.decode("utf-8", errors="ignore")
    findings: list[Finding] = []
    for number, line in enumerate(text.splitlines(), start=1):
        for rule_name in scan_line(line):
            findings.append(Finding(path=display_path, line=number, rule=rule_name))
    return findings


def scan(root: Path, max_bytes: int = DEFAULT_MAX_BYTES,
         extra_excludes: Iterable[str] = ()) -> list[Finding]:
    """Scan *root* and return findings sorted by path, then line."""
    findings: list[Finding] = []
    for path in iter_files(root, extra_excludes):
        try:
            display = str(path.relative_to(root)) if root.is_dir() else path.name
        except ValueError:
            display = str(path)
        findings.extend(scan_file(path, display, max_bytes))
    findings.sort(key=lambda f: (f.path, f.line, f.rule))
    return findings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secret-scanner-lite",
        description=(
            "Scan a folder (read-only) for likely leaked secrets such as "
            "API keys, tokens, and passwords. Findings are printed as "
            "file:line with the secret redacted. Exits 1 if anything is found."
        ),
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="folder or file to scan (default: current directory)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print findings as JSON instead of plain text",
    )
    parser.add_argument(
        "--max-size",
        type=int,
        default=DEFAULT_MAX_BYTES,
        metavar="BYTES",
        help=f"skip files larger than this many bytes (default: {DEFAULT_MAX_BYTES})",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="NAME",
        help="file or directory name to skip; may be given more than once",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    root = Path(args.path)
    if not root.exists():
        print(f"error: path does not exist: {args.path}", file=sys.stderr)
        return 2
    if args.max_size <= 0:
        print("error: --max-size must be a positive number of bytes", file=sys.stderr)
        return 2

    findings = scan(root, max_bytes=args.max_size, extra_excludes=args.exclude)

    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        for finding in findings:
            print(finding.render())
        if findings:
            print(
                f"\n{len(findings)} likely secret(s) found. "
                "Rotate anything real, then remove it from the code and "
                "from version-control history.",
                file=sys.stderr,
            )
        else:
            print("No likely secrets found.", file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
