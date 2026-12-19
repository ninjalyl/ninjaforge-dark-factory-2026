#!/usr/bin/env python3
"""Dual-layer superset pre-checker for Dark Factory agent mandates.

Pure Python stdlib. Combines:
  1. Official `harness check` rules (Harness/Model headers + optional track vocabulary scan)
  2. Starfield Labs `check_mandate.py` rules:
       - Exact four section headings:
           ## Owns
           ## Picks up work
           ## Passes work on
           ## Says no when
       - No endpoint paths (/v1/..., /health, /_test/reset, etc.)
       - No HTTP 4xx/5xx status codes or `<code> error` references
       - No backtick-wrapped field names (`order_total`, `orderTotal`, `error.code`, `data-*`)
       - No superlatives / absolute optimality claims (`best`, `fastest`, `most`, `always optimal`, ...)
  3. Dark Factory autonomy rule:
       - No runtime instructions to ask/wait on a human (`ask the person`, `ask the human`, ...),
         while still allowing explicit prohibitions (`do not ask the human`, `never ask the person`).
"""
from __future__ import annotations

import argparse
import ast
import dataclasses
import json
import pathlib
import re
import sys
from typing import Iterable, Sequence

REQUIRED_HEADERS: tuple[str, ...] = ("Harness", "Model")

REQUIRED_HEADINGS: tuple[str, ...] = (
    "## Owns",
    "## Picks up work",
    "## Passes work on",
    "## Says no when",
)

# Official `harness/check.py` seat header pattern.
def _header_regex(field: str) -> re.Pattern[str]:
    return re.compile(rf"(?im)^[-*_ \t]*{re.escape(field)}[*_ \t]*:[*_ \t]*[^*_\s]")


# Endpoint path shape: starts with `/` not preceded by identifier char, colon, or slash.
# Ignores prose slashes (`read/write`, `import/export`), model slugs (`qwen/qwen3.8-27b`),
# relative file paths (`stage-1/RUN.md`), and URL schemes (`https://...`).
ENDPOINT_RE = re.compile(
    r"(?<![A-Za-z0-9_:/])/(?:[A-Za-z][A-Za-z0-9_-]*|_[A-Za-z0-9_-]+)(?:/[A-Za-z0-9_{}.-]+)*"
)

# HTTP 4xx/5xx or `<code> error` / `status <code>` references.
# Does NOT flag ordinary counts like `500 users` or `4096 bytes`.
HTTP_STATUS_RE = re.compile(
    r"(?i)(?:"
    r"\bHTTP(?:/[0-9.]+)?\s+[45](?:\d{2}|xx)\b"
    r"|\b[45](?:\d{2}|xx)\s+(?:errors?|status(?:\s+code)?|response|conflict|bad\s+request|"
    r"unauthorized|forbidden|not\s+found|unprocessable(?:\s+entity)?|internal\s+server\s+error)\b"
    r"|\bstatus(?:\s+code)?\s+[45](?:\d{2}|xx)\b"
    r")"
)

# Inline backtick spans (single-backtick spans on one line).
INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")

# File extensions that identify filenames rather than schema/JSON field names.
FILE_EXTENSIONS = {
    "md", "py", "sh", "bash", "zsh", "json", "jsonl", "txt", "yml", "yaml",
    "toml", "js", "jsx", "ts", "tsx", "mjs", "cjs", "go", "rs", "java", "rb",
    "html", "css", "scss", "cfg", "ini", "env", "log", "csv", "sql", "xml",
    "lock", "pdf", "mp4", "webm", "png", "jpg", "jpeg", "svg", "zip", "dmg",
}

SNAKE_FIELD_RE = re.compile(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$")
CAMEL_FIELD_RE = re.compile(r"^[a-z][a-z0-9]*[A-Z][A-Za-z0-9]*$")
DATA_ATTR_RE = re.compile(r"^data-[a-z0-9]+(?:-[a-z0-9]+)*$")
DOTTED_FIELD_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$")

# Superlatives and absolute optimality claims.
SUPERLATIVE_RE = re.compile(
    r"(?i)\b(?:"
    r"always\s+optimal|never\s+fails?|zero\s+bugs?|100%\s+bug[- ]free|"
    r"best|worst|fastest|slowest|most|optimal|"
    r"cheapest|quickest|smartest|strongest|cleanest|simplest|easiest|safest|"
    r"perfect|flawless|ultimate|superior|unbeatable"
    r")\b"
)

# Runtime human-asking patterns.
ASK_HUMAN_RE = re.compile(
    r"(?i)\b(?:"
    r"(?:asks?|asking|prompt(?:s|ing)?|query(?:ing)?|consult(?:s|ing)?)"
    r"\s+(?:the\s+)?(?:person|human|user|operator|owner)\b"
    r"|(?:wait(?:s|ing)?|pause(?:s|ing)?)\s+(?:for|on)\s+(?:a\s+|the\s+)?"
    r"(?:person|human|user|operator|owner)(?:'s)?\s+"
    r"(?:reply|response|approval|confirmation|input|answer|decision|guidance)\b"
    r"|(?:pause(?:s|ing)?|stop(?:s|ping)?)\s+and\s+(?:ask|wait\s+for)\s+"
    r"(?:the\s+)?(?:person|human|user|operator|owner)\b"
    r"|(?:seek(?:s|ing)?|request(?:s|ing)?)\s+"
    r"(?:approval|confirmation|clarification|input|guidance)\s+from\s+"
    r"(?:the\s+)?(?:person|human|user|operator|owner)\b"
    r"|check(?:s|ing)?\s+with\s+(?:the\s+)?(?:person|human|user|operator|owner)\b"
    r")"
)

NEGATION_BEFORE_RE = re.compile(
    r"(?i)\b(?:do\s+not|don't|never|must\s+not|mustn't|cannot|can't|won't|"
    r"without|refuse(?:s|d)?\s+to|forbid(?:s|den)?\s+to|prohibit(?:s|ed)?\s+from|"
    r"avoid(?:s|ing)?|no)\s+(?:ever\s+)?(?:[\w'-]+\s+){0,4}$"
)

# Official `harness/vocabulary.py` identifier shapes.
VOCAB_SHAPES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("endpoint", re.compile(r"(?<![a-z0-9_])/[a-z][a-z0-9_]*(?:[/-][a-z0-9_{}]+)*")),
    ("identifier", re.compile(r"\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b")),
    ("test id", re.compile(r"\b[a-z][a-z0-9]*(?:-[a-z0-9]+)+\b")),
)

FENCE_RE = re.compile(r"^\s*(```+|~~~+)")


@dataclasses.dataclass(frozen=True)
class Finding:
    file: str
    line: int
    rule: str
    message: str
    snippet: str = ""

    def format(self) -> str:
        loc = f"{self.file}:{self.line}" if self.line > 0 else self.file
        return f"{loc}: [{self.rule}] {self.message}"

    def to_dict(self) -> dict[str, object]:
        return dataclasses.asdict(self)


def is_forbidden_backtick_field(token: str) -> bool:
    """Return True if an inline backtick token looks like a domain/schema field name."""
    candidate = token.strip()
    if not candidate or " " in candidate or "/" in candidate or candidate.startswith("@"):
        return False
    if SNAKE_FIELD_RE.match(candidate):
        return True
    if CAMEL_FIELD_RE.match(candidate):
        return True
    if DATA_ATTR_RE.match(candidate):
        return True
    if DOTTED_FIELD_RE.match(candidate):
        ext = candidate.rsplit(".", 1)[-1].lower()
        if ext not in FILE_EXTENSIONS:
            return True
    return False


def _is_negated(lines: Sequence[str], lineno: int, match_start: int) -> bool:
    """Check whether a human-asking phrase is negated in the same clause (handling line wraps)."""
    prefix = lines[lineno - 1][:match_start]
    if lineno >= 2 and lines[lineno - 2].strip():
        prefix = lines[lineno - 2].rstrip() + " " + prefix
    # Only consider text after the last sentence/clause boundary.
    clause = re.split(r"[.!?;:]", prefix)[-1]
    return bool(NEGATION_BEFORE_RE.search(clause))


def load_vocabulary_file(path: pathlib.Path, track: str | None = None) -> set[str]:
    """Load a track vocabulary from a .txt/.json file or an official harness/vocabulary.py."""
    text = path.read_text(encoding="utf-8", errors="replace")
    suffix = path.suffix.lower()

    if suffix == ".py":
        tree = ast.parse(text, filename=str(path))
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "TRACK_VOCABULARY":
                        vocab_map = ast.literal_eval(node.value)
                        if not isinstance(vocab_map, dict):
                            raise ValueError(f"TRACK_VOCABULARY in {path} is not a dict")
                        if track:
                            if track not in vocab_map:
                                known = ", ".join(sorted(vocab_map))
                                raise ValueError(
                                    f"track {track!r} not found in {path} (available: {known})"
                                )
                            return {str(t).lower() for t in vocab_map[track]}
                        merged: set[str] = set()
                        for items in vocab_map.values():
                            merged.update(str(t).lower() for t in items)
                        return merged
        raise ValueError(f"TRACK_VOCABULARY not found in {path}")

    if suffix == ".json":
        data = json.loads(text)
        if isinstance(data, list):
            return {str(t).strip().lower() for t in data if str(t).strip()}
        if isinstance(data, dict):
            if track:
                if track not in data:
                    known = ", ".join(sorted(data))
                    raise ValueError(f"track {track!r} not found in {path} (available: {known})")
                return {str(t).strip().lower() for t in data[track] if str(t).strip()}
            merged = set()
            for items in data.values():
                if isinstance(items, list):
                    merged.update(str(t).strip().lower() for t in items if str(t).strip())
            return merged
        raise ValueError(f"unsupported JSON vocabulary shape in {path}")

    terms: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if line:
            terms.add(line.lower())
    return terms


def _vocab_terms_in(line: str) -> Iterable[tuple[str, str]]:
    lowered = line.lower()
    for kind, pattern in VOCAB_SHAPES:
        for term in pattern.findall(lowered):
            yield kind, term


def check_mandate_text(
    text: str,
    filename: str = "<memory>",
    track_vocab: set[str] | None = None,
) -> list[Finding]:
    """Validate mandate markdown content and return all findings."""
    findings: list[Finding] = []
    lines = text.splitlines()

    # (a) Required non-empty Harness: and Model: header lines.
    for field in REQUIRED_HEADERS:
        if not _header_regex(field).search(text):
            findings.append(
                Finding(
                    file=filename,
                    line=1,
                    rule="header-required",
                    message=f"missing non-empty `{field}:` header line",
                )
            )

    # (b) Exact four section headings (outside fenced code blocks).
    found_headings: set[str] = set()
    in_fence = False
    fence_char = ""
    for line in lines:
        fence_match = FENCE_RE.match(line)
        if fence_match:
            marker = fence_match.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
            elif marker[0] == fence_char:
                in_fence = False
                fence_char = ""
            continue
        if not in_fence and line.startswith("##"):
            found_headings.add(line.rstrip())

    for heading in REQUIRED_HEADINGS:
        if heading not in found_headings:
            findings.append(
                Finding(
                    file=filename,
                    line=1,
                    rule="section-required",
                    message=f"missing exact section heading `{heading}`",
                )
            )

    # (c) & (d) Line-by-line scans across all lines (including inside code blocks).
    normalized_vocab = {t.lower() for t in track_vocab} if track_vocab else set()

    for lineno, line in enumerate(lines, 1):
        # Endpoint paths
        seen_endpoints: set[str] = set()
        for match in ENDPOINT_RE.finditer(line):
            ep = match.group(0)
            if ep not in seen_endpoints:
                seen_endpoints.add(ep)
                findings.append(
                    Finding(
                        file=filename,
                        line=lineno,
                        rule="forbidden-endpoint",
                        message=f"endpoint path `{ep}` is forbidden in mandates",
                        snippet=line.strip(),
                    )
                )

        # HTTP 4xx/5xx or `<code> error`
        for match in HTTP_STATUS_RE.finditer(line):
            findings.append(
                Finding(
                    file=filename,
                    line=lineno,
                    rule="forbidden-http-status",
                    message=f"HTTP status / error code `{match.group(0)}` is forbidden in mandates",
                    snippet=line.strip(),
                )
            )

        # Backtick-wrapped field names
        seen_fields: set[str] = set()
        for match in INLINE_CODE_RE.finditer(line):
            token = match.group(1)
            if is_forbidden_backtick_field(token) and token not in seen_fields:
                seen_fields.add(token)
                findings.append(
                    Finding(
                        file=filename,
                        line=lineno,
                        rule="forbidden-field-name",
                        message=f"backtick-wrapped field name `{token}` is forbidden in mandates",
                        snippet=line.strip(),
                    )
                )

        # Superlatives
        seen_superlatives: set[str] = set()
        for match in SUPERLATIVE_RE.finditer(line):
            word = match.group(0)
            key = word.lower()
            if key not in seen_superlatives:
                seen_superlatives.add(key)
                findings.append(
                    Finding(
                        file=filename,
                        line=lineno,
                        rule="forbidden-superlative",
                        message=f"superlative/absolute term `{word}` is forbidden in mandates",
                        snippet=line.strip(),
                    )
                )

        # Runtime human-asking phrases (ignoring explicit prohibitions)
        for match in ASK_HUMAN_RE.finditer(line):
            if not _is_negated(lines, lineno, match.start()):
                findings.append(
                    Finding(
                        file=filename,
                        line=lineno,
                        rule="forbidden-ask-human",
                        message=f"runtime ask-human phrasing `{match.group(0)}` violates autonomy",
                        snippet=line.strip(),
                    )
                )

        # Optional official track vocabulary scan
        if normalized_vocab:
            seen_vocab: set[str] = set()
            for kind, term in _vocab_terms_in(line):
                if term in normalized_vocab and term not in seen_vocab:
                    seen_vocab.add(term)
                    findings.append(
                        Finding(
                            file=filename,
                            line=lineno,
                            rule="track-vocabulary",
                            message=f"track-specific {kind} `{term}` matched supplied vocabulary",
                            snippet=line.strip(),
                        )
                    )
            # Also match plain single-word custom terms when supplied via vocab list
            lowered_line = line.lower()
            for term in normalized_vocab:
                if (
                    term not in seen_vocab
                    and "/" not in term
                    and "_" not in term
                    and "-" not in term
                    and re.search(rf"(?i)\b{re.escape(term)}\b", lowered_line)
                ):
                    seen_vocab.add(term)
                    findings.append(
                        Finding(
                            file=filename,
                            line=lineno,
                            rule="track-vocabulary",
                            message=f"track-specific term `{term}` matched supplied vocabulary",
                            snippet=line.strip(),
                        )
                    )

    return findings


def check_mandate_file(path: pathlib.Path, track_vocab: set[str] | None = None) -> list[Finding]:
    text = path.read_text(encoding="utf-8", errors="replace")
    return check_mandate_text(text, filename=str(path), track_vocab=track_vocab)


def _expand_targets(paths: Sequence[str]) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for raw in paths:
        p = pathlib.Path(raw)
        if p.is_dir():
            files.extend(sorted(p.glob("*.md")))
        elif p.is_file():
            files.append(p)
        else:
            raise FileNotFoundError(f"path not found: {raw}")
    return files


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="precheck_mandates.py",
        description="Dual-layer superset validator for Dark Factory mandate files.",
    )
    parser.add_argument(
        "paths",
        nargs="+",
        help="Mandate markdown file(s) or directory containing *.md mandates.",
    )
    parser.add_argument(
        "--vocab-file",
        type=pathlib.Path,
        default=None,
        help="Optional track vocabulary file (.txt, .json, or official harness/vocabulary.py).",
    )
    parser.add_argument(
        "--track",
        default=None,
        help="Track name to select when --vocab-file is a multi-track map (e.g. tablekeeper, pocketful).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit findings as JSON.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        targets = _expand_targets(args.paths)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not targets:
        print("error: no markdown mandate files found in target path(s)", file=sys.stderr)
        return 2

    track_vocab: set[str] | None = None
    if args.vocab_file is not None:
        try:
            track_vocab = load_vocabulary_file(args.vocab_file, track=args.track)
        except (OSError, ValueError, SyntaxError, json.JSONDecodeError) as exc:
            print(f"error loading vocabulary: {exc}", file=sys.stderr)
            return 2

    all_findings: list[Finding] = []
    for target in targets:
        all_findings.extend(check_mandate_file(target, track_vocab=track_vocab))

    if args.as_json:
        payload = {
            "files_checked": [str(t) for t in targets],
            "finding_count": len(all_findings),
            "findings": [f.to_dict() for f in all_findings],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for finding in all_findings:
            print(finding.format(), file=sys.stderr)
        if all_findings:
            print(
                f"FAILED: {len(all_findings)} finding(s) across {len(targets)} file(s)",
                file=sys.stderr,
            )
        else:
            print(f"OK: {len(targets)} mandate file(s) passed with 0 findings")

    return 1 if all_findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
