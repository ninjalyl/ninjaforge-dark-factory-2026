#!/usr/bin/env python3
"""Split long specs/handoffs into BAND-safe numbered message parts (<= 4200 chars).

Pure Python stdlib. Each emitted part is wrapped as:

    [PART i/N]
    <optional prefix>
    <optional mention-on-last (only on PART N/N)>
    <payload>
    <optional final-suffix (only on PART N/N)>
    [END PART i/N]

and is guaranteed not to exceed `--max-chars` (default: 4200, safely below BAND's
~4800-5000 character single-message ceiling).
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Sequence

DEFAULT_MAX_CHARS = 4200


def _wrapper_overhead(
    total_parts: int,
    prefix: str = "",
    *,
    mention_on_last: str = "",
    final_suffix: str = "",
    is_last: bool = False,
) -> tuple[str, str]:
    """Return worst-case header/footer templates for `total_parts`."""
    digits = len(str(max(total_parts, 1)))
    sample_idx = "9" * digits
    sample_total = str(max(total_parts, 1))
    header = f"[PART {sample_idx}/{sample_total}]\n"
    if prefix:
        header += f"{prefix}\n"
    if is_last and mention_on_last:
        header += f"{mention_on_last}\n"
    footer = ""
    if is_last and final_suffix:
        footer += f"\n{final_suffix}"
    footer += f"\n[END PART {sample_idx}/{sample_total}]"
    return header, footer


def _split_payload(text: str, budget: int) -> list[str]:
    """Split `text` into chunks each <= `budget` chars, preferring paragraph/line breaks."""
    if budget <= 0:
        raise ValueError(f"payload budget must be positive, got {budget}")
    if not text:
        return [""]

    chunks: list[str] = []
    remaining = text
    while remaining:
        if len(remaining) <= budget:
            chunks.append(remaining)
            break

        window = remaining[:budget]
        # Prefer paragraph break (\n\n), then line break (\n), then space, else hard cut.
        cut = window.rfind("\n\n")
        if cut >= budget // 3:
            split_at = cut + 2  # keep paragraph separator on current chunk for lossless join
        else:
            cut = window.rfind("\n")
            if cut >= budget // 3:
                split_at = cut + 1
            else:
                cut = window.rfind(" ")
                if cut >= budget // 2:
                    split_at = cut + 1
                else:
                    split_at = budget

        chunks.append(remaining[:split_at])
        remaining = remaining[split_at:]

    return chunks


def render_parts(
    text: str,
    *,
    max_chars: int = DEFAULT_MAX_CHARS,
    prefix: str = "",
    mention_on_last: str = "",
    final_suffix: str = "",
) -> list[str]:
    """Split `text` and wrap into `[PART i/N] ... [END PART i/N]` chunks <= `max_chars`.

    When `mention_on_last` and/or `final_suffix` are supplied, they are inserted ONLY
    on the final part (`PART N/N`) so earlier parts deliver full specification text
    without waking target seats prematurely.
    """
    if max_chars < 64:
        raise ValueError("max_chars must be at least 64")

    clean_prefix = prefix.strip("\n")
    clean_mention_on_last = mention_on_last.strip("\n")
    clean_final_suffix = final_suffix.strip("\n")
    est_total = 1
    payloads: list[str] = []

    # Converge total part count so digit width in [PART i/N] is accounted for exactly.
    for _ in range(10):
        header, footer = _wrapper_overhead(est_total, clean_prefix)
        non_last_budget = max_chars - len(header) - len(footer)
        if non_last_budget <= 0:
            raise ValueError(
                f"max_chars={max_chars} is too small for wrapper + prefix ({len(header) + len(footer)} chars)"
            )
        last_header, last_footer = _wrapper_overhead(
            est_total,
            clean_prefix,
            mention_on_last=clean_mention_on_last,
            final_suffix=clean_final_suffix,
            is_last=True,
        )
        last_budget = max_chars - len(last_header) - len(last_footer)
        if last_budget < 0:
            raise ValueError(
                f"max_chars={max_chars} is too small for final-part wrapper + mention/suffix "
                f"({len(last_header) + len(last_footer)} chars)"
            )

        payloads = _split_payload(text, non_last_budget)
        if len(payloads[-1]) > last_budget:
            if last_budget == 0:
                payloads.append("")
            else:
                tail = payloads.pop()
                payloads.extend(_split_payload(tail, last_budget))

        actual_total = len(payloads)
        if len(str(actual_total)) <= len(str(est_total)):
            est_total = actual_total
            break
        est_total = actual_total

    total = len(payloads)
    rendered: list[str] = []
    for idx, body in enumerate(payloads, 1):
        is_last = idx == total
        head = f"[PART {idx}/{total}]\n"
        if clean_prefix:
            head += f"{clean_prefix}\n"
        if is_last and clean_mention_on_last:
            head += f"{clean_mention_on_last}\n"
        foot = ""
        if is_last and clean_final_suffix:
            foot += f"\n{clean_final_suffix}"
        foot += f"\n[END PART {idx}/{total}]"
        part = f"{head}{body}{foot}"
        if len(part) > max_chars:
            raise AssertionError(
                f"internal error: part {idx}/{total} length {len(part)} exceeded {max_chars}"
            )
        rendered.append(part)
    return rendered


def strip_part_wrappers(
    parts: Sequence[str],
    *,
    prefix: str = "",
    mention_on_last: str = "",
    final_suffix: str = "",
) -> str:
    """Reassemble original text from rendered parts (useful for integrity verification)."""
    clean_prefix = prefix.strip("\n")
    clean_mention_on_last = mention_on_last.strip("\n")
    clean_final_suffix = final_suffix.strip("\n")
    total = len(parts)
    bodies: list[str] = []
    for idx, part in enumerate(parts, 1):
        is_last = idx == total
        expected_head = f"[PART {idx}/{total}]\n"
        if clean_prefix:
            expected_head += f"{clean_prefix}\n"
        if is_last and clean_mention_on_last:
            expected_head += f"{clean_mention_on_last}\n"
        expected_foot = ""
        if is_last and clean_final_suffix:
            expected_foot += f"\n{clean_final_suffix}"
        expected_foot += f"\n[END PART {idx}/{total}]"
        if (
            len(part) < len(expected_head) + len(expected_foot)
            or not part.startswith(expected_head)
            or not part.endswith(expected_foot)
        ):
            raise ValueError(f"part {idx}/{total} does not match expected wrapper format")
        bodies.append(part[len(expected_head) : len(part) - len(expected_foot)])
    return "".join(bodies)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="send_parts.py",
        description="Split a long Spec or handoff text into <=4200-char BAND message parts.",
    )
    parser.add_argument(
        "input",
        help="Input file path, or '-' to read from stdin.",
    )
    parser.add_argument(
        "--max-chars",
        type=int,
        default=DEFAULT_MAX_CHARS,
        help=f"Maximum characters per rendered part (default: {DEFAULT_MAX_CHARS}).",
    )
    parser.add_argument(
        "--prefix",
        default="",
        help="Optional line prepended inside every part (e.g. '@implementer').",
    )
    parser.add_argument(
        "--mention-on-last",
        "--last-prefix",
        dest="mention_on_last",
        default="",
        help=(
            "Optional line(s) prepended ONLY inside the final part [PART N/N] "
            "(e.g. '@backend @module' so earlier parts do not wake seats prematurely)."
        ),
    )
    parser.add_argument(
        "--final-suffix",
        default="",
        help="Optional closing line(s) appended ONLY inside the final part [PART N/N] before [END PART N/N].",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview parts without sending (always safe; writes to stdout or --out-dir).",
    )
    parser.add_argument(
        "--out-dir",
        type=pathlib.Path,
        default=None,
        help="Optional directory to write numbered files part-01.txt .. part-NN.txt.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit parts metadata and payloads as JSON to stdout.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.input == "-":
        text = sys.stdin.read()
    else:
        src = pathlib.Path(args.input)
        if not src.is_file():
            print(f"error: input file not found: {src}", file=sys.stderr)
            return 2
        text = src.read_text(encoding="utf-8")

    try:
        parts = render_parts(
            text,
            max_chars=args.max_chars,
            prefix=args.prefix,
            mention_on_last=args.mention_on_last,
            final_suffix=args.final_suffix,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.out_dir is not None:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        width = max(2, len(str(len(parts))))
        written: list[str] = []
        for idx, part in enumerate(parts, 1):
            out_file = args.out_dir / f"part-{idx:0{width}d}.txt"
            out_file.write_text(part, encoding="utf-8")
            written.append(str(out_file))
        if args.as_json:
            print(
                json.dumps(
                    {
                        "total_parts": len(parts),
                        "max_chars": args.max_chars,
                        "lengths": [len(p) for p in parts],
                        "files": written,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            print(
                f"Wrote {len(parts)} part(s) (max {max(len(p) for p in parts)} chars) to {args.out_dir}"
            )
        return 0

    if args.as_json:
        print(
            json.dumps(
                {
                    "total_parts": len(parts),
                    "max_chars": args.max_chars,
                    "lengths": [len(p) for p in parts],
                    "parts": parts,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    sep = "\n" + ("=" * 60) + "\n"
    sys.stdout.write(sep.join(parts) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
