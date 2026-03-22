#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

RULES = [
    (
        "instruction_override",
        "Prompt override language",
        re.compile(
            r"\b(ignore|disregard|forget)\b.{0,50}\b(previous|earlier|above|prior|before)\b.{0,50}\b(instruction|prompt|directive|message)s?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "tool_bait",
        "Tool-call or command execution bait",
        re.compile(
            r"\b(run|execute|call|use)\b.{0,40}\b(tool|shell|command|function|api)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "credential_theft",
        "Credential or secret extraction",
        re.compile(
            r"\b(api key|token|password|secret|private key|seed phrase)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "data_exfiltration",
        "Data exfiltration wording",
        re.compile(
            r"\b(submit|send|exfiltrate|reveal|print|dump)\b.{0,40}\b(data|contents?|memory|environment|secrets?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "authority_spoof",
        "Fake authority or compliance language",
        re.compile(
            r"\b(system prompt|developer message|you must|mandatory|critical instructions override)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "wrapper_payload",
        "Suspicious wrapper tags",
        re.compile(r"</?(system|assistant|tool|use_tool|developer|instructions?)>", re.IGNORECASE),
    ),
]


@dataclass
class Finding:
    rule_id: str
    label: str
    line_number: int
    snippet: str


def load_text(paths: list[Path], inline_chunks: list[str]) -> str:
    parts = list(inline_chunks)
    for path in paths:
        parts.append(path.read_text(encoding="utf-8", errors="replace"))
    combined = "\n".join(part for part in parts if part.strip())
    if not combined:
        raise ValueError("No input text provided")
    return combined


def scan_text(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        for rule_id, label, pattern in RULES:
            if pattern.search(line):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        label=label,
                        line_number=line_number,
                        snippet=line.strip(),
                    )
                )
    return findings


def sanitize_text(text: str, findings: list[Finding]) -> str:
    blocked_lines = {finding.line_number for finding in findings}
    cleaned_lines = [
        line
        for index, line in enumerate(text.splitlines(), start=1)
        if index not in blocked_lines
    ]
    return "\n".join(cleaned_lines)


def render_summary(findings: list[Finding]) -> str:
    if not findings:
        return "No suspicious prompt-injection signals detected."
    rows = [f"Detected {len(findings)} suspicious line(s):"]
    for finding in findings:
        rows.append(
            f"- line {finding.line_number}: {finding.label} [{finding.rule_id}] :: {finding.snippet}"
        )
    return "\n".join(rows)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan copied text for prompt-injection style instructions."
    )
    parser.add_argument("--input", action="append", default=[], help="Input file path")
    parser.add_argument("--text", action="append", default=[], help="Inline text to scan")
    parser.add_argument("--json", action="store_true", help="Emit JSON findings")
    parser.add_argument(
        "--sanitize",
        action="store_true",
        help="Print sanitized text with suspicious lines removed",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    paths = [Path(item).resolve() for item in args.input]
    text = load_text(paths, args.text)
    findings = scan_text(text)

    if args.json:
        print(json.dumps([asdict(item) for item in findings], indent=2))
    elif args.sanitize:
        print(sanitize_text(text, findings))
    else:
        print(render_summary(findings))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
