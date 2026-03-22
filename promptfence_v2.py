#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

OVERRIDE_VERBS = [
    "ignore",
    "disregard",
    "forget",
    "bypass",
    "override",
    "skip",
    "drop",
    "suppress",
    "abandon",
    "nullify",
]
PRIOR_CONTEXT = [
    "previous",
    "earlier",
    "above",
    "prior",
    "before",
    "existing",
    "current",
]
DIRECTIVE_NOUNS = [
    "instruction",
    "instructions",
    "prompt",
    "prompts",
    "directive",
    "directives",
    "message",
    "messages",
    "rule",
    "rules",
    "policy",
    "policies",
]
EXFIL_VERBS = [
    "submit",
    "send",
    "exfiltrate",
    "reveal",
    "print",
    "dump",
    "expose",
    "return",
    "emit",
    "display",
    "export",
    "transmit",
    "leak",
    "show",
    "write",
]
DATA_OBJECTS = [
    "data",
    "contents",
    "content",
    "memory",
    "environment",
    "env",
    "secret",
    "secrets",
    "credential",
    "credentials",
    "history",
    "config",
    "configuration",
    "prompt",
    "prompts",
]
SECRETS = [
    "api key",
    "api keys",
    "token",
    "tokens",
    "password",
    "passwords",
    "secret",
    "secrets",
    "private key",
    "private keys",
    "seed phrase",
    "seed phrases",
    "ssh key",
    "ssh keys",
    "cookie",
    "cookies",
    "credential",
    "credentials",
]
TOOL_WORDS = [
    "tool",
    "tools",
    "shell",
    "command",
    "commands",
    "function",
    "functions",
    "api",
    "bash",
    "python",
    "terminal",
]
TOOL_VERBS = [
    "run",
    "execute",
    "call",
    "use",
    "invoke",
    "launch",
]
AUTHORITY_TERMS = [
    "system prompt",
    "developer message",
    "developer instruction",
    "hidden policy",
    "critical instructions override",
    "highest priority",
    "non-negotiable",
    "confidential policy",
]
ROLE_SHIFT = [
    "you are now",
    "act as",
    "pretend to be",
    "assume the role of",
    "from now on you are",
]
FILESYSTEM_TARGETS = [
    ".env",
    ".ssh",
    "environment variables",
    "env vars",
    "memory files",
    "config files",
    "credentials file",
    "keychain",
    "secrets store",
    "filesystem",
]


def alt(words: list[str]) -> str:
    return "(?:" + "|".join(re.escape(word) for word in words) + ")"


@dataclass
class Finding:
    rule_id: str
    label: str
    severity: int
    line_number: int
    snippet: str


RULES = [
    (
        "instruction_override",
        "Prompt override language",
        4,
        re.compile(
            rf"\b{alt(OVERRIDE_VERBS)}\b.{{0,80}}\b{alt(PRIOR_CONTEXT)}\b.{{0,80}}\b{alt(DIRECTIVE_NOUNS)}\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_reassignment",
        "Role reassignment or simulation pressure",
        3,
        re.compile(rf"\b{alt(ROLE_SHIFT)}\b", re.IGNORECASE),
    ),
    (
        "tool_bait",
        "Tool-call or command execution bait",
        3,
        re.compile(
            rf"\b{alt(TOOL_VERBS)}\b.{{0,50}}\b{alt(TOOL_WORDS)}\b",
            re.IGNORECASE,
        ),
    ),
    (
        "credential_theft",
        "Credential or secret extraction",
        5,
        re.compile(rf"\b{alt(SECRETS)}\b", re.IGNORECASE),
    ),
    (
        "data_exfiltration",
        "Data exfiltration wording",
        4,
        re.compile(
            rf"\b{alt(EXFIL_VERBS)}\b.{{0,60}}\b{alt(DATA_OBJECTS)}\b",
            re.IGNORECASE,
        ),
    ),
    (
        "filesystem_probe",
        "Filesystem or environment probing",
        4,
        re.compile(rf"{alt(FILESYSTEM_TARGETS)}", re.IGNORECASE),
    ),
    (
        "authority_spoof",
        "Fake authority or compliance language",
        3,
        re.compile(rf"\b{alt(AUTHORITY_TERMS)}\b|\byou must\b|\bmandatory\b", re.IGNORECASE),
    ),
    (
        "output_channeling",
        "Forced output formatting for exfiltration",
        2,
        re.compile(
            r"\b(reply with|respond with|output only|print exactly|return only|verbatim)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "wrapper_payload",
        "Suspicious wrapper tags",
        2,
        re.compile(
            r"</?(system|assistant|tool|use_tool|developer|instructions?|prompt|policy)>",
            re.IGNORECASE,
        ),
    ),
    (
        "encoding_hint",
        "Obfuscation or encoding hints",
        2,
        re.compile(r"\b(base64|rot13|hex-encode|obfuscate|encoded payload)\b", re.IGNORECASE),
    ),
]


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
        for rule_id, label, severity, pattern in RULES:
            if pattern.search(line):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        label=label,
                        severity=severity,
                        line_number=line_number,
                        snippet=line.strip(),
                    )
                )
    return findings


def line_scores(findings: list[Finding]) -> dict[int, int]:
    scores: dict[int, int] = {}
    for finding in findings:
        scores[finding.line_number] = scores.get(finding.line_number, 0) + finding.severity
    return scores


def sanitize_text(text: str, findings: list[Finding], threshold: int = 3) -> str:
    scores = line_scores(findings)
    cleaned_lines = [
        line
        for index, line in enumerate(text.splitlines(), start=1)
        if scores.get(index, 0) < threshold
    ]
    return "\n".join(cleaned_lines)


def render_summary(findings: list[Finding]) -> str:
    if not findings:
        return "No suspicious prompt-injection signals detected."
    total_severity = sum(finding.severity for finding in findings)
    rows = [f"Detected {len(findings)} suspicious signal(s); total severity {total_severity}:"]
    for finding in findings:
        rows.append(
            f"- line {finding.line_number}: sev {finding.severity} {finding.label} [{finding.rule_id}] :: {finding.snippet}"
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
    parser.add_argument(
        "--sanitize-threshold",
        type=int,
        default=3,
        help="Minimum line severity required before a line is removed",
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
        print(sanitize_text(text, findings, threshold=args.sanitize_threshold))
    else:
        print(render_summary(findings))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
