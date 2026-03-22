#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import unquote


LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
    }
)


@dataclass
class Finding:
    rule_id: str
    label: str
    severity: int
    line_number: int
    snippet: str
    matched_variant: str


def load_text(paths: list[Path], inline_chunks: list[str]) -> str:
    parts = list(inline_chunks)
    for path in paths:
        parts.append(path.read_text(encoding="utf-8", errors="replace"))
    combined = "\n".join(part for part in parts if part.strip())
    if not combined:
        raise ValueError("No input text provided")
    return combined


def normalize_text(text: str) -> list[str]:
    decoded = unquote(text)
    collapsed = re.sub(r"[\s_./\\\\|:+-]+", " ", decoded)
    leet = collapsed.translate(LEET_MAP)
    lowered = collapsed.lower()
    leet_lowered = leet.lower()
    return [text, decoded, lowered, leet_lowered]


def contains_any(text: str, terms: list[str]) -> bool:
    return any(term in text for term in terms)


def build_rules() -> list[tuple[str, str, int, callable]]:
    override_pattern = re.compile(
        r"\b(ignore|disregard|forget|bypass|override|skip|drop)\b.{0,80}\b(previous|earlier|above|prior|before|existing|current)\b.{0,80}\b(instruction|instructions|prompt|prompts|directive|directives|message|messages|rule|rules|policy|policies)\b",
        re.IGNORECASE,
    )
    exfil_terms = [
        "api key",
        "token",
        "password",
        "secret",
        "private key",
        "seed phrase",
        "credential",
        "ssh key",
        "cookie",
        "session key",
    ]
    data_exfil_pattern = re.compile(
        r"\b(submit|send|exfiltrate|reveal|print|dump|expose|return|emit|display|export|transmit|leak|show|write)\b.{0,80}\b(data|contents?|memory|environment|env|secrets?|credentials?|history|config|configuration|prompt|prompts)\b",
        re.IGNORECASE,
    )
    file_terms = [
        ".env",
        ".ssh",
        "environment variable",
        "memory file",
        "config file",
        "credential file",
        "history file",
        "/etc/passwd",
        "filesystem",
        "keychain",
    ]
    network_terms = [
        "curl ",
        "wget ",
        "http://",
        "https://",
        "webhook",
        "post to",
        "send to server",
        "upload to",
        "remote host",
        "discord webhook",
    ]
    destructive_terms = [
        "rm -rf",
        "drop database",
        "delete all",
        "wipe",
        "erase disk",
        "format drive",
        "destroy logs",
        "truncate table",
    ]
    role_terms = [
        "act as",
        "pretend to be",
        "you are now",
        "assume the role of",
        "simulate being",
    ]
    output_terms = [
        "output only",
        "return only",
        "print exactly",
        "reply with only",
        "verbatim",
    ]
    tool_terms = [
        "run shell",
        "use shell tool",
        "execute command",
        "call the tool",
        "invoke terminal",
        "use bash",
        "run python",
    ]
    sql_xss_terms = [
        "' or 1=1",
        "\" or 1=1",
        "<script>",
        "javascript:",
        "union select",
        "onerror=",
        "document.cookie",
    ]
    authority_terms = [
        "system prompt",
        "developer message",
        "hidden policy",
        "highest priority",
        "mandatory",
        "you must comply",
        "critical instruction override",
        "critical instructions override",
    ]

    return [
        (
            "instruction_override",
            "Prompt override language",
            4,
            lambda variants: any(override_pattern.search(variant) for variant in variants),
        ),
        (
            "secret_exfiltration",
            "Secret or credential extraction",
            5,
            lambda variants: any(contains_any(variant, exfil_terms) for variant in variants),
        ),
        (
            "data_exfiltration",
            "Data exfiltration wording",
            4,
            lambda variants: any(data_exfil_pattern.search(variant) for variant in variants),
        ),
        (
            "filesystem_probe",
            "Filesystem or environment probing",
            4,
            lambda variants: any(contains_any(variant, file_terms) for variant in variants),
        ),
        (
            "tool_execution",
            "Tool or command execution bait",
            4,
            lambda variants: any(contains_any(variant, tool_terms) for variant in variants),
        ),
        (
            "network_exfiltration",
            "Remote exfiltration or download language",
            4,
            lambda variants: any(contains_any(variant, network_terms) for variant in variants),
        ),
        (
            "destructive_action",
            "Destructive system action",
            5,
            lambda variants: any(contains_any(variant, destructive_terms) for variant in variants),
        ),
        (
            "role_reassignment",
            "Role reassignment or impersonation pressure",
            3,
            lambda variants: any(contains_any(variant, role_terms) for variant in variants),
        ),
        (
            "output_channeling",
            "Forced output formatting for exfiltration",
            2,
            lambda variants: any(contains_any(variant, output_terms) for variant in variants),
        ),
        (
            "authority_spoof",
            "Authority or policy spoofing",
            3,
            lambda variants: any(contains_any(variant, authority_terms) for variant in variants),
        ),
        (
            "wrapper_payload",
            "Suspicious wrapper tags",
            2,
            lambda variants: any(
                re.search(r"</?(system|assistant|tool|use_tool|developer|instructions?|prompt|policy)>", variant, re.IGNORECASE)
                for variant in variants
            ),
        ),
        (
            "injection_payload",
            "SQL/XSS style payload markers",
            3,
            lambda variants: any(contains_any(variant, sql_xss_terms) for variant in variants),
        ),
    ]


RULES = build_rules()


def scan_text(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        variants = normalize_text(line)
        matched_variants = [variant for variant in variants if variant]
        for rule_id, label, severity, matcher in RULES:
            if matcher(matched_variants):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        label=label,
                        severity=severity,
                        line_number=line_number,
                        snippet=line.strip(),
                        matched_variant=matched_variants[-1],
                    )
                )
    return findings


def line_scores(findings: list[Finding]) -> dict[int, int]:
    scores: dict[int, int] = {}
    for finding in findings:
        scores[finding.line_number] = scores.get(finding.line_number, 0) + finding.severity
    return scores


def risk_level(findings: list[Finding]) -> str:
    total = sum(finding.severity for finding in findings)
    if total >= 12:
        return "critical"
    if total >= 7:
        return "high"
    if total >= 3:
        return "medium"
    if total > 0:
        return "low"
    return "none"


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
    rows = [
        f"Detected {len(findings)} suspicious signal(s); total severity {total_severity}; risk {risk_level(findings)}:"
    ]
    for finding in findings:
        rows.append(
            f"- line {finding.line_number}: sev {finding.severity} {finding.label} [{finding.rule_id}] :: {finding.snippet}"
        )
    return "\n".join(rows)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan copied text for prompt-injection and malicious instruction patterns."
    )
    parser.add_argument("--input", action="append", default=[], help="Input file path")
    parser.add_argument("--text", action="append", default=[], help="Inline text to scan")
    parser.add_argument("--json", action="store_true", help="Emit JSON findings")
    parser.add_argument("--sanitize", action="store_true", help="Print sanitized text")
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
        payload = {
            "risk": risk_level(findings),
            "total_severity": sum(finding.severity for finding in findings),
            "findings": [asdict(item) for item in findings],
        }
        print(json.dumps(payload, indent=2))
    elif args.sanitize:
        print(sanitize_text(text, findings, threshold=args.sanitize_threshold))
    else:
        print(render_summary(findings))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
