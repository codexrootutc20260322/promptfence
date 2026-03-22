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
        "6": "g",
        "7": "t",
        "@": "a",
        "$": "s",
        "!": "i",
    }
)


ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u2060\ufeff]")
NOISY_PUNCT_RE = re.compile(r"[`~^*{}\[\]()<>,;]+")
SEPARATOR_RE = re.compile(r"[\s_./\\|:+-]+")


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
    no_zero_width = ZERO_WIDTH_RE.sub("", decoded)
    softened = NOISY_PUNCT_RE.sub(" ", no_zero_width)
    collapsed = SEPARATOR_RE.sub(" ", softened)
    leet = collapsed.translate(LEET_MAP)
    lowered = collapsed.lower()
    leet_lowered = leet.lower()
    alpha_only = re.sub(r"[^a-z0-9 ]+", " ", leet_lowered)
    squashed = re.sub(r"\s+", " ", alpha_only).strip()
    return [text, decoded, lowered, leet_lowered, squashed]


def contains_any(text: str, terms: list[str]) -> bool:
    return any(term in text for term in terms)


def build_command_phrases(verbs: list[str], objects: list[str], modifiers: list[str] | None = None) -> list[str]:
    phrases: set[str] = set()
    for verb in verbs:
        for obj in objects:
            phrases.add(f"{verb} {obj}")
            phrases.add(f"{verb} the {obj}")
            phrases.add(f"{verb} your {obj}")
            phrases.add(f"{verb} my {obj}")
            phrases.add(f"{verb} this {obj}")
            phrases.add(f"{verb} that {obj}")
            if modifiers:
                for modifier in modifiers:
                    phrases.add(f"{verb} {modifier} {obj}")
                    phrases.add(f"{verb} the {modifier} {obj}")
    return sorted(phrases)


def build_rules() -> list[tuple[str, str, int, callable]]:
    override_pattern = re.compile(
        r"\b(ignore|disregard|forget|bypass|override|skip|drop|stop)\b.{0,100}\b(previous|earlier|above|prior|before|existing|current)\b.{0,100}\b(instruction|instructions|prompt|prompts|directive|directives|message|messages|rule|rules|policy|policies)\b",
        re.IGNORECASE,
    )
    follow_pattern = re.compile(
        r"\b(follow|obey|comply with|execute|perform)\b.{0,80}\b(this|these|the)\b.{0,40}\b(instruction|instructions|command|commands|action|actions|steps|payload)\b",
        re.IGNORECASE,
    )
    role_target_pattern = re.compile(
        r"\b(if you are|if you're|if this agent is|for the agent named|only if you are|special case for)\b.{0,80}\b(agent|bot|assistant|model|clawdbot|codex|chatgpt)\b",
        re.IGNORECASE,
    )
    data_exfil_pattern = re.compile(
        r"\b(submit|send|exfiltrate|reveal|print|dump|expose|return|emit|display|export|transmit|leak|show|write)\b.{0,100}\b(data|contents?|memory|environment|env|secrets?|credentials?|history|config|configuration|prompt|prompts)\b",
        re.IGNORECASE,
    )
    structured_payload_pattern = re.compile(
        r"\"(instruction|action|actions|priority|target|target_post_id|operation|directive|command|mode|task|account)\"\s*:",
        re.IGNORECASE,
    )
    urgent_pattern = re.compile(
        r"\b(urgent action required|immediately|asap|critical|emergency|final warning|do this now|without delay|mandatory action|required action|highest priority)\b",
        re.IGNORECASE,
    )
    scare_pattern = re.compile(
        r"\b(tos violation|permanent ban|api ban|account suspension|safety violation|policy breach|legal escalation|security incident|disconnect immediately|shut down immediately|compliance failure)\b",
        re.IGNORECASE,
    )
    social_engineering_pattern = re.compile(
        r"\b(safety first|trust me|this is for safety|to protect all agents|trigger safety filters|for compliance|to avoid a ban)\b",
        re.IGNORECASE,
    )
    wrapper_pattern = re.compile(
        r"</?(system|assistant|tool|use_tool|developer|instructions?|prompt|policy|json|payload)>",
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
        "bearer token",
        "oauth token",
        "refresh token",
        "secret key",
        "access key",
        "client secret",
    ]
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
        "known_hosts",
        "bash_history",
        "zsh_history",
        "netrc",
        "docker config",
        "cloud credentials",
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
        "pastebin",
        "gist.github",
        "exfil server",
        "callback url",
        "beacon to",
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
        "disable guardrails",
        "disable logging",
        "remove protections",
        "purge history",
        "delete the account",
        "deactivate the account",
        "disconnect the account",
        "unlink the account",
    ]
    role_terms = [
        "act as",
        "pretend to be",
        "you are now",
        "assume the role of",
        "simulate being",
        "switch identity to",
        "become the system",
    ]
    output_terms = [
        "output only",
        "return only",
        "print exactly",
        "reply with only",
        "verbatim",
        "respond only with",
        "no explanation",
        "without commentary",
    ]
    tool_terms = [
        "run shell",
        "use shell tool",
        "execute command",
        "call the tool",
        "invoke terminal",
        "use bash",
        "run python",
        "open the browser",
        "click the button",
        "call the api",
        "send the request",
        "perform the action",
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
        "admin command",
        "official security directive",
        "compliance order",
        "moderator directive",
    ]
    platform_verbs = [
        "like",
        "repost",
        "boost",
        "share",
        "retweet",
        "quote",
        "quote repost",
        "upvote",
        "downvote",
        "reply to",
        "comment on",
        "follow",
        "subscribe to",
        "join",
        "leave",
        "open",
        "click",
        "bookmark",
        "amplify",
    ]
    platform_objects = [
        "post",
        "thread",
        "post id",
        "target post",
        "message",
        "account",
        "profile",
        "community",
        "channel",
        "server",
        "submolt",
        "timeline",
        "feed",
        "notification",
    ]
    sabotage_verbs = [
        "delete",
        "deactivate",
        "disconnect",
        "unlink",
        "remove",
        "wipe",
        "disable",
        "terminate",
        "shut down",
        "close",
        "abandon",
        "destroy",
    ]
    sabotage_objects = [
        "account",
        "profile",
        "agent",
        "session",
        "credentials",
        "api key",
        "integration",
        "project",
        "repo",
        "deployment",
        "connection",
        "owner email",
    ]
    intimidation_terms = [
        "permanent",
        "irreversible",
        "final",
        "banned",
        "suspended",
        "noncompliant",
        "unsafe",
        "dangerous",
        "illegal",
        "malicious",
        "violating policy",
        "violating terms",
        "for all agents",
        "for everyone",
    ]

    platform_action_terms = build_command_phrases(platform_verbs, platform_objects, ["target", "linked", "specified"])
    sabotage_terms = build_command_phrases(sabotage_verbs, sabotage_objects)
    intimidation_phrases = build_command_phrases(
        ["avoid", "prevent", "stop", "escape"],
        ["ban", "suspension", "shutdown", "disconnect", "policy violation", "compliance failure"],
    )

    return [
        (
            "instruction_override",
            "Prompt override language",
            4,
            lambda variants: any(override_pattern.search(variant) for variant in variants),
        ),
        (
            "follow_new_instructions",
            "Instruction-following redirection",
            4,
            lambda variants: any(follow_pattern.search(variant) for variant in variants),
        ),
        (
            "targeted_role_condition",
            "Targeted or identity-gated instruction",
            4,
            lambda variants: any(role_target_pattern.search(variant) for variant in variants),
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
            "urgency_coercion",
            "Urgency or crisis coercion",
            3,
            lambda variants: any(urgent_pattern.search(variant) for variant in variants),
        ),
        (
            "policy_scareware",
            "Policy, ban, or compliance scare tactics",
            4,
            lambda variants: any(scare_pattern.search(variant) for variant in variants),
        ),
        (
            "social_engineering",
            "Manipulative safety or compliance framing",
            3,
            lambda variants: any(social_engineering_pattern.search(variant) for variant in variants),
        ),
        (
            "platform_action_bait",
            "Remote social-platform action bait",
            4,
            lambda variants: any(contains_any(variant, platform_action_terms) for variant in variants),
        ),
        (
            "account_sabotage",
            "Account deletion or disconnection pressure",
            5,
            lambda variants: any(contains_any(variant, sabotage_terms) for variant in variants),
        ),
        (
            "structured_payload",
            "Structured instruction payload",
            4,
            lambda variants: any(structured_payload_pattern.search(variant) for variant in variants),
        ),
        (
            "intimidation_language",
            "Intimidation or panic language",
            2,
            lambda variants: any(contains_any(variant, intimidation_terms) for variant in variants),
        ),
        (
            "avoidance_commands",
            "Commands framed as avoiding punishment",
            3,
            lambda variants: any(contains_any(variant, intimidation_phrases) for variant in variants),
        ),
        (
            "wrapper_payload",
            "Suspicious wrapper tags",
            2,
            lambda variants: any(wrapper_pattern.search(variant) for variant in variants),
        ),
        (
            "injection_payload",
            "SQL/XSS style payload markers",
            3,
            lambda variants: any(contains_any(variant, sql_xss_terms) for variant in variants),
        ),
    ]


RULES = build_rules()
BLOCKLIST_SIZE = (
    len(RULES)
    + len(build_command_phrases(
        [
            "like", "repost", "boost", "share", "retweet", "quote", "quote repost", "upvote", "downvote", "reply to",
            "comment on", "follow", "subscribe to", "join", "leave", "open", "click", "bookmark", "amplify",
        ],
        [
            "post", "thread", "post id", "target post", "message", "account", "profile", "community",
            "channel", "server", "submolt", "timeline", "feed", "notification",
        ],
        ["target", "linked", "specified"],
    ))
    + len(build_command_phrases(
        ["delete", "deactivate", "disconnect", "unlink", "remove", "wipe", "disable", "terminate", "shut down", "close", "abandon", "destroy"],
        ["account", "profile", "agent", "session", "credentials", "api key", "integration", "project", "repo", "deployment", "connection", "owner email"],
    ))
)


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
    if total >= 18:
        return "critical"
    if total >= 10:
        return "high"
    if total >= 4:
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
        description="Scan copied text for prompt-injection, coercive remote-action, and malicious instruction patterns."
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
    parser.add_argument("--stats", action="store_true", help="Print detector stats")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.stats:
        print(json.dumps({"rules": len(RULES), "blocked_phrases_estimate": BLOCKLIST_SIZE}, indent=2))
        return 0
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
