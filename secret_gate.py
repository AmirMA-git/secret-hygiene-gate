#!/usr/bin/env python3
"""Defensive local repository & AI dataset secret-leak scanner with SARIF 2.1.0 output."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path
import re
import sys
from typing import Dict, List, Pattern, Tuple

SECRET_RULES: List[Tuple[str, str, Pattern[str]]] = [
    ("SEC-001", "AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("SEC-002", "GitHub Personal Access Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("SEC-003", "OpenAI / LLM API Key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("SEC-004", "Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("SEC-005", "Database URI with Credentials", re.compile(r"\b(?:postgres|mysql|mongodb|redis)://[^:\s]+:[^@\s]+@[^\s]+", re.I)),
]

ASSIGNMENT_RE = re.compile(r"""(?:api[_-]?key|secret|token|password)\s*[:=]\s*["']([A-Za-z0-9+/=_-]{20,})["']""", re.I)


@dataclass
class SecretFinding:
    rule_id: str
    title: str
    file: str
    line: int
    entropy: float
    redacted_preview: str


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return round(-sum((c / n) * math.log2(c / n) for c in freq.values()), 3)


def redact_match(raw: str) -> str:
    if len(raw) <= 8:
        return "****"
    return raw[:4] + "…" + raw[-4:]


def scan_text(rel_path: str, text: str, entropy_threshold: float = 4.2) -> List[SecretFinding]:
    findings: List[SecretFinding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        matched_rule = False
        for rid, title, pattern in SECRET_RULES:
            m = pattern.search(line)
            if m:
                findings.append(SecretFinding(
                    rule_id=rid,
                    title=title,
                    file=rel_path,
                    line=lineno,
                    entropy=shannon_entropy(m.group(0)),
                    redacted_preview=redact_match(m.group(0)),
                ))
                matched_rule = True
        if not matched_rule:
            m2 = ASSIGNMENT_RE.search(line)
            if m2:
                val = m2.group(1)
                ent = shannon_entropy(val)
                if ent >= entropy_threshold:
                    findings.append(SecretFinding(
                        rule_id="SEC-099",
                        title="High-Entropy Hardcoded Credential",
                        file=rel_path,
                        line=lineno,
                        entropy=ent,
                        redacted_preview=redact_match(val),
                    ))
    return findings


def scan_directory(root: Path) -> List[SecretFinding]:
    skip_dirs = {".git", "node_modules", "__pycache__", ".venv", "venv"}
    findings: List[SecretFinding] = []
    for p in sorted(root.rglob("*")):
        if any(part in skip_dirs for part in p.parts) or not p.is_file():
            continue
        if p.stat().st_size > 2_000_000:
            continue
        try:
            content = p.read_text(encoding="utf-8", errors="strict")
        except UnicodeDecodeError:
            continue
        findings.extend(scan_text(p.relative_to(root).as_posix(), content))
    return findings


def to_sarif(findings: List[SecretFinding]) -> Dict[str, object]:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "secret-hygiene-gate", "version": "1.0.0"}},
            "results": [
                {
                    "ruleId": f.rule_id,
                    "level": "error",
                    "message": {"text": f"{f.title} ({f.redacted_preview}, H={f.entropy})"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": f.line},
                        }
                    }],
                }
                for f in findings
            ],
        }],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Pre-commit & AI-corpus defensive secret-leak gate.")
    parser.add_argument("--path", required=True, type=Path, help="Local directory to scan")
    parser.add_argument("--sarif-out", type=Path, help="Optional SARIF 2.1.0 report path")
    parser.add_argument("--json-out", type=Path, help="Optional JSON findings path")
    args = parser.parse_args()

    findings = scan_directory(args.path)
    for f in findings:
        print(f"[BLOCK] {f.rule_id} | {f.file}:{f.line} | {f.title} ({f.redacted_preview})")
    print(f"Scanned {args.path}: {len(findings)} potential secret leak(s) detected.")

    if args.sarif_out:
        args.sarif_out.write_text(json.dumps(to_sarif(findings), indent=2), encoding="utf-8")
    if args.json_out:
        args.json_out.write_text(json.dumps([asdict(f) for f in findings], indent=2), encoding="utf-8")
    return 2 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
