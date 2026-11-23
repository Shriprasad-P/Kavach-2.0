"""Deterministic source-repair handlers.

Handlers never invent source locations or patch text. A caller must provide
scanner-confirmed evidence and an exact old/new source replacement. The
handler validates that the replacement is scoped to one supported file and
does not silently execute or modify a repository.
"""

from __future__ import annotations

import re
import hashlib
from dataclasses import dataclass
from typing import Any


SAFE_PATH = re.compile(r"^(?!/)(?!.*(?:^|/)(?:\.\.|\.env|secret|credential)(?:/|$))[A-Za-z0-9._/@+-]+$")
SUPPORTED_LANGUAGES = {"javascript", "typescript"}


@dataclass(frozen=True)
class HandlerResult:
    eligible: bool
    status: str
    handler: str | None
    risk_class: str
    reasons: list[str]
    proposal: dict[str, Any] | None


def _text(value: Any, limit: int = 4000) -> str:
    return str(value or "").strip()[:limit]


def _language(finding: dict[str, Any]) -> str:
    value = _text(finding.get("language") or finding.get("ecosystem"), 80).lower()
    return {"js": "javascript", "ts": "typescript", "node": "javascript"}.get(value, value)


def _source_file(source_files: list[dict[str, Any]] | None, path: str) -> dict[str, Any] | None:
    if not isinstance(source_files, list):
        return None
    return next((item for item in source_files if item.get("path") == path and isinstance(item.get("content"), str)), None)


def evaluate_source_finding(finding: dict[str, Any], source_files: list[dict[str, Any]] | None = None) -> HandlerResult:
    reasons: list[str] = []
    category = _text(finding.get("category") or finding.get("type"), 100).lower().replace("_", "-").replace(" ", "-")
    language = _language(finding)
    if finding.get("confirmed") is not True and _text(finding.get("verdict"), 80).lower() != "confirmed":
        reasons.append("The source finding is not confirmed by the Kavach verification workflow.")
    if category != "command-injection":
        reasons.append("The first source repair handler supports command injection only.")
    if language not in SUPPORTED_LANGUAGES:
        reasons.append("The first source repair handler supports JavaScript and TypeScript only.")
    path = _text(finding.get("path") or finding.get("file"), 1000)
    if not SAFE_PATH.fullmatch(path):
        reasons.append("The source path is missing or unsafe.")
    patch = finding.get("patch") if isinstance(finding.get("patch"), dict) else {}
    old_text = _text(patch.get("old_text"), 12000)
    new_text = _text(patch.get("new_text"), 12000)
    if not old_text or not new_text or old_text == new_text:
        reasons.append("A precise old/new source replacement is required; AI text alone is not executable patch evidence.")
    source = _source_file(source_files, path)
    if source is None:
        reasons.append("The affected source file was not supplied in the current source snapshot.")
    elif source["content"].count(old_text) != 1:
        reasons.append("The proposed old source text must match exactly once in the supplied file.")
    if "child_process" in old_text and re.search(r"\bexec\s*\(", new_text):
        reasons.append("The replacement still uses a shell-interpreting exec call.")
    risk = "BLOCKED" if reasons else "MEDIUM RISK"
    source_hash = hashlib.sha256(source["content"].encode("utf-8")).hexdigest() if source is not None else ""
    proposal = None if reasons else {
        "finding_id": _text(finding.get("id") or finding.get("fingerprint"), 240),
        "handler": "javascript-command-injection",
        "category": "command-injection",
        "language": language,
        "file": path,
        "target_file_paths": [path],
        "expected_original_hashes": {path: source_hash},
        "unified_diff": "",
        "proposed_tests": ["syntax or project tests", "security rescan"],
        "unresolved_assumptions": ["The isolated snapshot must match the recorded original file hash before applying the proposal."],
        "risk_class": risk,
        "old_text": old_text,
        "new_text": new_text,
        "required_checks": ["source-patch-structure", "syntax-or-tests", "security-rescan", "repository-integrity"],
        "approval_required": True,
    }
    return HandlerResult(not reasons, "PROPOSAL_READY" if proposal else "BLOCKED", "javascript-command-injection" if proposal else None, risk, reasons, proposal)


def source_repair_proposal(finding: dict[str, Any], source_files: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    result = evaluate_source_finding(finding, source_files)
    return {
        "eligible": result.eligible,
        "status": result.status,
        "handler": result.handler,
        "risk_class": result.risk_class,
        "reasons": result.reasons,
        "proposal": result.proposal,
    }


def evaluate_patch_quality(finding: dict[str, Any], proposal: dict[str, Any], source_files: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Evaluate source patch quality without executing project code."""
    checks: list[dict[str, Any]] = []
    source_result = evaluate_source_finding(finding, source_files)
    checks.append({"name": "security-verification", "status": "passed" if source_result.eligible else "failed", "actual_result": "confirmed scoped source finding" if source_result.eligible else "; ".join(source_result.reasons)})
    checks.append({"name": "patch-structure", "status": "passed" if source_result.eligible and proposal == source_result.proposal else "failed", "actual_result": "proposal matches deterministic handler output" if source_result.eligible and proposal == source_result.proposal else "proposal differs from validated handler output"})
    source = _source_file(source_files, proposal.get("file", "") if isinstance(proposal, dict) else "")
    old_text = proposal.get("old_text", "") if isinstance(proposal, dict) else ""
    new_text = proposal.get("new_text", "") if isinstance(proposal, dict) else ""
    updated = source["content"].replace(old_text, new_text, 1) if source and old_text and source["content"].count(old_text) == 1 else ""
    syntax_ok = bool(updated) and updated.count("{") == updated.count("}") and updated.count("(") == updated.count(")")
    checks.append({"name": "syntax-shape", "status": "passed" if syntax_ok else "failed", "actual_result": "balanced JavaScript delimiters after patch" if syntax_ok else "source replacement has an invalid basic delimiter shape"})
    security_ok = bool(updated) and not re.search(r"\b(?:eval|new\s+Function)\s*\(", updated) and not re.search(r"\bexec\s*\(", new_text)
    checks.append({"name": "security-regression", "status": "passed" if security_ok else "failed", "actual_result": "no blocked dynamic-evaluation or shell-exec pattern in replacement" if security_ok else "replacement retains a blocked dangerous pattern"})
    statuses = {item["status"] for item in checks}
    return {"status": "passed" if statuses == {"passed"} else "failed", "security": [checks[0], checks[3]], "functional": [checks[2]], "code_quality": [checks[1]], "checks": checks}
