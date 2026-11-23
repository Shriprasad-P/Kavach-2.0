#!/usr/bin/env python3
"""Small, dependency-free repair decision engine used by the Kavach backend.

The engine intentionally does not edit repositories or execute commands.  It
validates confirmed OSV-backed npm dependency findings and returns a bounded,
structured proposal for the Node repair sandbox to apply after approval.
"""

from __future__ import annotations

import json
import hashlib
import difflib
import re
import sys
from dataclasses import dataclass
from typing import Any


SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
PACKAGE_MANIFESTS = {"package.json", "package-lock.json", "npm-shrinkwrap.json"}
MAX_REASON_LENGTH = 320
REPAIR_RISK_CLASSES = {"LOW RISK", "MEDIUM RISK", "HIGH RISK", "BLOCKED"}


@dataclass(frozen=True, order=True)
class Version:
    major: int
    minor: int
    patch: int


def _text(value: Any, limit: int = MAX_REASON_LENGTH) -> str:
    return str(value or "").strip()[:limit]


def parse_version(value: Any) -> Version | None:
    raw = _text(value, 120)
    match = SEMVER.fullmatch(raw)
    if not match:
        return None
    return Version(int(match.group(1)), int(match.group(2)), int(match.group(3)))


def fixed_versions(finding: dict[str, Any]) -> list[str]:
    values = finding.get("fixedVersions")
    if not isinstance(values, list):
        values = finding.get("fixed_versions")
    if not isinstance(values, list):
        return []
    valid = {str(value).strip() for value in values if parse_version(value)}
    return sorted(valid, key=lambda item: parse_version(item))


def _manifest_names(finding: dict[str, Any]) -> list[str]:
    raw = finding.get("manifests")
    if not isinstance(raw, list):
        raw = [finding.get("manifest")]
    return sorted({
        _text(value, 240).replace("\\", "/").split("/")[-1]
        for value in raw
        if _text(value, 240)
    })


def _declared_spec(finding: dict[str, Any], source_files: list[dict[str, Any]] | None) -> str:
    if not isinstance(source_files, list):
        return ""
    package = _text(finding.get("package"), 240)
    package_file = next((item for item in source_files if item.get("path") == "package.json" and isinstance(item.get("content"), str)), None)
    if not package_file:
        return ""
    try:
        document = json.loads(package_file["content"])
    except (TypeError, json.JSONDecodeError):
        return ""
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        value = document.get(section, {})
        if isinstance(value, dict) and package in value:
            return _text(value[package], 120)
    return ""


def _source_hashes(source_files: list[dict[str, Any]] | None, paths: list[str]) -> dict[str, str]:
    if not isinstance(source_files, list):
        return {}
    wanted = set(paths)
    return {
        str(item.get("path")): hashlib.sha256(str(item.get("content")).encode("utf-8")).hexdigest()
        for item in source_files
        if item.get("path") in wanted and isinstance(item.get("content"), str)
    }


def _dependency_diff(source_files: list[dict[str, Any]] | None, package: str, current: str, fixed: str) -> str:
    if not isinstance(source_files, list):
        return ""
    package_file = next((item for item in source_files if item.get("path") == "package.json" and isinstance(item.get("content"), str)), None)
    if not package_file:
        return ""
    try:
        document = json.loads(package_file["content"])
    except (TypeError, json.JSONDecodeError):
        return ""
    changed = False
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        values = document.get(section)
        if isinstance(values, dict) and package in values and str(values[package]) == current:
            values[package] = fixed
            changed = True
    if not changed:
        return ""
    before = package_file["content"].splitlines(keepends=True)
    after = (json.dumps(document, indent=2, ensure_ascii=False) + "\n").splitlines(keepends=True)
    return "".join(difflib.unified_diff(before, after, fromfile="a/package.json", tofile="b/package.json"))[:12000]


def _risk_class(current: Version | None, fixed: Version | None, reasons: list[str]) -> str:
    if reasons or current is None or fixed is None:
        return "BLOCKED"
    if fixed.major != current.major:
        return "HIGH RISK"
    if fixed.minor != current.minor:
        return "MEDIUM RISK"
    return "LOW RISK"


def evaluate_finding(finding: dict[str, Any], source_files: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Return an evidence-based eligibility decision without side effects."""

    reasons: list[str] = []
    verdict = _text(finding.get("verdict"), 80).lower()
    if verdict != "confirmed" and finding.get("confirmed") is not True:
        reasons.append("The finding is not confirmed by the Kavach verification workflow.")

    ecosystem = _text(finding.get("ecosystem"), 80)
    if ecosystem.lower() != "npm":
        reasons.append("Only npm dependency findings are supported by the first repair handler.")

    package = _text(finding.get("package"), 240)
    if not package or not re.fullmatch(r"(?:@[^/\s]+/)?[^/\s]+", package):
        reasons.append("The affected npm package name is missing or malformed.")

    current = _text(finding.get("version"), 120)
    current_version = parse_version(current)
    if current_version is None:
        reasons.append("The installed dependency version is not an exact semantic version.")

    manifests = _manifest_names(finding)
    if not set(manifests).intersection(PACKAGE_MANIFESTS):
        reasons.append("A supported npm manifest or lockfile was not identified.")

    candidates = fixed_versions(finding)
    if not candidates:
        reasons.append("OSV did not provide a verified fixed version for this finding.")
    fixed = next((value for value in candidates if current_version and parse_version(value) > current_version), None)
    if candidates and current_version and fixed is None:
        reasons.append("The available OSV fixed versions do not upgrade the installed version.")

    declared_spec = _declared_spec(finding, source_files)
    transitive = finding.get("transitive") is True or finding.get("direct") is False
    if transitive:
        if not _text(finding.get("lockfilePath") or finding.get("lockfile_path"), 500):
            reasons.append("The transitive dependency was identified, but its exact lockfile location was not recorded.")
        if not _text(finding.get("parentPackage") or finding.get("parent_package"), 240):
            reasons.append("The transitive dependency was identified, but its introducing parent package was not recorded.")
        reasons.append("The transitive dependency cannot safely be updated by the current repair handler without a verified parent-package update path.")
    elif source_files is not None and not declared_spec:
        reasons.append("package.json does not declare the direct dependency in a supported dependency section.")
    elif declared_spec and declared_spec != current:
        reasons.append("The first repair handler only accepts an exact package.json version so the dependency constraint can be proven.")

    fixed_version = parse_version(fixed) if fixed else None
    eligible = not reasons
    risk_class = _risk_class(current_version, fixed_version, reasons)
    return {
        "eligible": eligible,
        "status": "ELIGIBLE" if eligible else "NOT_ELIGIBLE",
        "reasons": reasons,
        "handler": "npm-dependency-upgrade" if eligible else None,
        "package": package or None,
        "current_version": current or None,
        "fixed_version": fixed,
        "risk_class": risk_class,
        "declared_spec": declared_spec or None,
        "direct": not transitive,
        "transitive": transitive,
        "parent_package": _text(finding.get("parentPackage") or finding.get("parent_package"), 240) or None,
        "lockfile_path": _text(finding.get("lockfilePath") or finding.get("lockfile_path"), 500) or None,
        "dependency_chains": finding.get("dependencyChains") if isinstance(finding.get("dependencyChains"), list) else [],
        "manifests": manifests,
        "evidence": {
            "finding_id": _text(finding.get("id") or finding.get("fingerprint"), 240),
            "advisory_id": _text(finding.get("advisoryId") or finding.get("advisory_id"), 240),
            "reference": _text(finding.get("reference"), 1000),
        },
    }


def create_proposal(finding: dict[str, Any], ai: dict[str, Any] | None = None, source_files: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    decision = evaluate_finding(finding, source_files)
    if not decision["eligible"]:
        return {
            "status": "NOT_ELIGIBLE",
            "decision": decision,
            "proposal": None,
        }

    package = decision["package"]
    current = decision["current_version"]
    fixed = decision["fixed_version"]
    manifests = decision["manifests"]
    proposal = {
        "finding_id": _text(finding.get("id") or finding.get("fingerprint"), 240),
        "handler": decision["handler"],
        "package": package,
        "from_version": current,
        "to_version": fixed,
        "risk_class": decision["risk_class"],
        "max_attempts": 3,
        "timeout_seconds": 120,
        "affected_files": manifests,
        "target_file_paths": manifests,
        "expected_original_hashes": _source_hashes(source_files, manifests),
        "unified_diff": _dependency_diff(source_files, package, current, fixed),
        "proposed_tests": ["npm install --package-lock-only --ignore-scripts", "npm ci --ignore-scripts", "npm test", "OSV vulnerability rescan"],
        "unresolved_assumptions": ["The isolated snapshot must match the recorded original file hashes before applying the proposal."],
        "changes": [{
            "operation": "upgrade_dependency",
            "package": package,
            "from_version": current,
            "to_version": fixed,
            "files": manifests,
        }],
        "required_checks": [
            "package-manager-and-lockfile-consistency",
            "dependency-installation",
            "existing-project-tests",
            "osv-rescan",
            "original-finding-resolved",
        ],
        "compatibility_risks": [
            "The fixed version may change package behavior or transitive dependency resolution.",
            "The lockfile must be regenerated and checked against the declared dependency constraint.",
        ],
        "explanation": (
            f"Kavach found {package} at version {current}, and the verified advisory evidence "
            f"identifies {fixed} as the first supported fixed version above the installed version."
        ),
        "approval_required": True,
    }
    if isinstance(ai, dict):
        proposal["ai_explanation"] = _text(ai.get("explanation"), 1200)
        proposal["ai_risks"] = [
            _text(item, 320) for item in ai.get("compatibility_risks", [])
            if _text(item, 320)
        ][:8] if isinstance(ai.get("compatibility_risks"), list) else []
    return {"status": "PROPOSAL_READY", "decision": decision, "proposal": proposal}


def validate_proposal(finding: dict[str, Any], proposal: dict[str, Any], source_files: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    decision = evaluate_finding(finding, source_files)
    errors: list[str] = []
    if not decision["eligible"]:
        errors.extend(decision["reasons"])
    if not isinstance(proposal, dict):
        errors.append("The repair proposal must be an object.")
    else:
        if proposal.get("risk_class") != decision["risk_class"]:
            errors.append("The proposal risk classification does not match the current eligibility evidence.")
        if decision["risk_class"] == "BLOCKED":
            errors.append("Blocked repairs cannot be executed.")
        if proposal.get("handler") != "npm-dependency-upgrade":
            errors.append("The repair handler is not supported.")
        if proposal.get("package") != decision["package"]:
            errors.append("The proposal package does not match the finding.")
        if proposal.get("from_version") != decision["current_version"]:
            errors.append("The proposal source version does not match the finding.")
        if proposal.get("to_version") != decision["fixed_version"]:
            errors.append("The proposal target version does not match verified OSV evidence.")
        if proposal.get("finding_id") != decision["evidence"]["finding_id"]:
            errors.append("The proposal finding ID does not match the validated finding.")
        if proposal.get("target_file_paths") != decision["manifests"]:
            errors.append("The proposal target files do not match the validated manifests.")
        if not isinstance(proposal.get("expected_original_hashes"), dict):
            errors.append("The proposal must include expected original file hashes.")
        if not isinstance(proposal.get("unified_diff"), str):
            errors.append("The proposal must include a unified diff string.")
        if not isinstance(proposal.get("proposed_tests"), list) or not proposal.get("proposed_tests"):
            errors.append("The proposal must include proposed verification tests.")
        changes = proposal.get("changes")
        if not isinstance(changes, list) or len(changes) != 1:
            errors.append("The proposal must contain exactly one dependency change.")
        else:
            change = changes[0]
            if not isinstance(change, dict) or change.get("operation") != "upgrade_dependency":
                errors.append("The proposal contains an unsupported change operation.")
    return {"valid": not errors, "errors": errors, "decision": decision}


def generate_report(job: dict[str, Any], status: str, checks: list[dict[str, Any]] | None = None, next_step: str = "") -> str:
    finding = job.get("finding") or {}
    proposal = job.get("proposal") or {}
    checks = checks or []
    lines = [
        "# Kavach Self-Healing Repair Report",
        "",
        f"- Report ID: {_text(job.get('report_id') or job.get('job_id'), 120)}",
        f"- Repair job ID: {_text(job.get('job_id'), 120)}",
        f"- Repository: {_text(job.get('repository') or 'Unknown repository', 240)}",
        f"- Vulnerability: {_text(finding.get('id') or finding.get('advisoryId') or 'Unknown finding', 240)}",
        f"- Severity: {_text(finding.get('severity') or 'UNRATED', 80)}",
        f"- Dependency: {_text(finding.get('package'), 240)} {_text(finding.get('version'), 120)}",
        f"- Final status: {status}",
        "",
        "## What the problem means",
        "",
        _text(finding.get("summary") or "The dependency matched verified advisory evidence.", 1200),
        "",
        "## What Kavach attempted",
        "",
        _text(proposal.get("explanation") or "Kavach evaluated the finding for a supported dependency repair.", 1200),
        "",
        "## Checks",
        "",
    ]
    if checks:
        lines.extend(f"- {item.get('name', 'Unnamed check')}: {item.get('status', 'unknown')} — {item.get('detail', '')}" for item in checks)
    else:
        lines.append("- No execution checks were recorded.")
    lines.extend(["", "## Next step", "", _text(next_step or "Review the proposal and approve it only if the dependency change is acceptable.", 1200)])
    return "\n".join(lines) + "\n"


def dispatch(action: str, payload: dict[str, Any]) -> dict[str, Any]:
    if action == "eligibility":
        return evaluate_finding(payload.get("finding") or {}, payload.get("source_files"))
    if action == "proposal":
        return create_proposal(payload.get("finding") or {}, payload.get("ai"), payload.get("source_files"))
    if action == "validate_proposal":
        return validate_proposal(payload.get("finding") or {}, payload.get("proposal") or {}, payload.get("source_files"))
    if action == "report":
        return {"report": generate_report(payload.get("job") or {}, _text(payload.get("status"), 80) or "NEEDS_DEVELOPER_REVIEW", payload.get("checks"), payload.get("next_step"))}
    if action == "source_proposal":
        from handlers import source_repair_proposal
        return source_repair_proposal(payload.get("finding") or {}, payload.get("source_files"))
    if action == "patch_quality":
        from handlers import evaluate_patch_quality
        return evaluate_patch_quality(payload.get("finding") or {}, payload.get("proposal") or {}, payload.get("source_files"))
    raise ValueError(f"Unsupported self-healing action: {action}")


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: engine.py <eligibility|proposal|validate_proposal|report>", file=sys.stderr)
        return 2
    try:
        payload = json.load(sys.stdin)
        result = dispatch(sys.argv[1], payload if isinstance(payload, dict) else {})
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except Exception as error:  # The Node bridge converts this into a safe job failure.
        print(json.dumps({"error": _text(error, 600)}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

