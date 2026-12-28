#!/usr/bin/env python3
"""Audit GCP service-account static keys and overly broad IAM bindings.

Designed to help teams discover legacy static credentials and primitive roles
when migrating CI/CD pipelines to keyless OIDC (Workload Identity Federation)
and least-privilege IAM.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BROAD_ROLES = frozenset(
    {
        "roles/owner",
        "roles/editor",
        "roles/iam.securityAdmin",
    }
)

PUBLIC_MEMBERS = frozenset(
    {
        "allUsers",
        "allAuthenticatedUsers",
    }
)


@dataclass(frozen=True)
class Finding:
    severity: str
    category: str
    resource: str
    message: str


def _parse_iso_timestamp(value: str) -> datetime | None:
    if not value:
        return None
    normalized = value.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def audit_service_account_keys(
    keys: list[dict[str, Any]],
    *,
    max_key_age_days: int = 90,
    now: datetime | None = None,
) -> list[Finding]:
    """Flag user-managed static service-account keys (which should be replaced by OIDC)."""
    findings: list[Finding] = []
    reference_time = now or datetime.now(timezone.utc)

    for key in keys:
        if key.get("keyType") != "USER_MANAGED":
            continue

        key_name = str(key.get("name", "unknown-key"))
        created = _parse_iso_timestamp(str(key.get("validAfterTime", "")))
        age_days = (reference_time - created).days if created else None

        if age_days is not None and age_days > max_key_age_days:
            findings.append(
                Finding(
                    severity="HIGH",
                    category="STATIC_SA_KEY",
                    resource=key_name,
                    message=(
                        f"User-managed static key is {age_days} days old "
                        f"(threshold: {max_key_age_days}d). Migrate to keyless OIDC."
                    ),
                )
            )
        else:
            age_note = f" ({age_days}d old)" if age_days is not None else ""
            findings.append(
                Finding(
                    severity="MEDIUM",
                    category="STATIC_SA_KEY",
                    resource=key_name,
                    message=(
                        f"User-managed static key present{age_note}. "
                        "Prefer Workload Identity Federation (OIDC)."
                    ),
                )
            )

    return findings


def audit_iam_policy(policy: dict[str, Any]) -> list[Finding]:
    """Flag primitive/overly broad IAM roles and public principals."""
    findings: list[Finding] = []
    bindings = policy.get("bindings", [])

    for binding in bindings:
        role = str(binding.get("role", ""))
        members = binding.get("members", [])

        for member in members:
            member_str = str(member)
            if member_str in PUBLIC_MEMBERS:
                findings.append(
                    Finding(
                        severity="CRITICAL",
                        category="PUBLIC_IAM_BINDING",
                        resource=f"{role} -> {member_str}",
                        message="Public principal granted project IAM role.",
                    )
                )

            if role in BROAD_ROLES:
                severity = (
                    "HIGH" if member_str.startswith("serviceAccount:") else "MEDIUM"
                )
                findings.append(
                    Finding(
                        severity=severity,
                        category="BROAD_IAM_ROLE",
                        resource=f"{role} -> {member_str}",
                        message=(
                            f"Broad role '{role}' violates least privilege. "
                            "Replace with scoped predefined or custom roles."
                        ),
                    )
                )

    return findings


def _load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _format_text_report(findings: list[Finding]) -> str:
    if not findings:
        return "OK: No static user-managed keys or broad IAM findings detected."

    lines = [f"Found {len(findings)} security finding(s):", ""]
    for idx, finding in enumerate(findings, start=1):
        lines.append(
            f"{idx}. [{finding.severity}] {finding.category} | {finding.resource}\n"
            f"   {finding.message}"
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit GCP service-account static keys and broad IAM policy bindings."
    )
    parser.add_argument(
        "--keys-file",
        type=Path,
        help="Path to JSON exported from 'gcloud iam service-accounts keys list --format=json'.",
    )
    parser.add_argument(
        "--policy-file",
        type=Path,
        help="Path to JSON exported from 'gcloud projects get-iam-policy <project> --format=json'.",
    )
    parser.add_argument(
        "--max-key-age-days",
        type=int,
        default=90,
        help="Age threshold in days to escalate static key findings to HIGH (default: 90).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit findings as structured JSON.",
    )
    parser.add_argument(
        "--allow-findings",
        action="store_true",
        help="Exit 0 even when findings are present (useful for demo/reporting runs).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.keys_file and not args.policy_file:
        parser.error("Provide at least one of --keys-file or --policy-file.")

    findings: list[Finding] = []
    if args.keys_file:
        keys_data = _load_json(args.keys_file)
        findings.extend(
            audit_service_account_keys(
                keys_data, max_key_age_days=args.max_key_age_days
            )
        )

    if args.policy_file:
        policy_data = _load_json(args.policy_file)
        findings.extend(audit_iam_policy(policy_data))

    if args.json_output:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        print(_format_text_report(findings))

    if findings and not args.allow_findings:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
