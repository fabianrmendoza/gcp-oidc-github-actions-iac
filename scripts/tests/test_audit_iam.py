from datetime import datetime, timezone
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import audit_iam  # noqa: E402


class AuditIamTests(unittest.TestCase):
    def test_ignores_system_managed_keys(self) -> None:
        keys = [
            {
                "name": "projects/p/serviceAccounts/sa/keys/sys1",
                "keyType": "SYSTEM_MANAGED",
                "validAfterTime": "2020-01-01T00:00:00Z",
            }
        ]
        findings = audit_iam.audit_service_account_keys(keys)
        self.assertEqual(findings, [])

    def test_flags_stale_user_managed_key_as_high(self) -> None:
        now = datetime(2026, 12, 28, tzinfo=timezone.utc)
        keys = [
            {
                "name": "projects/p/serviceAccounts/sa/keys/old1",
                "keyType": "USER_MANAGED",
                "validAfterTime": "2026-01-01T00:00:00Z",
            }
        ]
        findings = audit_iam.audit_service_account_keys(
            keys, max_key_age_days=90, now=now
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "HIGH")
        self.assertEqual(findings[0].category, "STATIC_SA_KEY")

    def test_flags_recent_user_managed_key_as_medium(self) -> None:
        now = datetime(2026, 12, 28, tzinfo=timezone.utc)
        keys = [
            {
                "name": "projects/p/serviceAccounts/sa/keys/recent1",
                "keyType": "USER_MANAGED",
                "validAfterTime": "2026-12-10T00:00:00Z",
            }
        ]
        findings = audit_iam.audit_service_account_keys(
            keys, max_key_age_days=90, now=now
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "MEDIUM")

    def test_flags_broad_role_on_service_account_and_allows_scoped_roles(self) -> None:
        policy = {
            "bindings": [
                {
                    "role": "roles/run.developer",
                    "members": ["serviceAccount:ci@p.iam.gserviceaccount.com"],
                },
                {
                    "role": "roles/editor",
                    "members": ["serviceAccount:legacy@p.iam.gserviceaccount.com"],
                },
                {
                    "role": "roles/viewer",
                    "members": ["allUsers"],
                },
            ]
        }
        findings = audit_iam.audit_iam_policy(policy)
        categories = {f.category for f in findings}
        self.assertEqual(categories, {"BROAD_IAM_ROLE", "PUBLIC_IAM_BINDING"})
        self.assertEqual(len(findings), 2)

    def test_cli_exit_codes(self) -> None:
        sample_dir = Path(__file__).resolve().parents[1] / "sample_data"
        rc_fail = audit_iam.main(
            [
                "--keys-file",
                str(sample_dir / "keys.json"),
                "--policy-file",
                str(sample_dir / "iam_policy.json"),
            ]
        )
        self.assertEqual(rc_fail, 1)

        rc_allow = audit_iam.main(
            [
                "--keys-file",
                str(sample_dir / "keys.json"),
                "--policy-file",
                str(sample_dir / "iam_policy.json"),
                "--allow-findings",
            ]
        )
        self.assertEqual(rc_allow, 0)


if __name__ == "__main__":
    unittest.main()
