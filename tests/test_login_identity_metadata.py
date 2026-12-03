from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bughunt import login


class LoginIdentityMetadataTests(unittest.TestCase):
    def test_commit_metadata_requires_matching_mongo_and_task_file_proofs(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            evidence_dir = reports / "evidence" / "T-20261104-abcdef"
            evidence_dir.mkdir(parents=True)
            evidence_path = evidence_dir / "dell-identity.json"
            proof = {
                "status": "verified",
                "observed_email": "owner@example.test",
                "method": "profile_email_text",
                "url": "https://www.dell.com/myaccount/en-us/account-settings/profile",
                "attempt_id": "LA-20261104-abcdef",
                "verified_at": "2026-11-04T10:00:00+00:00",
            }
            evidence_path.write_text(json.dumps(proof), encoding="utf-8")
            attempt = {
                "attempt_id": "LA-20261104-abcdef",
                "task_id": "T-20261104-abcdef",
                "backend": "playwright_dell",
                "identity_verification": dict(proof),
                "identity_evidence_path": str(evidence_path),
            }
            with mock.patch.object(login, "_account",
                                   return_value={"username": "owner@example.test"}), \
                 mock.patch.object(login.config, "REPORTS", reports), \
                 mock.patch("bughunt.dell_identity.valid_proof", return_value=True):
                result = login._committed_profile_identity_fields(
                    "www.dell.com", "totti", attempt)
            self.assertTrue(result["identity_verified"])
            self.assertEqual(result["identity_verification_method"],
                             "profile_email_text")
            self.assertEqual(result["identity_evidence_path"], str(evidence_path))

    def test_commit_metadata_rejects_mongo_file_disagreement(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            evidence_dir = reports / "evidence" / "T-20261104-abcdef"
            evidence_dir.mkdir(parents=True)
            evidence_path = evidence_dir / "dell-identity.json"
            proof = {
                "status": "verified",
                "observed_email": "owner@example.test",
                "method": "profile_email_text",
                "url": "https://www.dell.com/myaccount/en-us/account-settings/profile",
                "attempt_id": "LA-20261104-abcdef",
                "verified_at": "2026-11-04T10:00:00+00:00",
            }
            file_proof = {**proof, "observed_email": "different@example.test"}
            evidence_path.write_text(json.dumps(file_proof), encoding="utf-8")
            attempt = {
                "attempt_id": "LA-20261104-abcdef",
                "task_id": "T-20261104-abcdef",
                "backend": "playwright_dell",
                "identity_verification": proof,
                "identity_evidence_path": str(evidence_path),
            }
            with mock.patch.object(login, "_account",
                                   return_value={"username": "owner@example.test"}), \
                 mock.patch.object(login.config, "REPORTS", reports), \
                 mock.patch("bughunt.dell_identity.valid_proof", return_value=True):
                with self.assertRaises(login.LoginRefused):
                    login._committed_profile_identity_fields(
                        "www.dell.com", "totti", attempt)


if __name__ == "__main__":
    unittest.main()
