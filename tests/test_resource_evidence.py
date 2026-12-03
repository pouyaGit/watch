"""Regression tests for protected Dell resource references and evidence."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bughunt import broker, resource_evidence, vault
from bughunt.dell_playwright import DellPlaywrightBackend


class ResourceRefTests(unittest.TestCase):
    def test_ref_is_stable_and_scoped(self):
        a = vault.resource_ref("www.dell.com", "behnia", "order", "123456")
        b = vault.resource_ref("www.dell.com", "behnia", "order", "123456")
        self.assertEqual(a, b)
        self.assertRegex(a, r"^rid_[0-9a-f]{32}$")
        self.assertNotEqual(a, vault.resource_ref("www.dell.com", "totti", "order", "123456"))
        self.assertNotEqual(a, vault.resource_ref("www.dell.com", "behnia", "cart", "123456"))
        self.assertNotEqual(a, vault.resource_ref("other.example", "behnia", "order", "123456"))

    def test_invalid_identifiers_are_refused(self):
        for value in (True, None, "", "a@b.com", "https://x.test", "a b"):
            self.assertIsNone(vault.resource_ref("www.dell.com", "behnia", "order", value))

    def test_principal_ref_is_pseudonymous(self):
        ref = vault.principal_ref("www.dell.com", "behnia", "pouya.behnia@gmail.com")
        self.assertRegex(ref, r"^pr_[0-9a-f]{32}$")
        self.assertNotIn("pouya", ref)
        self.assertNotEqual(ref, vault.principal_ref("www.dell.com", "totti",
                                                     "pouya.behnia@gmail.com"))


class ResourceStorageTests(unittest.TestCase):
    def test_identifier_is_encrypted_and_session_scoped(self):
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(vault, "VAULT", Path(directory)):
                target, account, session = "www.dell.com", "behnia", "www.dell.com-behnia"
                identifier = "ORDER-123456789"
                ref = vault.resource_ref(target, account, "order", identifier)
                record = {
                    "resource_ref": ref, "kind": "order", "identifier": identifier,
                    "field_path": "/orders/0/orderId", "endpoint": "/api/orders",
                    "method": "GET", "status": 200, "observed_at": "2026-11-04T10:00:00",
                    "principal_ref": vault.principal_ref(target, account, "pouya@example.com"),
                    "principal_subject_ref": None,
                    "ownership_status": "explicit_owner_reference_matches_principal_response",
                    "ownership_basis": "same_object_owner_field_matches_profile_subject_field",
                    "owner_field_path": "/orders/0/ownerId",
                    "principal_field_path": "/profile/profileId",
                }
                self.assertEqual(vault.store_resource_identifiers(
                    target, account, session, [record]), 1)
                resolved = vault.resolve_resource_identifier(session, ref)
                self.assertEqual(resolved["identifier"], identifier)
                self.assertIsNone(vault.resolve_resource_identifier("www.dell.com-totti", ref))
                self.assertIsNone(vault.resolve_resource_identifier(session, "rid_" + "0" * 32))
                raw_files = list(Path(directory).glob("*.enc"))
                self.assertTrue(raw_files)
                self.assertNotIn(identifier.encode(), raw_files[0].read_bytes())

    def test_bad_execution_metadata_is_not_stored(self):
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(vault, "VAULT", Path(directory)):
                ref = vault.resource_ref("www.dell.com", "behnia", "order", "123456")
                base = {"resource_ref": ref, "kind": "order", "identifier": "123456",
                        "field_path": "/x", "endpoint": "/api/x", "method": "GET",
                        "status": 200, "observed_at": "2026-11-04T10:00:00"}
                self.assertEqual(vault.store_resource_identifiers(
                    "www.dell.com", "behnia", "www.dell.com-behnia",
                    [{**base, "endpoint": "/api/x?token=1"}]), 0)
                self.assertEqual(vault.store_resource_identifiers(
                    "www.dell.com", "behnia", "www.dell.com-behnia",
                    [{**base, "method": "DELETE"}]), 0)


class BrokerResourceURLTests(unittest.TestCase):
    def test_exact_path_and_query_are_required(self):
        task = "https://www.dell.com/buyer/mdcpcf/ma-portal/api/ereg/{id}?view=full"
        good = "https://www.dell.com/buyer/mdcpcf/ma-portal/api/ereg/{resource_id}?view=full"
        self.assertTrue(broker._resource_task_endpoint_matches(task, good))
        self.assertFalse(broker._resource_task_endpoint_matches(
            task, "https://www.dell.com/other/api/ereg/{resource_id}?view=full"))
        self.assertFalse(broker._resource_task_endpoint_matches(
            task, "https://www.dell.com/buyer/mdcpcf/ma-portal/api/ereg/{resource_id}?view=short"))
        self.assertFalse(broker._resource_task_endpoint_matches(
            task, "http://www.dell.com/buyer/mdcpcf/ma-portal/api/ereg/{resource_id}?view=full"))


class JsonIdentifierAllowlistTests(unittest.TestCase):
    def test_allowlisted_resource_and_subject_fields(self):
        payload = {"orders": [{"orderId": "123456", "ownerId": "PROFILE-1",
                               "secretId": "SHOULD-NOT-EXPORT"}]}
        resources, subjects = DellPlaywrightBackend._response_identifiers(
            payload, "/buyer/mdcpcf/ma-portal/api/ereg/{id}")
        self.assertEqual(resources[0]["kind"], "order")
        self.assertEqual(resources[0]["identifier"], "123456")
        self.assertFalse(subjects)
        self.assertFalse(any("SHOULD-NOT-EXPORT" == item["identifier"] for item in resources))
        _resources, identity_subjects = DellPlaywrightBackend._response_identifiers(
            payload, "/shopapi/masthead/v2/unifiedmasthead/en-us/stp/getusercontext")
        self.assertTrue(any(item["identifier"] == "PROFILE-1"
                            for item in identity_subjects))

    def test_api_reference_keeps_only_static_path_and_query_names(self):
        ref = DellPlaywrightBackend._api_reference(
            "https://www.dell.com/api/orders/123456789?orderId=987654&token=secret")
        self.assertEqual(ref["path"], "/api/orders/{id}")
        self.assertEqual(ref["query_names"], ["orderId", "token"])
        self.assertIsNone(DellPlaywrightBackend._api_reference(
            "https://evil.example/api/orders/1"))


class TaskBoundResourceEvidenceTests(unittest.TestCase):
    """The task-bound Dell read must be identity-gated and pseudonymous."""

    BACKEND = "https://www.dell.com/shopapi/masthead/v2/unifiedmasthead/en-us/stp/getusercontext"
    MARKER = "pouya.behnia@gmail.com"

    def backend(self):
        backend = DellPlaywrightBackend.__new__(DellPlaywrightBackend)
        return backend

    def evidence(self, *, identity_match=True, body=None, endpoint=None):
        backend = self.backend()
        body = body if body is not None else json.dumps({
            "email": self.MARKER, "profileId": "PROFILE-1",
            "orders": [{"orderId": "123456", "ownerId": "PROFILE-1"}]})
        with mock.patch.object(DellPlaywrightBackend, "_account",
                               return_value={"target": "www.dell.com",
                                             "account": "behnia",
                                             "identity_marker": self.MARKER}), \
             mock.patch.object(resource_evidence, "record") as record:
            summary = backend._request_resource_evidence(
                "www.dell.com", "behnia", "www.dell.com-behnia",
                endpoint or self.BACKEND, "GET", 200, body,
                "application/json; charset=utf-8", identity_match)
        return summary, record

    def test_identity_verified_response_stores_owned_resource(self):
        import json
        summary, record = self.evidence()
        self.assertEqual(summary["storage_status"], "stored")
        self.assertEqual(summary["resource_count"], 1)
        self.assertEqual(summary["stored_count"], 1)
        self.assertTrue(summary["principal_subject_refs"])
        self.assertTrue(all(ref.startswith("pr_") for ref
                            in summary["principal_subject_refs"]))
        self.assertTrue(summary["resource_refs"][0].startswith("rid_"))
        self.assertFalse(any("pouya" in str(value) or "123456" in str(value)
                             for value in summary.values()))
        records = record.call_args.kwargs["records"]
        self.assertEqual(records[0]["ownership_status"],
                         "explicit_owner_reference_matches_principal_response")
        self.assertTrue(str(records[0]["principal_subject_ref"] or "").startswith("pr_"))
        self.assertTrue(records[0]["principal_field_path"])
        self.assertEqual(records[0]["owner_field_path"], "/orders/[]/ownerId")

    def test_unverified_identity_withholds_everything(self):
        summary, record = self.evidence(identity_match=False)
        self.assertEqual(summary["storage_status"], "withheld_identity_not_verified")
        self.assertEqual(summary["stored_count"], 0)
        self.assertEqual(summary["resource_count"], 0)
        record.assert_not_called()

    def test_owned_resource_is_encrypted_in_vault(self):
        import json
        summary, _record = self.evidence()
        ref = summary["resource_refs"][0]
        resolved = vault.resolve_resource_identifier("www.dell.com-behnia", ref)
        self.assertEqual(resolved["identifier"], "123456")
        self.assertIsNone(vault.resolve_resource_identifier(
            "www.dell.com-totti", ref))

    def test_vault_failure_never_fails_the_request(self):
        import json
        backend = self.backend()
        body = json.dumps({"email": self.MARKER, "profileId": "PROFILE-1",
                           "orders": [{"orderId": "123456",
                                       "ownerId": "PROFILE-1"}]})
        with mock.patch.object(DellPlaywrightBackend, "_account",
                               return_value={"target": "www.dell.com",
                                             "account": "behnia",
                                             "identity_marker": self.MARKER}), \
             mock.patch.object(vault, "store_resource_identifiers",
                               side_effect=RuntimeError("disk-full")):
            summary = backend._request_resource_evidence(
                "www.dell.com", "behnia", "www.dell.com-behnia", self.BACKEND,
                "GET", 200, body, "application/json", True)
        self.assertEqual(summary["storage_status"], "RuntimeError")
        self.assertEqual(summary["stored_count"], 0)


if __name__ == "__main__":
    unittest.main()
