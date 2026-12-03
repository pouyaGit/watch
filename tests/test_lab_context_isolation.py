from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from bughunt import context_guard, db, lab_hold


LAB_ENV = {
    "BUGHUNT_EXECUTION_CONTEXT": "juice-shop-fresh-test",
    "BUGHUNT_DB": "bughunt_juice_shop_fresh_test",
    "WATCH_DB": "watch_juice_shop_fresh_test",
    "BUGHUNT_MONGO_URI": "mongodb://user:pass@127.0.0.1:27017/admin?authSource=admin",
    "BUGHUNT_LAB_PROGRAM": "juice-shop-fresh-test",
    "BUGHUNT_LAB_HOST": "watch-juice-fresh-test",
    "BUGHUNT_LAB_IP": "172.31.77.10",
    "BUGHUNT_LAB_PORT": "3000",
}


class ContextValidationTests(unittest.TestCase):
    def _env(self, **overrides):
        values = {**LAB_ENV, **overrides}
        return patch.dict(os.environ, values, clear=False)

    def test_production_default_is_allowed(self):
        with patch.dict(os.environ, {
                "BUGHUNT_DB": "bughunt", "WATCH_DB": "watch",
                "BUGHUNT_MONGO_URI": "mongodb://u:p@127.0.0.1:27017/bughunt"},
                clear=False):
            os.environ.pop("BUGHUNT_EXECUTION_CONTEXT", None)
            out = context_guard.validate()
            self.assertEqual(out["mode"], "production")

    def test_production_context_rejects_lab_database(self):
        with patch.dict(os.environ, {
                "BUGHUNT_DB": "bughunt_lab", "WATCH_DB": "watch_lab",
                "BUGHUNT_MONGO_URI": "mongodb://u:p@127.0.0.1:27017/admin"},
                clear=False):
            os.environ.pop("BUGHUNT_EXECUTION_CONTEXT", None)
            with self.assertRaises(context_guard.ContextMismatch):
                context_guard.validate()

    def test_lab_context_rejects_production_database(self):
        with self._env(BUGHUNT_DB="bughunt", WATCH_DB="watch"):
            with self.assertRaises(context_guard.ContextMismatch) as raised:
                context_guard.validate()
            self.assertIn("production database", str(raised.exception))

    def test_lab_context_requires_mongo_and_scope(self):
        with self._env(BUGHUNT_MONGO_URI=""):
            with self.assertRaises(context_guard.ContextMismatch):
                context_guard.validate()
        with self._env(BUGHUNT_LAB_HOST=""):
            with self.assertRaises(context_guard.ContextMismatch):
                context_guard.validate()

    def test_matching_lab_selection_is_allowed(self):
        with self._env():
            out = context_guard.validate()
            self.assertEqual(out["mode"], "lab")
            self.assertEqual(out["db"], LAB_ENV["BUGHUNT_DB"])

    def test_require_lab_context_rejects_other_context(self):
        with self._env():
            with self.assertRaises(context_guard.ContextMismatch):
                context_guard.require_lab_context("api-blind-lab")

    def test_db_handle_refuses_before_production_mutation(self):
        with self._env(BUGHUNT_DB="bughunt", WATCH_DB="watch"):
            with patch.object(db, "client") as client:
                with self.assertRaises(context_guard.ContextMismatch):
                    db.tasks()
                client.assert_not_called()

    def test_hold_write_refuses_wrong_namespace_and_leaves_no_file(self):
        tmp = tempfile.TemporaryDirectory()
        try:
            with patch.object(lab_hold, "HOLD_DIR", Path(tmp.name)), \
                 patch.object(lab_hold, "RELEASE_DIR", Path(tmp.name)), \
                 patch.object(lab_hold, "_context",
                              return_value="juice-shop-fresh-test"), \
                 self._env(BUGHUNT_DB="bughunt", WATCH_DB="watch"):
                with self.assertRaises(context_guard.ContextMismatch):
                    lab_hold.set_hold(context="juice-shop-fresh-test",
                                      reason="test", source="test")
                self.assertEqual(list(Path(tmp.name).glob("*")), [])
        finally:
            tmp.cleanup()

    def test_lab_hold_write_accepts_matching_namespace(self):
        tmp = tempfile.TemporaryDirectory()
        try:
            with patch.object(lab_hold, "HOLD_DIR", Path(tmp.name)), \
                 patch.object(lab_hold, "RELEASE_DIR", Path(tmp.name)), \
                 patch.object(lab_hold, "_context",
                              return_value="juice-shop-fresh-test"), \
                 patch.object(db, "set_state"), patch.object(db, "get_state",
                                                              return_value={}), \
                 patch.object(db, "event"), patch.object(db, "iso",
                                                          return_value="now"), \
                 self._env():
                doc = lab_hold.set_hold(context="juice-shop-fresh-test",
                                        reason="test", source="test")
                self.assertTrue(doc["active"])
                self.assertTrue((Path(tmp.name) /
                                 "juice-shop-fresh-test.hold.json").exists())
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
