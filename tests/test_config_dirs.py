"""Regression tests for public and root-only bug-hunter storage."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock

from bughunt import config


class DirectorySeparationTests(TestCase):
    def test_worker_directories_never_touch_private_state(self):
        with TemporaryDirectory() as temporary:
            base = Path(temporary)
            reports = base / "reports"
            state = base / "private-state"
            original_mkdir = Path.mkdir

            def guarded_mkdir(path, *args, **kwargs):
                if path == state or state in path.parents:
                    raise PermissionError(f"private path touched: {path}")
                return original_mkdir(path, *args, **kwargs)

            with mock.patch.object(config, "REPORTS", reports), \
                    mock.patch.object(config, "STATE", state), \
                    mock.patch.object(Path, "mkdir", guarded_mkdir):
                config.ensure_dirs()

            self.assertTrue((reports / "evidence").is_dir())
            self.assertFalse(state.exists())

    def test_private_directories_are_created_by_private_initializer(self):
        with TemporaryDirectory() as temporary:
            state = Path(temporary) / "state"
            vault = state / "vault"
            profiles = state / "profiles"
            sessions = state / "sessions"

            with mock.patch.object(config, "STATE", state), \
                    mock.patch.object(config, "VAULT", vault), \
                    mock.patch.object(config, "PROFILES", profiles), \
                    mock.patch.object(config, "SESSIONS", sessions):
                config.ensure_private_dirs()

            for path in (vault, profiles, sessions, state / "logs", state / "evidence"):
                self.assertTrue(path.is_dir())
                self.assertEqual(path.stat().st_mode & 0o777, 0o700)
