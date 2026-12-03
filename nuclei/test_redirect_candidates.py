"""Offline behavior checks for bounded redirect discovery; no Mongo or HTTP I/O."""
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from nuclei import watch_nuclei_run as lane


class Rows:
    def __init__(self, values):
        self.values = values
        self._cursor_obj = Mock()

    def only(self, *fields):
        return self

    def no_cache(self):
        return self

    def batch_size(self, size):
        return self

    def __iter__(self):
        return iter(self.values)


def url(program, path, params, host="app.example.test"):
    return SimpleNamespace(program_name=program, path=path, params=params,
                           url=f"https://{host}{path}?next=/home")


class RedirectDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.wordlist = Path(self.directory.name) / "params.txt"
        self.wordlist.write_text("next\nredirect_uri\n")
        self.index = {"example": (["example.test"], ["excluded.example.test"])}

    def discover(self, urls, endpoints, limit=300, deadline=None):
        with patch.object(lane, "REDIRECT_WORDLIST", str(self.wordlist)), \
             patch.object(lane, "Urls", SimpleNamespace(objects=lambda **q: urls)), \
             patch.object(lane, "Endpoints", SimpleNamespace(objects=lambda **q: endpoints)):
            return lane._redirect_candidates(self.index, limit, deadline)

    def test_scope_auth_path_parameter_and_dedup_survive_streaming(self):
        urls = Rows([
            url("example", "/static/asset", ["next"]),
            url("example", "/login", ["next"], "excluded.example.test"),
            url("unknown", "/login", ["next"]),
            url("example", "/login", ["next"]),
            url("example", "/login", ["next"]),
            url("example", "/oauth/authorize", ["unrelated"]),
            SimpleNamespace(program_name="example", url=None,
                            path="https://app.example.test/reset", params=["next"]),
        ])
        endpoints = Rows([SimpleNamespace(
            program_name="example", path="/oauth/authorize", params=["redirect_uri"],
            example_url="https://app.example.test/oauth/authorize?redirect_uri=/home")])
        hits = self.discover(urls, endpoints)
        self.assertEqual(len(hits), 2)
        self.assertEqual(hits[0][2], ["next"])
        self.assertEqual(hits[1][2], ["redirect_uri"])
        urls._cursor_obj.close.assert_called_once()
        endpoints._cursor_obj.close.assert_called_once()

    def test_candidate_limit_closes_cursor_without_consuming_rest(self):
        def values():
            yield url("example", "/login", ["next"])
            raise AssertionError("candidate limit did not stop iteration")
        rows = Rows(values())
        self.assertEqual(len(self.discover(rows, Rows([]), limit=1)), 1)
        rows._cursor_obj.close.assert_called_once()

    def test_expired_lane_stops_discovery_and_closes_cursor(self):
        rows = Rows([url("example", "/login", ["next"])])
        self.assertEqual(self.discover(rows, Rows([]), deadline=Mock(expired=lambda: True)), [])
        rows._cursor_obj.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
