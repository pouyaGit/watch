"""Regression tests for browser-captured POST body intake.

A POST JSON/HTML API first seen in a browser capture has no Watch endpoint
row.  Before this fix its observed body inputs were recorded in Target Intel
but never entered the scheduler's candidate pool.
"""
from __future__ import annotations

import unittest
from unittest import mock

from bughunt import scoring


class _Cursor:
    def __init__(self, rows):
        self.rows = list(rows)

    def sort(self, *_args, **_kwargs):
        return self

    def limit(self, value):
        return self.rows[:value]

    def __iter__(self):
        return iter(self.rows)


class _Collection:
    def __init__(self, rows):
        self.rows = list(rows)
        self.query = None

    def find(self, query, _projection=None):
        self.query = query
        return _Cursor(self.rows)


class BrowserBodyCandidateTests(unittest.TestCase):
    def test_post_body_record_becomes_an_endpoint_item(self):
        record = {
            "host": "outlet.example.test",
            "normalized_endpoint": "/gdoonline/api/masthead/unifiedmasthead",
            "endpoint": "https://outlet.example.test/gdoonline/api/masthead/unifiedmasthead",
            "method": "POST",
            "observed_body_parameters": ["country", "language", "segment"],
        }
        ep = scoring._body_candidate_ep("dell", record)
        self.assertEqual(ep["subdomain"], "outlet.example.test")
        self.assertEqual(ep["path"], "/gdoonline/api/masthead/unifiedmasthead")
        self.assertEqual(ep["body_params"], ["country", "language", "segment"])
        self.assertEqual(ep["methods"], ["POST"])
        self.assertEqual(ep["params"], [])

    def test_get_or_empty_body_is_not_a_body_candidate(self):
        base = {"host": "outlet.example.test",
                "normalized_endpoint": "/api/search",
                "observed_body_parameters": ["query"]}
        self.assertIsNone(scoring._body_candidate_ep(
            "dell", {**base, "method": "GET"}))
        self.assertIsNone(scoring._body_candidate_ep(
            "dell", {**base, "method": "POST", "observed_body_parameters": []}))

    def test_body_params_reach_the_scorer_without_crawl_records(self):
        params, body = scoring._usable_params({
            "params_from_crawl": [],
            "body_params": ["country", "segment"],
        })
        self.assertEqual(params, [])
        self.assertEqual(body, ["country", "segment"])

    def test_candidate_query_is_verified_browser_post_only(self):
        collection = _Collection([{
            "host": "outlet.example.test",
            "normalized_endpoint": "/api/masthead",
            "endpoint": "https://outlet.example.test/api/masthead",
            "method": "POST",
            "observed_body_parameters": ["country"],
        }])
        with mock.patch.object(scoring.db, "target_intel",
                               return_value=collection):
            rows = scoring._browser_body_candidates("dell")
        self.assertEqual(len(rows), 1)
        self.assertEqual(collection.query["discovery_source"],
                         {"$in": ["browser.capture", "http.observe"]})
        self.assertEqual(collection.query["observation_level"], "http_verified")
        self.assertEqual(collection.query["method"], {"$nin": ["GET", "HEAD"]})


if __name__ == "__main__":
    unittest.main()
