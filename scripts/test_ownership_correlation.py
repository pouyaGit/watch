#!/usr/bin/env python3
"""Regression tests for bughunt.ownership_correlation.

Run with:
  cd /opt/watch/bug-hunters && PYTHONPATH=/opt/watch/bug-hunters ./.venv/bin/python scripts/test_ownership_correlation.py

Isolation: every row this script writes uses the synthetic program name
PROGRAM ("__oc_regression__"), target TARGET and account ACCOUNT. Rows for that
program are deleted from resource_evidence and principal_subjects before the
cases run and again afterwards. No real program (wien / dell / digicert) is
touched and there is no network or broker access; all bodies are in-memory JSON.

Exit code is 0 when every case passes, 1 otherwise.
"""
from __future__ import annotations

import json
import sys
import traceback

from bughunt import ownership_correlation as oc, db

PROGRAM = "__oc_regression__"
TARGET = "oc-regression.example"
ACCOUNT = "tester"
BASE = f"https://{TARGET}"
MARKERS = ("tester@oc-regression.example",)
ISOLATED_COLLECTIONS = ("resource_evidence", "principal_subjects")


def clear_rows() -> None:
    """Delete only this script's rows (filter program=PROGRAM)."""
    for name in ISOLATED_COLLECTIONS:
        db.db()[name].delete_many({"program": PROGRAM})


def count_status(ownership_status: str) -> int:
    """Count resource_evidence rows for PROGRAM with the given ownership_status."""
    return db.db()["resource_evidence"].count_documents(
        {"program": PROGRAM, "ownership_status": ownership_status})


def owned() -> int:
    return count_status(oc._OWNED_STATUS)


def context_only() -> int:
    return count_status(oc._CONTEXT_STATUS)


def call(url: str, body: str, *, status: int = 200, account: str = ACCOUNT,
         content_type: str = "application/json") -> dict:
    return oc.correlate_and_record(
        program=PROGRAM, target=TARGET, account=account, url=url,
        method="GET", status=status, body=body, content_type=content_type,
        identity_markers=MARKERS if account else (), session_key="t1")


DOC_BODY = json.dumps({
    "userId": "U1",
    "documents": [
        {"documentId": "D1", "ownerId": "U1"},
        {"documentId": "D2", "ownerId": "U2"},
    ],
})


def case_identity_root_owns() -> None:
    """Identity endpoint learns U1 from the root; D1 owned, foreign-owned D2 not."""
    clear_rows()
    summary = call(f"{BASE}/api/profile", DOC_BODY)
    assert summary["identity_response"] is True, summary
    got_owned, got_context = owned(), context_only()
    assert got_owned == 1, f"owned={got_owned}, expected 1 (D1)"
    assert got_context == 1, f"context_only={got_context}, expected 1 (D2)"


def case_non_identity_no_learn() -> None:
    """Non-identity endpoint must not learn U1, so even D1 stays context-only."""
    clear_rows()  # also removes any principal_subjects learned by earlier cases
    summary = call(f"{BASE}/api/documents", DOC_BODY)
    assert summary["identity_response"] is False, summary
    got_owned, got_context = owned(), context_only()
    assert got_owned == 0, f"owned={got_owned}, expected 0"
    assert got_context == 2, f"context_only={got_context}, expected 2"


def case_cross_response_learned() -> None:
    """Principal learned on /api/me persists and marks ownership on a later response."""
    clear_rows()
    first = call(f"{BASE}/api/me", json.dumps({"userId": "U1"}))
    assert first["identity_response"] is True, first
    assert first["learned_subjects"] == 1, first
    second = call(f"{BASE}/api/documents",
                  json.dumps({"documents": [{"documentId": "D9", "ownerId": "U1"}]}))
    assert second["identity_response"] is False, second
    got_owned = owned()
    assert got_owned == 1, f"owned={got_owned}, expected 1 (D9)"


def case_guards() -> None:
    """Guard paths return their specific storage_status and write nothing."""
    clear_rows()
    anon = call(f"{BASE}/api/me", json.dumps({"userId": "U1"}), account="")
    assert anon["storage_status"] == "anonymous_no_principal", anon
    forbidden = call(f"{BASE}/api/documents", DOC_BODY, status=403)
    assert forbidden["storage_status"] == "non_2xx", forbidden
    html = call(f"{BASE}/api/documents", "<html>", content_type="text/html")
    assert html["storage_status"] == "body_not_json", html
    total = db.db()["resource_evidence"].count_documents({"program": PROGRAM})
    assert total == 0, f"guard cases wrote {total} rows, expected 0"


CASES = [
    ("1. identity_root_owns", case_identity_root_owns),
    ("2. non_identity_no_learn", case_non_identity_no_learn),
    ("3. cross_response_learned", case_cross_response_learned),
    ("4. guards", case_guards),
]


def main() -> int:
    results: list[tuple[str, bool]] = []
    clear_rows()
    try:
        for label, fn in CASES:
            try:
                fn()
            except AssertionError as exc:
                print(f"FAIL {label}: {exc}")
                results.append((label, False))
            except Exception:
                print(f"FAIL {label}: unexpected error")
                traceback.print_exc()
                results.append((label, False))
            else:
                print(f"PASS {label}")
                results.append((label, True))
    finally:
        clear_rows()

    passed = sum(1 for _, ok in results if ok)
    print(f"\nSummary: {passed}/{len(results)} cases passed")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
