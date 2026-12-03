"""Test-mode classification for fixture, synthetic and integration tasks.

A test target must never reach the owner's phone, never create an owner-facing
auth request and must never use a real mailbox.  Test mode is derived from the
account and the target, so a caller cannot forget to set it.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

TEST_HOSTS = {
    "localhost", "127.0.0.1", "::1", "fixture.local", "example.test",
    "test.local", "fixture.test",
}
TEST_SUFFIXES = (".test", ".invalid", ".local", ".example")
TEST_PROGRAMS = ("fixture", "synthetic", "integration", "zz-", "test-")


def host_of(value: str) -> str:
    value = (value or "").strip()
    if "://" in value:
        try:
            return (urlparse(value).hostname or "").lower()
        except Exception:
            return ""
    return value.lower().strip("/").split("/")[0].split(":")[0]


def is_test_host(value: str) -> bool:
    host = host_of(value)
    if not host:
        return False
    if host in TEST_HOSTS:
        return True
    return any(host.endswith(suffix) for suffix in TEST_SUFFIXES)


def is_test_target(target: str, account: dict[str, Any] | None = None,
                   program: str | None = None) -> bool:
    if account:
        if account.get("test_mode") is True:
            return True
        if account.get("allow_private_hosts") is True:
            return True
    if is_test_host(target):
        return True
    if program:
        low = program.lower()
        if any(low.startswith(prefix) or low == prefix for prefix in TEST_PROGRAMS):
            return True
    return False


def task_is_test(task: dict[str, Any] | None) -> bool:
    if not task:
        return False
    if task.get("test_mode") is True:
        return True
    return is_test_target(task.get("asset") or task.get("program_name") or "",
                          program=task.get("program_name"))
