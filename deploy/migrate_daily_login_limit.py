#!/usr/bin/env python3
"""Apply configured login quota defaults to accounts without explicit policy.

The production defaults are unlimited (zero). Explicit per-account policies
remain intact. No credential, session, cookie or browser profile is touched.

Run as root:

    PYTHONPATH=/opt/watch/bug-hunters \
      /opt/watch/bug-hunters/.venv/bin/python \
      /opt/watch/bug-hunters/deploy/migrate_daily_login_limit.py
"""
from __future__ import annotations

import json
import sys

sys.path.insert(0, "/opt/watch/bug-hunters")

from bughunt import login  # noqa: E402


def main() -> int:
    result = login.migrate_login_quota_defaults()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
