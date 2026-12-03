#!/opt/watch/bug-hunters/.venv/bin/python
"""Root-only creation/update of an isolated lab scope pin.

The Guard treats this file as authoritative.  Changing the Agent-readable env,
/etc/hosts or a Docker alias does not change the pin; it makes the profile fail
closed until this explicit command is run by the owner.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

PIN_DIR = Path("/etc/bughunt")
ENV_DIR = Path("/etc/bughunt")


def main() -> int:
    if os.geteuid() != 0:
        print("lab-scope-pin: root only", file=sys.stderr)
        return 2
    p = argparse.ArgumentParser()
    p.add_argument("--context", required=True)
    p.add_argument("--program", required=True)
    p.add_argument("--host", required=True)
    p.add_argument("--ip", required=True)
    p.add_argument("--port", required=True, type=int)
    p.add_argument("--authorized-by", required=True)
    p.add_argument("--confirm-scope-change", action="store_true")
    a = p.parse_args()
    env_path = ENV_DIR / f"{a.context}.env"
    values = {}
    try:
        for line in env_path.read_text().splitlines():
            if "=" in line and not line.strip().startswith("#"):
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip('"\'')
    except OSError as exc:
        print(f"lab-scope-pin: cannot read {env_path}: {exc}", file=sys.stderr)
        return 2
    expected_env = {
        "BUGHUNT_EXECUTION_CONTEXT": a.context,
        "BUGHUNT_LAB_PROGRAM": a.program,
        "BUGHUNT_LAB_HOST": a.host,
        "BUGHUNT_LAB_IP": a.ip,
        "BUGHUNT_LAB_PORT": str(a.port),
    }
    mismatch = {k: (values.get(k), v) for k, v in expected_env.items()
                if str(values.get(k)) != str(v)}
    if mismatch:
        print("lab-scope-pin: env does not match requested pin; update the env "
              "explicitly first", file=sys.stderr)
        print(json.dumps(mismatch, indent=1), file=sys.stderr)
        return 3
    pin_path = PIN_DIR / f"{a.context}.scope.json"
    if pin_path.exists() and not a.confirm_scope_change:
        print(f"lab-scope-pin: {pin_path} exists; pass --confirm-scope-change "
              "to replace it", file=sys.stderr)
        return 4
    doc = {
        "context": a.context, "program": a.program,
        "host": a.host, "ip": a.ip, "port": a.port,
        "authorized_by": a.authorized_by,
        "authorized_at": datetime.now(timezone.utc).isoformat(),
        "source": "explicit-root-owner-change",
    }
    temporary = pin_path.with_suffix(".tmp")
    temporary.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    os.chown(temporary, 0, 0)
    os.chmod(temporary, 0o600)
    temporary.replace(pin_path)
    print(json.dumps(doc, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
