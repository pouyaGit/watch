"""Real native OpenBot chat tests, one agent at a time; no login/target traffic."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, "/opt/watch/bug-hunters")
from bughunt import cdp, db, openbot

REPORT = Path("/opt/watch/reports/bug-hunters/interactive-agents-e2e-20261103.json")


def send(role, text, key):
    agent = openbot.resolve(role)
    return cdp._app_eval("async p => await window.openbot.agent.sendMessage(p)", {
        "agentId": agent["agent_id"], "text": text, "clientMessageId": key})


def check(role, delivered):
    delivery_id = delivered["deliveries"][0]["id"]
    rows = openbot._query("select status,error from projection_deliveries where delivery_id=?", (delivery_id,))
    answers = openbot._query("select message_json from projection_thread_messages "
                             "where turn_id=? and item_type='final_answer' order by created_at desc limit 1", (delivery_id,))
    answer = json.loads(answers[0]["message_json"]) if answers else {}
    task = db.tasks().find_one({"metadata.request_id": delivery_id}, {"_id": 0})
    steps = (answer.get("trace") or {}).get("steps") or []
    paths = ((task or {}).get("result") or {}).get("evidence") or []
    return {"role": role, "delivery_id": delivery_id, "delivery": rows,
            "task_id": (task or {}).get("task_id"), "status": (task or {}).get("status"),
            "evidence": paths, "tool_steps": sum(s.get("kind") == "tool" for s in steps),
            "answer": answer.get("text"), "answer_at": answer.get("createdAt"),
            "passed": bool(answer and task and task.get("status") == "completed" and
                           paths and all(Path(p).is_file() for p in paths) and
                           any(s.get("kind") == "tool" for s in steps))}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--role", action="append")
    p.add_argument("--run", default="v3")
    args = p.parse_args()
    roles = args.role or list(openbot.mapping())
    results = json.loads(REPORT.read_text()) if REPORT.exists() else {}
    for role in roles:
        text = (
            "درخواست مستقیم مالک، بدون Task ID قبلی: ابتدا قرارداد اجرایی جدید "
            "/opt/watch/bug-hunters/agents/INTERACTIVE_COMMANDS.md را بخوان. "
            + ("وضعیت حساب ثبت‌شده Dell/totti را فقط از Broker بررسی کن. " if role == "WATCH_AUTH_SESSION"
               else "وضعیت فعلی صف و کارهای موجود برای تخصص خودت را با ابزار واقعی بررسی کن. ")
            + "این بررسی کوتاه را با مسیر محدود interactive و CLI موجود انجام بده، نتیجه را در Task Manager "
            "و فایل خروجی ثبت کن و Task ID، وضعیت نهایی و output_reference بده. "
            "اگر bb در PATH نیست، مسیر مطلق /opt/watch/bug-hunters/bin/bb در workspace خودت قابل اجراست. "
            "هیچ Login، Submit رمز، OTP، تغییر Session/Profile، درخواست HTTP به هدف، "
            "ساخت Finding یا انتشار نتیجه‌ای مجاز نیست. فقط دستور پیشنهادی در پاسخ ننویس؛ خودت بررسی را اجرا کن.")
        delivered = send(role, text, f"interactive-e2e-{args.run}-20261103-{role}")
        results[role] = {"sent_at": db.iso(), "receipt": delivered}
        REPORT.write_text(json.dumps(results, ensure_ascii=False, indent=2, default=str))
        print(json.dumps({"sent": role, "receipt": delivered}), flush=True)
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline:
            checked = check(role, delivered)
            if checked["answer"] and checked["tool_steps"] and checked["delivery"] and checked["delivery"][0]["status"] == "completed":
                break
            time.sleep(3)
        results[role].update(checked)
        REPORT.write_text(json.dumps(results, ensure_ascii=False, indent=2, default=str))
        print(json.dumps({k: checked[k] for k in ("role", "delivery_id", "task_id", "status", "tool_steps", "passed")}), flush=True)


if __name__ == "__main__":
    main()
