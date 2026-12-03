import sys
import os
from datetime import datetime
from apscheduler.schedulers.blocking import BlockingScheduler

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "reports"))
import daily_digest
import weekly_summary
import collector
import cve_monitor
import cirt_monitor
import nvd_monitor
import github_monitor
import github_projects
import telegram_bot
import cleanup
import backup
import log_setup
import sqlite3
from datetime import datetime, timezone


def run_step(name, func):
    try:
        func()
    except Exception as e:
        print(f"{name} error:", e)


def job():
    print(f"[{datetime.now():%Y-%m-%d %H:%M}] Check begins...")
    # 1. First, collect information from all sources
    run_step("RSS", collector.collect)
    run_step("KEV", cve_monitor.collect_kev)
    run_step("CIRT", cirt_monitor.collect_cirt)
    run_step("NVD", nvd_monitor.collect_nvd)
    run_step("GitHub", github_monitor.collect_ghsa)
    # 2. Then, an alert
    run_step("KEV alert", telegram_bot.alert_new_kev)
    run_step("News alert", telegram_bot.alert_priority_news)
    run_step("CIRT alert", telegram_bot.alert_new_cirt)
    run_step("NVD alert", telegram_bot.alert_new_nvd)
    run_step("GitHub alert", github_monitor.alert_new_ghsa)
    c = sqlite3.connect("hub.db")
    c.execute("CREATE TABLE IF NOT EXISTS digest_state (key TEXT PRIMARY KEY, value TEXT)")
    c.execute("INSERT OR REPLACE INTO digest_state VALUES ('last_check', ?)",
              (datetime.now(timezone.utc).isoformat(),))
    c.commit()
    c.close()


if __name__ == "__main__":
    log_setup.setup()
    sched = BlockingScheduler(timezone="Asia/Dhaka")
    sched.add_job(job, "interval", minutes=30, next_run_time=datetime.now())
    sched.add_job(daily_digest.run, "cron", hour=21, minute=0)
    # Tool release once a day; project list available Friday at 8 PM.
    sched.add_job(github_projects.check_releases, "interval", hours=24,
                  next_run_time=datetime.now())
    sched.add_job(github_projects.weekly_projects, "cron", day_of_week="fri",
                  hour=20, minute=0, misfire_grace_time=3600)
    # Weekly Threat Summary: Sunday 9 AM (Bangladesh work week starts Sunday)
    sched.add_job(weekly_summary.run, "cron", day_of_week="sun", hour=9, minute=0,
                  misfire_grace_time=6 * 3600, coalesce=True)
    sched.add_job(backup.run, "cron", hour=3, minute=0)  # before cleanup
    sched.add_job(cleanup.run, "cron", hour=3, minute=30)
    print("Scheduler is running. Checks every 30 minutes; digest at 9 PM. Press Ctrl + C to stop.")
    sched.start()