from datetime import datetime
from apscheduler.schedulers.blocking import BlockingScheduler

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "reports"))
import daily_digest
import collector
import cve_monitor
import telegram_bot


def job():
    print(f"[{datetime.now():%Y-%m-%d %H:%M}] চেক শুরু...")
    try:
        collector.collect()
    except Exception as e:
        print("RSS error:", e)
    try:
        cve_monitor.collect_kev()
    except Exception as e:
        print("KEV error:", e)
    try:
        telegram_bot.alert_new_kev()
    except Exception as e:
        print("Telegram error:", e)
    try:
        telegram_bot.alert_new_kev()
        telegram_bot.alert_priority_news()
    except Exception as e:
        print("Telegram error:", e)


if __name__ == "__main__":
    sched = BlockingScheduler(timezone="Asia/Dhaka")
    sched.add_job(job, "interval", minutes=30, next_run_time=datetime.now())
    sched.add_job(daily_digest.run, "cron", hour=21, minute=0)
    print("Scheduler চালু। প্রতি ৩০ মিনিটে চেক, রাত ৯টায় Digest। বন্ধ করতে Ctrl + C।")
    sched.start()