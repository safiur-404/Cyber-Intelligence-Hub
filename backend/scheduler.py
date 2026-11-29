from datetime import datetime
from apscheduler.schedulers.blocking import BlockingScheduler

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
    sched = BlockingScheduler()
    sched.add_job(job, "interval", minutes=30, next_run_time=datetime.now())
    print("Scheduler চালু। বন্ধ করতে Ctrl + C চাপো।")
    sched.start()