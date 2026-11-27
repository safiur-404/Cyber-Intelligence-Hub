import sqlite3

c = sqlite3.connect("hub.db")
c.execute("""DELETE FROM alerts_sent
             WHERE item_id = (SELECT cve_id FROM kev
                              ORDER BY date_added DESC LIMIT 1)""")
c.commit()
print("সবচেয়ে নতুন KEV-কে 'নতুন' বানানো হয়েছে")
