import sqlite3

c = sqlite3.connect("hub.db")
print("Total article:", c.execute("select count(*) from news").fetchone()[0])
for source, n in c.execute(
        "select source, count(*) from news group by source order by count(*) desc"):
    print(f"{source:28} {n}")