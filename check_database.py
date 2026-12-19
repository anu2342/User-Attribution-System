import sqlite3

connection = sqlite3.connect("uas_jobs.db")
cursor = connection.cursor()

print("TABLE STRUCTURE")
print("================")

cursor.execute("PRAGMA table_info(attribution_jobs)")

for column in cursor.fetchall():
    print(column)

print("\nSTORED RECORDS")
print("================")

cursor.execute("SELECT * FROM attribution_jobs")

rows = cursor.fetchall()

for row in rows:
    print(row)

print("\nTOTAL RECORDS:", len(rows))

connection.close()
