import sqlite3
import sys

from config import DB_PATH, DATASET

if len(sys.argv) < 2:
    print("Usage: py src/show_reasoning.py HLD-007")
    sys.exit()

alert_id = sys.argv[1]
conn = sqlite3.connect(DB_PATH)
rows = conn.execute(
    "SELECT run_id, verdict, severity, mitre_technique, reasoning "
    "FROM triage_results WHERE alert_id = ? ORDER BY created_at",
    (alert_id,),
).fetchall()
print(f"Dataset: {DATASET} | alert: {alert_id} | runs found: {len(rows)}")
for run_id, verdict, sev, mitre, reasoning in rows:
    print(f"\n{run_id}: {verdict}, {sev}, {mitre}\n  {reasoning}")
conn.close()