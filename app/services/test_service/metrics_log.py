import csv
from pathlib import Path

FILE = Path(__file__).resolve().parents[2] / "metrics_log.csv"
HEADER = ["method", "gen_ms", "exchange_ms", "finalize_ms", "srv_bytes", "cli_bytes"]

def record(method, gen_ms, exchange_ms, finalize_ms, srv_bytes, cli_bytes):
    new = not FILE.exists()
    with open(FILE, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if new:
            w.writerow(HEADER)
        w.writerow([method, round(gen_ms, 3), round(exchange_ms, 3),round(finalize_ms, 3), srv_bytes, cli_bytes])