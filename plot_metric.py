import csv, statistics as st
from collections import defaultdict
import matplotlib.pyplot as plt

N = 10
ORDER = ["RSA", "ECC", "DH", "KYBER"]
rows = defaultdict(list)
with open("metrics_log.csv", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        rows[r["method"]].append({k: float(v) for k, v in r.items() if k != "method"})

time_tbl, size_tbl = [], []
for m in ORDER:
    last = rows[m][-N:]                     
    if len(last) < N:
        print(f"{m}: {len(last)}/{N} ölçüm var, tabloya eklenmedi")
        continue
    avg = lambda k: st.mean(x[k] for x in last)
    time_tbl.append([m, f"{avg('gen_ms'):.2f}", f"{avg('exchange_ms'):.2f}", f"{avg('finalize_ms'):.2f}"])
    s, c = avg("srv_bytes"), avg("cli_bytes")
    size_tbl.append([m, f"{s:.0f}", f"{c:.0f}", f"{s + c:.0f}"])

fig, axes = plt.subplots(2, 1, figsize=(9, 6))
for ax, title, cols, data in [
    (axes[0], f"Süre ölçümleri (son {N} ölçümün ortalaması)",
     ["Yöntem", "Anahtar üretme (ms)", "Anahtar değişimi (ms)", "Sunucu finalize (ms)"], time_tbl),
    (axes[1], "Paket boyutu (ağda giden, bayt)",
     ["Yöntem", "Sunucu→istemci", "İstemci→sunucu", "Toplam"], size_tbl),
]:
    ax.axis("off")
    ax.set_title(title, fontweight="bold")
    if data:
        t = ax.table(cellText=data, colLabels=cols, loc="center", cellLoc="center")
        t.auto_set_font_size(False); t.set_fontsize(10); t.scale(1, 1.6)

plt.tight_layout()
plt.savefig("olcum_tablolari.png", dpi=200)
plt.show()