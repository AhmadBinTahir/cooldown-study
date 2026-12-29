"""Check decided after review: repeat the cost with exact times instead of calendar dates.

usage: cost_hours.py {npm|pypi} OSV_ZIP RELEASES_JSON OUT_JSON
"""
import json, sys, zipfile
from datetime import date

from cooldown import cost, fix_ages, when

eco, zip_path, rel_path, out = sys.argv[1:]
F = [f for f in fix_ages(eco, zip_path, rel_path) if f.day >= date(2025, 1, 1)]
rel, alert = json.load(open(rel_path, encoding="utf8")), {}
with zipfile.ZipFile(zip_path) as z:
    for i in {i for f in F for i in f.ids}:
        r = json.loads(z.read(i + ".json"))
        alert[i] = max(when(r["published"]), when((r.get("database_specific") or {}).get("github_reviewed_at") or r["published"]))
ev, skipped = [], 0
for f in F:
    t = rel[f.package].get(str(f.minimum))
    if t is None:  # the registry spells the version differently
        skipped += 1
        continue
    ev.append((f.package, max(0, (min(alert[i] for i in f.ids) - when(t[0] if t[0][-1] == "Z" or "+" in t[0] else t[0] + "Z")).total_seconds() / 86400)))
R = {"skipped": skipped, "main": cost(ev)}
json.dump(R, open(out, "w", newline="\n"), indent=1)
print(eco, skipped, R["main"]["median_age"], {w: round(100 * v["est"], 1) for w, v in R["main"]["held_back"].items()})
