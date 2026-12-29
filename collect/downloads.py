"""Downloads of each taken-over package in the 7 days before its first malicious release (npm downloads API).

usage: downloads.py CANDIDATES_JSON OUT_JSON TIMES_JSON [TIMES_JSON ...]
"""
import json, sys, time, urllib.error, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "analysis"))
from cooldown import takeovers


def get(url):
    for k in range(6):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "cooldown-study"}), timeout=60) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            if e.code in (400, 404):
                return None
            time.sleep(15 * (k + 1) if e.code == 429 else 2)
        except Exception:
            time.sleep(2)
    return "error"


def one(row):
    p, start, _ = row
    a, b = (start - timedelta(days=8)).date(), (start - timedelta(days=2)).date()
    d = get(f"https://api.npmjs.org/downloads/point/{a}:{b}/{urllib.parse.quote(p, safe='@/')}")
    return p, d if d in (None, "error") else d.get("downloads")


rec, out = json.load(open(sys.argv[1])), Path(sys.argv[2])
rows = [r for f in sys.argv[3:] for r in takeovers(rec, json.load(open(f)))[0]]
got = json.loads(out.read_text()) if out.exists() else {}
todo = [r for r in rows if got.get(r[0], "error") == "error"]
with ThreadPoolExecutor(3) as ex:
    for i in range(0, len(todo), 100):
        got.update(ex.map(one, todo[i:i + 100]))
        out.write_text(json.dumps(got))
        print(i, "of", len(todo), flush=True)
print("done", len(got), "none", sum(v is None for v in got.values()), "errors", sum(v == "error" for v in got.values()))
