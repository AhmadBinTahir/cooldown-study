"""Fetch the publish time of every version, including removed ones, for npm packages with malicious releases.

usage: npm_times.py CANDIDATES_JSON OUT_JSON {explore|confirm}
CANDIDATES_JSON: [[package, [malicious versions], published, id], ...] from OSV MAL records that name specific versions.
A fixed random half-split keeps 500 packages for exploration; the rest are for confirmation.
"""
import gzip, json, random, sys, time, urllib.error, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def get(p):
    req = urllib.request.Request("https://registry.npmjs.org/" + urllib.parse.quote(p, safe="@"),
                                 headers={"Accept-Encoding": "gzip", "User-Agent": "cooldown-study"})
    for k in range(4):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                b = r.read()
                d = json.loads(gzip.decompress(b) if r.headers.get("Content-Encoding") == "gzip" else b)
                return p, {"time": d.get("time") or {}, "live": sorted(d.get("versions") or {})}
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return p, None
            time.sleep(10 * (k + 1) if e.code == 429 else 1)
        except Exception:
            time.sleep(1)
    return p, "error"


names = sorted({c[0] for c in json.loads(Path(sys.argv[1]).read_text())})
random.Random(20261229).shuffle(names)
names = names[:500] if sys.argv[3] == "explore" else names[500:]
out = Path(sys.argv[2])
got = json.loads(out.read_text()) if out.exists() else {}
todo = [p for p in names if got.get(p, "error") == "error"]
with ThreadPoolExecutor(8) as ex:
    for i in range(0, len(todo), 250):
        got.update(ex.map(get, todo[i:i + 250]))
        out.write_text(json.dumps(got))
        print(i, "of", len(todo), flush=True)
print("done", len(got), "missing", sum(v is None for v in got.values()), "errors", sum(v == "error" for v in got.values()), flush=True)
