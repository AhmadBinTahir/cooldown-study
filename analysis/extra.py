"""Checks decided after seeing the confirmation results. Exploratory: they explain, they do not confirm.

usage: extra.py CANDIDATES_JSON DOWNLOADS_JSON OUT_JSON TIMES_JSON [TIMES_JSON ...]
"""
import json, random, sys
from collections import Counter, defaultdict

import numpy as np

from cooldown import WAITS, benefit, known_by, takeovers, when


def last_burst(records, times, rows):
    """Second clock: start at the last listed malicious release before the record appeared.

    Guards against records that also list an older, possibly harmless, release.
    """
    by = defaultdict(list)
    for p, vs, q, _ in records:
        by[p].append((vs, q))
    out = []
    for p, start, _ in rows:
        t = times[p]["time"]
        known = min(known_by(q) for _, q in by[p])
        s = max(x for x in (when(t[v]) for vs, _ in by[p] for v in vs if v in t) if x <= known)
        out.append((p, s, (known - s).total_seconds() / 86400))
    return out


def main():
    rec, dl = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
    times = {}
    for f in sys.argv[4:]:
        times.update(json.load(open(f)))
    rows = [r for r in takeovers(rec, times)[0] if r[1].year >= 2025]
    size = Counter(r[1].date() for r in rows)
    loud = lambda r: size[r[1].date()] >= 10
    n = lambda r: dl.get(r[0]) if isinstance(dl.get(r[0]), int) else 0
    sets = {"all": rows, "loud": [r for r in rows if loud(r)], "quiet": [r for r in rows if not loud(r)],
            "used": [r for r in rows if n(r) >= 1000], "quiet_used": [r for r in rows if not loud(r) and n(r) >= 1000],
            "quiet_unused": [r for r in rows if not loud(r) and n(r) < 1000]}
    # What the registry shows today. A removed release next to surviving clean ones fits a takeover of a real package.
    bad = defaultdict(set)
    for p, vs, _, _ in rec:
        bad[p] |= set(vs)

    def fate(r):
        live = {v for v in times[r[0]]["live"] if "security" not in v}
        return "still offered" if live & bad[r[0]] else "clean versions remain" if live else "whole package removed"
    quiet = sets["quiet"]
    for name in ("still offered", "clean versions remain", "whole package removed"):
        sets["quiet, " + name] = [r for r in quiet if fate(r) == name]
        sets["quiet_used, " + name] = [r for r in sets["quiet_used"] if fate(r) == name]
    last = max(r[1] for r in rows)
    for k in ("all", "quiet", "quiet_used"):
        sets[k + ", 90 days of follow-up"] = [r for r in sets[k] if (last - r[1]).days >= 90]
    R = {k: benefit(v) for k, v in sets.items() if len(v) >= 10}
    burst = last_burst(rec, times, rows)
    names = {k: {r[0] for r in v} for k, v in sets.items()}
    R["last_burst"] = {k: benefit([b for b in burst if b[0] in names[k]]) for k in sets if len(names[k]) >= 10}
    R["starts_moved_over_1_day"] = sum((b[1] - r[1]).total_seconds() > 86400 for r, b in zip(rows, burst))
    R["fate"] = {k: dict(Counter(fate(r) for r in sets[k])) for k in ("loud", "quiet", "used", "quiet_used")}
    R["no_download_figure"] = {k: sum(not isinstance(dl.get(r[0]), int) for r in sets[k]) for k in ("all", "quiet_unused")}
    R["used_on_loud_days"] = sum(loud(r) for r in sets["used"])
    # How the strict check behaves when the 500 exploration packages are drawn again
    every, names_all, rng, draws = takeovers(rec, times)[0], sorted({c[0] for c in rec}), random.Random(9), []
    for _ in range(1000):
        seen = set(rng.sample(names_all, 500))
        days = {r[1].date() for r in every if r[0] in seen}
        draws.append(np.mean([r[2] <= 3 for r in every if r[0] not in seen and r[1].date() not in days]))
    R["strict_check_redrawn"] = {"median": round(float(np.median(draws)), 4), "range": [round(float(x), 4) for x in np.percentile(draws, [2.5, 97.5])],
                                 "below_75": round(float(np.mean(np.array(draws) < .75)), 4)}
    w = np.array([n(r) for r in rows], float)
    d = np.array([r[2] for r in rows])
    R["weekly_downloads"] = {"known": sum(isinstance(dl.get(r[0]), int) for r in rows), "total": int(w.sum()),
                             "share_caught": {k: round(float(w[d <= k].sum() / w.sum()), 4) for k in WAITS},
                             "share_in_top_10": round(float(np.sort(w)[-10:].sum() / w.sum()), 4)}
    R["cases_quiet_used_over_3_days"] = [{"package": r[0], "start": str(r[1])[:10], "days": round(r[2], 1), "weekly_downloads": n(r), "registry": fate(r)}
                                         for r in sorted(sets["quiet_used"], key=n, reverse=True) if r[2] > 3]
    json.dump(R, open(sys.argv[3], "w", newline="\n"), indent=1)


if __name__ == "__main__":
    main()
